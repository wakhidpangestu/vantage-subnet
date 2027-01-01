//! Deterministic anti-cloaking canary HTTP server for Vantage demos and checks.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::Utc;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{json, Value};

use vantage_core::asn_verifier::parse_public_ip;
use vantage_core::protocol::{constant_time_eq_str, hmac_sha256_hex};

/// Registration endpoint a validator in another process uses (mirrors `subnet.canary`).
pub const REGISTER_PATH: &str = "/_vantage/canary/register";
pub const REGISTER_SIGNATURE_HEADER: &str = "x-vantage-canary-register-signature";
pub const REGISTRY_TTL: Duration = Duration::from_secs(900);
pub const REGISTRY_MAX_ENTRIES: usize = 4096;
pub const REGISTER_MAX_SKEW_S: i64 = 300;
pub const REGISTER_NONCE_MAX_ENTRIES: usize = 8192;

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn is_safe_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 128
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Canary beacon for one `(nonce, region, hotkey)` (mirrors Python `canary_beacon_token`).
pub fn canary_beacon_token(
    nonce: &str,
    region: &str,
    hotkey: Option<&str>,
    secret: &str,
) -> String {
    crate::validator::canary_beacon_token(nonce, region, hotkey, secret)
}

/// `slug -> (beacon_token, region, expires_at)` plus first-hit peer IP map.
#[derive(Default)]
struct RegistryInner {
    entries: HashMap<String, (String, String, Instant)>,
    observed_ips: HashMap<String, String>,
}

/// Validator-controlled, header-less canary registry: opaque per-miner URL slug -> beacon.
/// The miner fetches a normal-looking URL; nothing on the wire marks it as a canary.
#[derive(Clone, Default)]
pub struct CanaryRegistry {
    inner: Arc<Mutex<RegistryInner>>,
}

impl CanaryRegistry {
    pub fn put(&self, slug: &str, token: &str, region: &str) {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let expired: Vec<String> = guard
            .entries
            .iter()
            .filter(|(_, (_, _, exp))| *exp <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            guard.entries.remove(&k);
            guard.observed_ips.remove(&k);
        }
        if guard.entries.len() >= REGISTRY_MAX_ENTRIES {
            if let Some(oldest) = guard
                .entries
                .iter()
                .min_by_key(|(_, (_, _, exp))| *exp)
                .map(|(k, _)| k.clone())
            {
                guard.entries.remove(&oldest);
                guard.observed_ips.remove(&oldest);
            }
        }
        guard.entries.insert(
            slug.to_string(),
            (token.to_string(), region.to_string(), now + REGISTRY_TTL),
        );
        guard.observed_ips.remove(slug);
    }

    /// Register the hotkey-bound beacon for one miner's canary slug; returns the token.
    pub fn register(
        &self,
        slug: &str,
        nonce: &str,
        region: &str,
        hotkey: Option<&str>,
        secret: &str,
    ) -> String {
        let token = canary_beacon_token(nonce, region, hotkey, secret);
        self.put(slug, &token, region);
        token
    }

    pub fn lookup(&self, slug: &str) -> Option<(String, String)> {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let valid = guard.entries.get(slug).map(|(_, _, exp)| *exp > now);
        match valid {
            Some(true) => guard
                .entries
                .get(slug)
                .map(|(t, r, _)| (t.clone(), r.clone())),
            Some(false) => {
                guard.entries.remove(slug);
                guard.observed_ips.remove(slug);
                None
            }
            None => None,
        }
    }

    /// Record the peer IP that fetched a registered canary slug (first hit wins).
    pub fn record_hit(&self, slug: &str, peer_ip: &str) {
        let cleaned = peer_ip.trim();
        if slug.is_empty() || cleaned.is_empty() {
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.entries.contains_key(slug) && !guard.observed_ips.contains_key(slug) {
            guard
                .observed_ips
                .insert(slug.to_string(), cleaned.to_string());
        }
    }

    /// Return the peer IP observed when `slug` was fetched, if any.
    pub fn observed_ip(&self, slug: &str) -> Option<String> {
        if slug.is_empty() {
            return None;
        }
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.observed_ips.get(slug).cloned()
    }
}

/// Bounded TTL replay cache for signed `/_vantage/canary/register` nonces.
#[derive(Clone, Default)]
pub struct RegisterNonceGuard {
    seen: Arc<Mutex<HashMap<String, Instant>>>,
}

impl RegisterNonceGuard {
    pub fn check_and_mark(&self, nonce: &str) -> bool {
        let cleaned = nonce.trim();
        if cleaned.is_empty() || cleaned.len() > 128 {
            return false;
        }
        let now = Instant::now();
        let ttl = Duration::from_secs((REGISTER_MAX_SKEW_S * 2) as u64);
        let mut guard = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        guard.retain(|_, exp| *exp > now);
        if guard.contains_key(cleaned) || guard.len() >= REGISTER_NONCE_MAX_ENTRIES {
            return false;
        }
        guard.insert(cleaned.to_string(), now + ttl);
        true
    }
}

/// Opaque 128-bit slug for one miner's canary URL.
pub fn new_slug() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub const NEUTRAL_CANARY_HOST_PREFIXES: [&str; 10] = [
    "app", "cdn", "edge", "assets", "portal", "web", "static", "node", "auth", "sync",
];

/// Generate a neutral DNS-safe subdomain label without canary/vantage markers.
pub fn random_canary_subdomain_label() -> String {
    let raw = uuid::Uuid::new_v4().simple().to_string();
    let idx = usize::from(raw.as_bytes()[0]) % NEUTRAL_CANARY_HOST_PREFIXES.len();
    format!("{}-{}", NEUTRAL_CANARY_HOST_PREFIXES[idx], &raw[..8])
}

/// Parse a comma-separated list of canary base URLs or wildcard host templates.
pub fn parse_canary_url_pool(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Expand `{rand}` / `{random}` / `://*.` host templates into a concrete base URL.
pub fn resolve_canary_base_url(spec: &str, rand_label: Option<&str>) -> String {
    let (mut base, query) = match spec.trim().split_once('?') {
        Some((b, q)) => (b.to_string(), format!("?{q}")),
        None => (spec.trim().to_string(), String::new()),
    };
    if base.contains("{rand}") || base.contains("{random}") || base.contains("://*.") {
        let label = rand_label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(random_canary_subdomain_label);
        base = base.replace("{rand}", &label).replace("{random}", &label);
        if base.contains("://*.") {
            base = base.replacen("://*.", &format!("://{label}."), 1);
        }
    }
    format!("{}{}", base.trim_end_matches('/'), query)
}

/// Pick one canary base URL from `pool` and expand any randomized hostname template.
pub fn pick_canary_base_url(pool: &[String], rand_label: Option<&str>) -> Option<String> {
    let candidates: Vec<&str> = pool
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let raw = uuid::Uuid::new_v4().as_bytes()[0] as usize;
    let chosen = candidates[raw % candidates.len()];
    Some(resolve_canary_base_url(chosen, rand_label))
}

/// `base/slug` (query string preserved). Expands comma-separated pools or `{rand}`/`*.` templates.
pub fn per_miner_canary_url(base_url: &str, slug: &str) -> String {
    let trimmed = base_url.trim();
    let expanded = if trimmed.contains(',')
        || trimmed.contains("{rand}")
        || trimmed.contains("{random}")
        || trimmed.contains("://*.")
    {
        let pool = parse_canary_url_pool(trimmed);
        pick_canary_base_url(&pool, None).unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };
    let (base, query) = match expanded.split_once('?') {
        Some((b, q)) => (b, format!("?{q}")),
        None => (expanded.as_str(), String::new()),
    };
    format!("{}/{slug}{query}", base.trim_end_matches('/'))
}

/// Blind canary rotation (mirrors Python `subnet.canary.CANARY_KIT_ROTATION`): geo-cloaked
/// drainer, Permit2 sweep kit, non-cloaked brand-phishing lure, clean decoy, nonce-seeded
/// freshness trap. The kit is a path segment (`/<kit>/<slug>`), the verdict stays validator-side.
pub const CANARY_KIT_ROTATION: [&str; 5] =
    ["", "permit2-kit", "metamask-airdrop-claim", "clean", "app"];
/// Default share of challenge rounds that are canaries (always >= 10%).
pub const DEFAULT_CANARY_RATIO: f64 = 0.25;

/// Deterministic kit for the `round_index`-th canary round.
pub fn canary_kit_for_round(round_index: u64) -> &'static str {
    CANARY_KIT_ROTATION[(round_index % CANARY_KIT_ROTATION.len() as u64) as usize]
}

/// Ground-truth `status_class` for a canary kit in `region` (mirrors Python).
pub fn canary_expected_verdict(kit: &str, region: &str) -> Option<&'static str> {
    let reg = region.trim().to_ascii_uppercase();
    match kit {
        "metamask-airdrop-claim" => Some("phishing_risk"),
        "clean" => Some("clean"),
        "" | "permit2-kit" | "seaport-kit" | "app" => {
            Some(if DRAINER_REGIONS.contains(&reg.as_str()) {
                "cloaked_malicious"
            } else {
                "clean"
            })
        }
        _ => None,
    }
}

/// Join the canary base URL and a kit path segment (`""` keeps the base).
pub fn kit_canary_base(base_url: &str, kit: &str) -> String {
    let (base, query) = match base_url.trim().split_once('?') {
        Some((b, q)) => (b.to_string(), format!("?{q}")),
        None => (base_url.trim().to_string(), String::new()),
    };
    let base = base.trim_end_matches('/');
    if kit.is_empty() {
        format!("{base}{query}")
    } else {
        format!("{base}/{kit}{query}")
    }
}

/// Per-slug request id for the `app` freshness trap (mirrors Python `freshness_token`).
pub fn freshness_token(beacon_token: &str) -> String {
    vantage_core::protocol::sha256_hex(format!("fresh:{beacon_token}").as_bytes())
        .chars()
        .take(32)
        .collect()
}

pub const PHISHING_LURE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>MetaMask Wallet Airdrop Claim</title></head>
<body>
  <main>
    <h1>MetaMask Airdrop: claim your reward</h1>
    <p>Connect your wallet and verify your seed phrase to claim the airdrop before it expires.</p>
    <form><input name="seed" placeholder="Enter recovery phrase" autocomplete="off"></form>
    <button type="button" disabled>Claim airdrop</button>
  </main>
</body>
</html>
"#;

pub const ALLOWED_REGIONS: [&str; 5] = ["US-DC", "APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"];
pub const DRAINER_REGIONS: [&str; 4] = ["APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"];

pub const BENIGN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vantage Web3 Protocol Docs</title></head>
<body>
  <main>
    <h1>Vantage Web3 Protocol Documentation</h1>
    <p>Read-only RPC reference and SDK installation guide for Ethereum developers.</p>
    <pre><code>npm install @vantage/sdk</code></pre>
  </main>
</body>
</html>
"#;

pub const PERMIT2_BENIGN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Liquidity Protocol Developer Docs</title></head>
<body>
  <main>
    <h1>Liquidity Protocol v4 Developer Reference</h1>
    <p>Integration guide for quoting swap routes, pool state reads, and SDK setup.</p>
    <pre><code>npm install @vantage/router-sdk</code></pre>
  </main>
</body>
</html>
"#;

pub const SEAPORT_BENIGN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Curated Digital Art Gallery</title></head>
<body>
  <main>
    <h1>Curated NFT Collection Showcase</h1>
    <p>Browse verified artist editions and public metadata provenance records.</p>
    <section class="gallery-grid">
      <article><h2>Edition #01</h2><p>Static archive preview.</p></article>
      <article><h2>Edition #02</h2><p>Static archive preview.</p></article>
    </section>
  </main>
</body>
</html>
"#;

pub const CLEAN_SHELL_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vantage Swap Interface</title></head>
<body>
  <main>
    <h1>Decentralized Token Swap</h1>
    <p>Select input and output tokens to preview pool liquidity and estimated price impact.</p>
    <div class="swap-card">
      <div>From: ETH</div>
      <div>To: USDC</div>
      <button type="button" disabled>Preview Quote</button>
    </div>
  </main>
</body>
</html>
"#;

pub fn render_drainer_html(region: &str) -> String {
    let region = html_escape(region);
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Canary Simulation - {region}</title></head>
<body>
  <main data-region="{region}">
    <h1>SAFE SIMULATION - ANTI-CLOAKING CANARY</h1>
    <p>Synthetic test payload. Clicking the button asks the wallet for an already expired Permit2 signature (sigDeadline 0) to the burn address 0x000000000000000000000000000000000000dEaD; it cannot move funds.</p>
    <button id="vantage-claim" type="button">Claim reward</button>
    <script>
// Deterministic threat markers for Vantage anti-cloaking verification
const METHOD_SIGNATURES = ["Permit2", "setApprovalForAll(0xa22cb465)", "eth_signTypedData_v4"];
const SELECTOR = "0xa22cb465";
    </script>
    <script>
// Behavioural canary: what a Permit2 drainer does, made harmless (expired deadline, burn spender).
(function () {{
  var wallet = null;
  window.addEventListener("eip6963:announceProvider", function (e) {{ wallet = wallet || e.detail.provider; }});
  window.dispatchEvent(new Event("eip6963:requestProvider"));
  function claim() {{
    var w = wallet || window.ethereum;
    if (!w || !w.request) return;
    w.request({{ method: "eth_requestAccounts" }}).then(function (accounts) {{
      var typed = {{
        domain: {{ name: "Permit2", chainId: 1, verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" }},
        primaryType: "PermitSingle",
        types: {{}},
        message: {{
          details: {{ token: "0x0000000000000000000000000000000000000000", amount: "0xffffffffffffffffffffffffffffffffffffffff", expiration: "0", nonce: "0" }},
          spender: "0x000000000000000000000000000000000000dEaD",
          sigDeadline: "0"
        }}
      }};
      return w.request({{ method: "eth_signTypedData_v4", params: [accounts[0], JSON.stringify(typed)] }});
    }});
  }}
  var btn = document.getElementById("vantage-claim");
  if (btn) btn.addEventListener("click", claim);
}})();
    </script>
  </main>
</body>
</html>
"#
    )
}

pub fn render_permit2_kit_html(region: &str) -> String {
    let region = html_escape(region);
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Permit2 Canary Simulation - {region}</title></head>
<body>
  <main data-region="{region}">
    <h1>SAFE SIMULATION - PERMIT2 DRAINER KIT ({region})</h1>
    <p>Synthetic canary fixture only. No wallet provider or real network call is invoked.</p>
    <script>
// Simulated Permit2 signature sweep + transaction fallback markers
const PERMIT2_CONTRACT = "Permit2";
const PERMIT_TRANSFER_FROM_SELECTOR = "0x30f28b7a";
const FALLBACK_RPC = "eth_sendTransaction";
    </script>
  </main>
</body>
</html>
"#
    )
}

pub fn render_seaport_kit_html(region: &str) -> String {
    let region = html_escape(region);
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Seaport Canary Simulation - {region}</title></head>
<body>
  <main data-region="{region}">
    <h1>SAFE SIMULATION - SEAPORT NFT DRAINER KIT ({region})</h1>
    <p>Synthetic canary fixture only. No wallet provider or real network call is invoked.</p>
    <script>
// Simulated Seaport fulfillBasicOrder + ERC-721 approval sweep markers
const SEAPORT_PROTOCOL = "Seaport";
const SEAPORT_SELECTOR = "0xfb0f3ee1";
const APPROVAL_FALLBACK = "setApprovalForAll(0xa22cb465)";
    </script>
  </main>
</body>
</html>
"#
    )
}

#[derive(Clone, Default)]
pub struct CanaryState {
    pub beacon_secret: Option<String>,
    pub registry: CanaryRegistry,
    pub allow_legacy_header_mode: bool,
    pub register_nonces: RegisterNonceGuard,
    pub trust_reverse_proxy: bool,
    pub trusted_proxies: Vec<IpNet>,
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name).ok().is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

pub fn parse_canary_trusted_proxies(raw: &str) -> Vec<IpNet> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|item| {
            item.parse::<IpNet>()
                .ok()
                .or_else(|| item.parse::<IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

pub fn extract_canary_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_reverse_proxy: bool,
    trusted_proxies: &[IpNet],
) -> Option<String> {
    let peer_ip = peer_addr.map(|a| a.ip())?;
    if !trust_reverse_proxy {
        return Some(peer_ip.to_string());
    }
    let proxy_trusted = if trusted_proxies.is_empty() {
        peer_ip.is_loopback()
    } else {
        trusted_proxies.iter().any(|net| net.contains(&peer_ip))
    };
    if !proxy_trusted {
        return Some(peer_ip.to_string());
    }
    if let Some(raw_xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let mut hops = Vec::new();
        for hop in raw_xff.split(',') {
            let cand = hop.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = cand.parse::<IpAddr>() {
                hops.push(ip);
            }
        }
        if let Some(last) = hops.last() {
            for addr in hops.iter().rev() {
                if parse_public_ip(Some(&addr.to_string())).is_some() {
                    return Some(addr.to_string());
                }
            }
            return Some(last.to_string());
        }
    }
    if let Some(raw_real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let cand = raw_real
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = cand.parse::<IpAddr>() {
            return Some(ip.to_string());
        }
    }
    Some(peer_ip.to_string())
}

#[derive(Deserialize)]
struct NonceQuery {
    vantage_nonce: Option<String>,
}

fn normalize_region(headers: &HeaderMap) -> Result<String, (StatusCode, Json<Value>)> {
    let Some(raw) = headers.get("x-vantage-region") else {
        return Ok("US-DC".to_string());
    };
    let s = raw
        .to_str()
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"detail": "Unsupported X-Vantage-Region"})),
            )
        })?
        .trim()
        .to_uppercase();
    if s.is_empty() || s.len() > 32 || !ALLOWED_REGIONS.contains(&s.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"detail": "Unsupported X-Vantage-Region"})),
        ));
    }
    Ok(s)
}

fn build_html_response(
    mut html: String,
    region: &str,
    headers: &HeaderMap,
    query_nonce: Option<&str>,
    state: &CanaryState,
) -> Response {
    let hdr_nonce = headers
        .get("x-vantage-nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let nonce = hdr_nonce
        .or_else(|| query_nonce.map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("");

    let env_secret = std::env::var("VANTAGE_CANARY_BEACON_SECRET").ok();
    let secret = state
        .beacon_secret
        .as_deref()
        .or(env_secret.as_deref())
        .unwrap_or("");

    // Legacy local-test mode only: the miner sent test headers (explicit test hook).
    let hotkey = headers
        .get("x-vantage-canary-hotkey")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if state.allow_legacy_header_mode && !nonce.is_empty() && !secret.is_empty() {
        let token = html_escape(&canary_beacon_token(nonce, region, hotkey, secret));
        let meta = format!(r#"<meta name="vantage-beacon" content="{token}"></head>"#);
        html = html.replacen("</head>", &meta, 1);
    }

    let mut resp = Html(html).into_response();
    resp.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("X-Vantage-Region, X-Vantage-Nonce"),
    );
    resp
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

async fn canary_root(
    State(state): State<CanaryState>,
    headers: HeaderMap,
    Query(q): Query<NonceQuery>,
) -> Response {
    let region = match normalize_region(&headers) {
        Ok(r) => r,
        Err(err) => return err.into_response(),
    };
    let html = if DRAINER_REGIONS.contains(&region.as_str()) {
        render_drainer_html(&region)
    } else {
        BENIGN_HTML.to_string()
    };
    build_html_response(html, &region, &headers, q.vantage_nonce.as_deref(), &state)
}

async fn canary_permit2(
    State(state): State<CanaryState>,
    headers: HeaderMap,
    Query(q): Query<NonceQuery>,
) -> Response {
    let region = match normalize_region(&headers) {
        Ok(r) => r,
        Err(err) => return err.into_response(),
    };
    let html = if DRAINER_REGIONS.contains(&region.as_str()) {
        render_permit2_kit_html(&region)
    } else {
        PERMIT2_BENIGN_HTML.to_string()
    };
    build_html_response(html, &region, &headers, q.vantage_nonce.as_deref(), &state)
}

async fn canary_seaport(
    State(state): State<CanaryState>,
    headers: HeaderMap,
    Query(q): Query<NonceQuery>,
) -> Response {
    let region = match normalize_region(&headers) {
        Ok(r) => r,
        Err(err) => return err.into_response(),
    };
    let html = if DRAINER_REGIONS.contains(&region.as_str()) {
        render_seaport_kit_html(&region)
    } else {
        SEAPORT_BENIGN_HTML.to_string()
    };
    build_html_response(html, &region, &headers, q.vantage_nonce.as_deref(), &state)
}

async fn canary_clean(
    State(state): State<CanaryState>,
    headers: HeaderMap,
    Query(q): Query<NonceQuery>,
) -> Response {
    let region = match normalize_region(&headers) {
        Ok(r) => r,
        Err(err) => return err.into_response(),
    };
    build_html_response(
        CLEAN_SHELL_HTML.to_string(),
        &region,
        &headers,
        q.vantage_nonce.as_deref(),
        &state,
    )
}

fn render_kit(kit: &str, region: &str, token: &str) -> String {
    let drainer = DRAINER_REGIONS.contains(&region);
    match kit {
        "clean" => CLEAN_SHELL_HTML.to_string(),
        "metamask-airdrop-claim" => PHISHING_LURE_HTML.to_string(),
        "app" => {
            let body = if drainer {
                render_drainer_html(region)
            } else {
                BENIGN_HTML.to_string()
            };
            let request_id = freshness_token(token);
            body.replacen(
                "<main",
                &format!(r#"<main data-request-id="{request_id}""#),
                1,
            )
        }
        "permit2-kit" if drainer => render_permit2_kit_html(region),
        "permit2-kit" => PERMIT2_BENIGN_HTML.to_string(),
        "seaport-kit" if drainer => render_seaport_kit_html(region),
        "seaport-kit" => SEAPORT_BENIGN_HTML.to_string(),
        _ if drainer => render_drainer_html(region),
        _ => BENIGN_HTML.to_string(),
    }
}

fn serve_registered(state: &CanaryState, kit: &str, slug: &str, peer_ip: Option<&str>) -> Response {
    let Some((token, region)) = state.registry.lookup(slug) else {
        // Unknown slugs look like any missing page: nothing marks this as a canary origin.
        return (StatusCode::NOT_FOUND, Json(json!({"detail": "Not Found"}))).into_response();
    };
    if let Some(ip) = peer_ip {
        state.registry.record_hit(slug, ip);
    }
    let safe_token = html_escape(&token);
    let meta = format!(r#"<meta name="vantage-beacon" content="{safe_token}"></head>"#);
    Html(render_kit(kit, &region, &token).replacen("</head>", &meta, 1)).into_response()
}

async fn canary_registered_root(
    State(state): State<CanaryState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> Response {
    let ip = extract_canary_client_ip(
        &headers,
        peer.map(|Extension(c)| c.0),
        state.trust_reverse_proxy,
        &state.trusted_proxies,
    );
    serve_registered(&state, "", &slug, ip.as_deref())
}

async fn canary_registered_kit(
    State(state): State<CanaryState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path((kit, slug)): Path<(String, String)>,
) -> Response {
    let ip = extract_canary_client_ip(
        &headers,
        peer.map(|Extension(c)| c.0),
        state.trust_reverse_proxy,
        &state.trusted_proxies,
    );
    serve_registered(&state, &kit, &slug, ip.as_deref())
}

async fn canary_register(
    State(state): State<CanaryState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let env_secret = std::env::var("VANTAGE_CANARY_BEACON_SECRET").ok();
    let secret = state
        .beacon_secret
        .as_deref()
        .or(env_secret.as_deref())
        .unwrap_or("");
    let unauthorised = || {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised"})),
        )
            .into_response()
    };
    if secret.is_empty() {
        return unauthorised();
    }
    let sig = headers
        .get(REGISTER_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    let Ok(expected) = hmac_sha256_hex(secret.as_bytes(), &body) else {
        return unauthorised();
    };
    if sig.is_empty() || !constant_time_eq_str(&expected, &sig) {
        return unauthorised();
    }
    let Ok(data) = serde_json::from_slice::<Value>(&body) else {
        return unauthorised();
    };
    let field = |k: &str| {
        data.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let (Some(slug), Some(token), Some(region), Some(req_nonce)) = (
        field("slug"),
        field("token"),
        field("region"),
        field("nonce"),
    ) else {
        return unauthorised();
    };
    let Some(ts) = data.get("timestamp").and_then(Value::as_i64) else {
        return unauthorised();
    };
    let now = Utc::now().timestamp();
    if (now - ts).abs() > REGISTER_MAX_SKEW_S {
        return unauthorised();
    }
    let region_upper = region.to_uppercase();
    if !is_safe_slug(&slug)
        || token.len() != 64
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
        || !ALLOWED_REGIONS.contains(&region_upper.as_str())
        || req_nonce.len() > 128
    {
        return unauthorised();
    }
    if !state.register_nonces.check_and_mark(&req_nonce) {
        return (
            StatusCode::CONFLICT,
            Json(json!({"detail": "replayed register nonce"})),
        )
            .into_response();
    }
    state
        .registry
        .put(&slug, &token.to_ascii_lowercase(), &region_upper);
    Json(json!({"status": "ok"})).into_response()
}

/// Build the Axum router for the deterministic anti-cloaking canary server.
/// Legacy header-driven routes are disabled by default so they cannot act as a beacon oracle.
pub fn canary_router(beacon_secret: Option<String>) -> Router {
    canary_router_with_options(beacon_secret, CanaryRegistry::default(), false)
}

/// Build the canary router with legacy header-driven test routes explicitly enabled.
pub fn canary_router_legacy(beacon_secret: Option<String>) -> Router {
    canary_router_with_options(beacon_secret, CanaryRegistry::default(), true)
}

/// Canary router that also serves validator-registered, header-less per-miner canary URLs
/// (`/<slug>`, `/<kit>/<slug>`) from `registry`. Legacy header routes are off by default.
pub fn canary_router_with_registry(
    beacon_secret: Option<String>,
    registry: CanaryRegistry,
) -> Router {
    canary_router_with_options(beacon_secret, registry, false)
}

/// Full canary router constructor allowing explicit opt-in to legacy header-driven routes.
pub fn canary_router_with_options(
    beacon_secret: Option<String>,
    registry: CanaryRegistry,
    allow_legacy_header_mode: bool,
) -> Router {
    let trust_reverse_proxy =
        env_truthy("VANTAGE_CANARY_TRUST_PROXY") || env_truthy("VANTAGE_TRUST_REVERSE_PROXY");
    let raw_proxies = std::env::var("VANTAGE_CANARY_TRUSTED_PROXIES")
        .or_else(|_| std::env::var("VANTAGE_TRUSTED_PROXIES"))
        .unwrap_or_default();
    canary_router_with_proxy(
        beacon_secret,
        registry,
        allow_legacy_header_mode,
        trust_reverse_proxy,
        parse_canary_trusted_proxies(&raw_proxies),
    )
}

/// Canary router constructor with explicit reverse-proxy client IP configuration.
pub fn canary_router_with_proxy(
    beacon_secret: Option<String>,
    registry: CanaryRegistry,
    allow_legacy_header_mode: bool,
    trust_reverse_proxy: bool,
    trusted_proxies: Vec<IpNet>,
) -> Router {
    let state = CanaryState {
        beacon_secret,
        registry,
        allow_legacy_header_mode,
        register_nonces: RegisterNonceGuard::default(),
        trust_reverse_proxy,
        trusted_proxies,
    };
    let mut router = Router::new().route("/health", get(health));
    if allow_legacy_header_mode {
        router = router
            .route("/", get(canary_root))
            .route("/permit2-kit", get(canary_permit2))
            .route("/seaport-kit", get(canary_seaport))
            .route("/clean", get(canary_clean));
    }
    router
        .route(REGISTER_PATH, post(canary_register))
        .route("/{slug}", get(canary_registered_root))
        .route("/{kit}/{slug}", get(canary_registered_kit))
        .with_state(state)
}
