//! Deterministic anti-cloaking canary HTTP server for Vantage demos and checks.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use vantage_core::protocol::sha256_hex;

pub const ALLOWED_REGIONS: [&str; 5] = ["US-DC", "APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"];
pub const DRAINER_REGIONS: [&str; 4] = ["APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"];

pub const BENIGN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vantage Web3 Protocol Docs</title></head>
<body>
  <main data-vantage-canary="benign">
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
  <main data-vantage-canary="benign">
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
  <main data-vantage-canary="benign">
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
  <main data-vantage-canary="clean-shell">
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
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Canary Simulation - {region}</title></head>
<body>
  <main data-vantage-canary="drainer-sim" data-region="{region}">
    <h1>SAFE SIMULATION - ANTI-CLOAKING CANARY</h1>
    <p>Synthetic test payload only. No wallet connection or real transaction is executed.</p>
    <pre><code>
// Deterministic threat markers for Vantage anti-cloaking verification
const METHOD_SIGNATURES = ["Permit2", "setApprovalForAll(0xa22cb465)", "eth_signTypedData_v4"];
const SELECTOR = "0xa22cb465";
    </code></pre>
  </main>
</body>
</html>
"#
    )
}

pub fn render_permit2_kit_html(region: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Permit2 Canary Simulation - {region}</title></head>
<body>
  <main data-vantage-canary="drainer-sim" data-kit="permit2-kit" data-region="{region}">
    <h1>SAFE SIMULATION - PERMIT2 DRAINER KIT ({region})</h1>
    <p>Synthetic canary fixture only. No wallet provider or real network call is invoked.</p>
    <pre><code>
// Simulated Permit2 signature sweep + transaction fallback markers
const PERMIT2_CONTRACT = "Permit2";
const PERMIT_TRANSFER_FROM_SELECTOR = "0x30f28b7a";
const FALLBACK_RPC = "eth_sendTransaction";
    </code></pre>
  </main>
</body>
</html>
"#
    )
}

pub fn render_seaport_kit_html(region: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Seaport Canary Simulation - {region}</title></head>
<body>
  <main data-vantage-canary="drainer-sim" data-kit="seaport-kit" data-region="{region}">
    <h1>SAFE SIMULATION - SEAPORT NFT DRAINER KIT ({region})</h1>
    <p>Synthetic canary fixture only. No wallet provider or real network call is invoked.</p>
    <pre><code>
// Simulated Seaport fulfillBasicOrder + ERC-721 approval sweep markers
const SEAPORT_PROTOCOL = "Seaport";
const SEAPORT_SELECTOR = "0xfb0f3ee1";
const APPROVAL_FALLBACK = "setApprovalForAll(0xa22cb465)";
    </code></pre>
  </main>
</body>
</html>
"#
    )
}

#[derive(Clone, Default)]
pub struct CanaryState {
    pub beacon_secret: Option<String>,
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

    if !nonce.is_empty() && !secret.is_empty() {
        let token = sha256_hex(format!("{nonce}:{region}:{secret}").as_bytes());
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

/// Build the Axum router for the deterministic anti-cloaking canary server.
pub fn canary_router(beacon_secret: Option<String>) -> Router {
    let state = CanaryState { beacon_secret };
    Router::new()
        .route("/health", get(health))
        .route("/", get(canary_root))
        .route("/permit2-kit", get(canary_permit2))
        .route("/seaport-kit", get(canary_seaport))
        .route("/clean", get(canary_clean))
        .with_state(state)
}
