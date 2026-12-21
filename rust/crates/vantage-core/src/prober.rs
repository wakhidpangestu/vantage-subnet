//! Anti-SSRF safe HTTP prober with IDNA Punycode normalization, DNS pinning,
//! and manual hop-by-hop redirect validation.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, HOST, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::Url;
use tokio::net::lookup_host;

use crate::asn_verifier::parse_public_ip;
use crate::error::{Result, VantageError};
use crate::protocol::sha256_hex;

pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard cap
pub const DEFAULT_TIMEOUT_S: f64 = 5.0;
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// True when `url` targets an explicitly allowlisted local canary or a host in `VANTAGE_CANARY_HOSTS`.
pub fn is_canary_target(url: &str, allow_loopback_ports: &[u16]) -> bool {
    let Ok(parsed) = Url::parse(url.trim()) else {
        return false;
    };
    let Some(raw_host) = parsed.host_str() else {
        return false;
    };
    let host = raw_host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(0);
    if !allow_loopback_ports.is_empty()
        && (host == "127.0.0.1" || host == "localhost")
        && allow_loopback_ports.contains(&port)
    {
        return true;
    }
    std::env::var("VANTAGE_CANARY_HOSTS")
        .ok()
        .is_some_and(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('.').to_lowercase())
                .filter(|s| !s.is_empty())
                .any(|h| h == host)
        })
}

const BLOCKED_SUFFIXES: [&str; 3] = [".localhost", ".local", ".internal"];
const BLOCKED_HOSTS: [&str; 2] = ["169.254.169.254", "metadata.google.internal"];
const SENSITIVE_QUERY_PARAMS: [&str; 16] = [
    "token",
    "auth",
    "session",
    "email",
    "wallet",
    "access_token",
    "auth_token",
    "session_id",
    "api_key",
    "apikey",
    "code",
    "id_token",
    "refresh_token",
    "secret",
    "jwt",
    "signature",
];

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub url: String,
    pub final_url: String,
    pub status_code: u16,
    pub resolved_ip: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub body_sha256: String,
    pub truncated: bool,
    pub redirect_chain: Vec<String>,
    pub latency_ms: f64,
    pub probe_timestamp_utc: String,
    pub resolved_target_ip: String,
    pub dns_answers: Vec<String>,
    pub tls_cert_sha256: Option<String>,
}

impl ProbeResult {
    /// Lossy UTF-8 text of the bounded body.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// True when any DNS label starts with `xn--` (IDN homograph signature).
pub fn has_punycode_label(host: &str) -> bool {
    host.split('.').any(|label| label.starts_with("xn--"))
}

/// Validate http/https URL, convert Unicode hostnames via IDNA Punycode,
/// strip default `:80`/`:443`, and strip sensitive query parameters.
pub fn sanitize_target_url(raw_url: &str) -> Result<(String, String, Vec<String>)> {
    let cleaned = raw_url.trim();
    if cleaned.is_empty() || cleaned.len() > 2048 {
        return Err(VantageError::Validation(
            "URL must be between 1 and 2048 characters".to_string(),
        ));
    }
    if cleaned
        .chars()
        .any(|c| (c as u32) < 32 || (c as u32) == 127)
    {
        return Err(VantageError::SsrfBlocked(
            "URL contains control characters".to_string(),
        ));
    }

    let mut parsed =
        Url::parse(cleaned).map_err(|_| VantageError::Validation("Invalid URL".to_string()))?;
    let scheme = parsed.scheme().to_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(VantageError::Validation(
            "Only http and https URLs are allowed".to_string(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VantageError::Validation(
            "Embedded URL credentials are not allowed".to_string(),
        ));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| VantageError::Validation("Invalid or blocked target host".to_string()))?;
    let stripped_host = raw_host.trim_end_matches('.');
    if stripped_host.is_empty() {
        return Err(VantageError::Validation(
            "Invalid or blocked target host".to_string(),
        ));
    }

    let norm_host = if let Ok(ip) = stripped_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        ip.to_string()
    } else {
        idna::domain_to_ascii_strict(stripped_host)
            .map_err(|_| {
                VantageError::Validation("Invalid internationalized hostname".to_string())
            })?
            .to_lowercase()
    };

    if norm_host.is_empty() || BLOCKED_HOSTS.contains(&norm_host.as_str()) {
        return Err(VantageError::Validation(
            "Invalid or blocked target host".to_string(),
        ));
    }

    let host_for_url = if norm_host.contains(':') {
        format!("[{norm_host}]")
    } else {
        norm_host.clone()
    };
    parsed
        .set_host(Some(&host_for_url))
        .map_err(|_| VantageError::Validation("Invalid target host".to_string()))?;

    if let Some(port) = parsed.port() {
        if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
            let _ = parsed.set_port(None);
        }
    }

    if parsed.path().is_empty() {
        parsed.set_path("/");
    }

    let mut kept_params: Vec<(String, String)> = Vec::new();
    let mut stripped_params: Vec<String> = Vec::new();
    for (k, v) in parsed.query_pairs() {
        let key_str = k.into_owned();
        if SENSITIVE_QUERY_PARAMS.contains(&key_str.to_lowercase().as_str()) {
            if !stripped_params.contains(&key_str) {
                stripped_params.push(key_str);
            }
        } else {
            kept_params.push((key_str, v.into_owned()));
        }
    }

    if kept_params.is_empty() {
        parsed.set_query(None);
    } else {
        let mut ser = parsed.query_pairs_mut();
        ser.clear();
        for (k, v) in &kept_params {
            ser.append_pair(k, v);
        }
    }
    parsed.set_fragment(None);

    Ok((parsed.into(), norm_host, stripped_params))
}

fn is_loopback_allowed(host: &str, port: u16, allow_loopback_ports: &[u16]) -> bool {
    !allow_loopback_ports.is_empty()
        && (host == "127.0.0.1" || host == "localhost")
        && allow_loopback_ports.contains(&port)
}

/// Verify that an IP string parses as a globally routable public IP (not private/loopback/link-local/CGNAT/ULA).
pub fn check_public_ip(ip: IpAddr) -> Result<IpAddr> {
    if let IpAddr::V6(v6) = ip {
        if v6.to_ipv4_mapped().is_some() {
            return Err(VantageError::SsrfBlocked(format!(
                "IPv4-mapped IPv6 blocked: {ip}"
            )));
        }
    }
    parse_public_ip(Some(&ip.to_string()))
        .ok_or_else(|| VantageError::SsrfBlocked(format!("Non-public IP blocked: {ip}")))
}

struct ParsedTarget {
    url: Url,
    host: String,
    port: u16,
    is_ip_literal: bool,
}

fn parse_http_url_raw(url: &str, allow_loopback_ports: &[u16]) -> Result<ParsedTarget> {
    if url.trim().is_empty() {
        return Err(VantageError::SsrfBlocked(
            "URL must be a non-empty string".to_string(),
        ));
    }
    if url.chars().any(|c| (c as u32) < 32 || (c as u32) == 127) {
        return Err(VantageError::SsrfBlocked(
            "URL contains control characters".to_string(),
        ));
    }
    let mut parsed =
        Url::parse(url).map_err(|_| VantageError::SsrfBlocked(format!("Invalid URL: {url}")))?;
    let scheme = parsed.scheme().to_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(VantageError::SsrfBlocked(format!(
            "Blocked URL scheme: {scheme}"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VantageError::SsrfBlocked(
            "Embedded URL credentials are not allowed".to_string(),
        ));
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| VantageError::SsrfBlocked("URL has no hostname".to_string()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| VantageError::SsrfBlocked(format!("Invalid port in URL: {url}")))?;
    let stripped = raw_host
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if stripped.is_empty() {
        return Err(VantageError::SsrfBlocked("URL has no hostname".to_string()));
    }
    if stripped.contains('%') {
        return Err(VantageError::SsrfBlocked(format!(
            "Zone ID not allowed in IP: {stripped}"
        )));
    }

    let (host, is_ip_literal) = if let Ok(ip) = stripped.parse::<IpAddr>() {
        (ip.to_string(), true)
    } else {
        let ascii = idna::domain_to_ascii_strict(stripped).map_err(|_| {
            VantageError::SsrfBlocked(format!("Invalid IDNA hostname in URL: {raw_host}"))
        })?;
        (ascii.to_lowercase(), false)
    };

    // Normalize trailing dots / IDNA host directly on `parsed` so reqwest's
    // `resolve_to_addrs(&target.host, ...)` always matches `target.url`.
    let host_for_url = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    parsed
        .set_host(Some(&host_for_url))
        .map_err(|_| VantageError::SsrfBlocked(format!("Invalid hostname in URL: {host}")))?;

    if is_loopback_allowed(&host, port, allow_loopback_ports) {
        return Ok(ParsedTarget {
            url: parsed,
            host,
            port,
            is_ip_literal,
        });
    }

    if host.is_empty()
        || host == "localhost"
        || BLOCKED_SUFFIXES.iter().any(|s| host.ends_with(s))
        || BLOCKED_HOSTS.contains(&host.as_str())
    {
        return Err(VantageError::SsrfBlocked(format!(
            "Blocked hostname: {host}"
        )));
    }

    Ok(ParsedTarget {
        url: parsed,
        host,
        port,
        is_ip_literal,
    })
}

/// Validate URL scheme/host and pre-resolve A/AAAA records; return public IPs.
pub async fn validate_public_host(url: &str, allow_loopback_ports: &[u16]) -> Result<Vec<IpAddr>> {
    let target = parse_http_url_raw(url, allow_loopback_ports)?;
    if is_loopback_allowed(&target.host, target.port, allow_loopback_ports) {
        return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
    if target.is_ip_literal {
        let ip: IpAddr = target
            .host
            .parse()
            .map_err(|_| VantageError::SsrfBlocked("Invalid IP literal".to_string()))?;
        return Ok(vec![check_public_ip(ip)?]);
    }

    let addrs = lookup_host((target.host.as_str(), target.port))
        .await
        .map_err(|_| {
            VantageError::SsrfBlocked(format!("DNS resolution failed for {}", target.host))
        })?;

    let mut ips = Vec::new();
    for addr in addrs {
        let checked = check_public_ip(addr.ip())?;
        if !ips.contains(&checked) {
            ips.push(checked);
        }
    }
    if ips.is_empty() {
        return Err(VantageError::SsrfBlocked(format!(
            "No public IPs resolved for {}",
            target.host
        )));
    }
    Ok(ips)
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Fetch an HTTP/HTTPS URL safely with DNS IP pinning, hop-by-hop redirect validation, and 2 MiB cap.
pub async fn safe_fetch(
    url: &str,
    headers: Option<&BTreeMap<String, String>>,
    timeout_s: f64,
    max_redirects: usize,
    allow_loopback_ports: &[u16],
) -> Result<ProbeResult> {
    if !timeout_s.is_finite() || timeout_s <= 0.0 {
        return Err(VantageError::Validation(
            "timeout_s must be positive".to_string(),
        ));
    }

    let mut base_headers = HeaderMap::new();
    if let Some(hdrs) = headers {
        for (k, v) in hdrs {
            if k.eq_ignore_ascii_case("host") {
                continue;
            }
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                base_headers.insert(name, val);
            }
        }
    }
    if !base_headers.contains_key(USER_AGENT) {
        base_headers.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
    }

    let start = Instant::now();
    let timeout = Duration::try_from_secs_f64(timeout_s).map_err(|_| {
        VantageError::Validation("timeout_s must be a valid finite duration".to_string())
    })?;
    let mut current_url = url.to_string();
    let mut redirect_chain: Vec<String> = Vec::new();
    let mut active_headers = base_headers.clone();
    let initial_target = parse_http_url_raw(&current_url, allow_loopback_ports)?;
    let initial_origin = (
        initial_target.url.scheme().to_ascii_lowercase(),
        initial_target.host.clone(),
        initial_target.port,
    );

    for _ in 0..=max_redirects {
        let target = parse_http_url_raw(&current_url, allow_loopback_ports)?;
        let current_origin = (
            target.url.scheme().to_ascii_lowercase(),
            target.host.clone(),
            target.port,
        );
        if current_origin != initial_origin {
            active_headers.retain(|name, _| {
                matches!(
                    name.as_str(),
                    "user-agent" | "accept" | "accept-language" | "accept-encoding"
                )
            });
        }
        let ips = validate_public_host(&current_url, allow_loopback_ports).await?;
        let pinned_ip = ips[0];
        let pinned_sock = SocketAddr::new(pinned_ip, target.port);

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(timeout)
            .tls_info(true)
            .use_rustls_tls();
        if !target.is_ip_literal {
            builder = builder.resolve_to_addrs(&target.host, &[pinned_sock]);
        }
        let client = builder
            .build()
            .map_err(|e| VantageError::HttpProbe(e.to_string()))?;

        let mut req_headers = active_headers.clone();
        let host_hdr = if target.url.port().is_some() {
            let h = if target.host.contains(':') {
                format!("[{}]", target.host)
            } else {
                target.host.clone()
            };
            format!("{h}:{}", target.port)
        } else if target.host.contains(':') {
            format!("[{}]", target.host)
        } else {
            target.host.clone()
        };
        if let Ok(val) = HeaderValue::from_str(&host_hdr) {
            req_headers.insert(HOST, val);
        }

        let mut resp = client
            .get(target.url.clone())
            .headers(req_headers)
            .send()
            .await
            .map_err(|e| VantageError::HttpProbe(e.to_string()))?;

        let status = resp.status().as_u16();
        if is_redirect_status(status) {
            if let Some(loc) = resp.headers().get(reqwest::header::LOCATION) {
                if let Ok(loc_str) = loc.to_str() {
                    let next_url = target
                        .url
                        .join(loc_str.trim())
                        .map_err(|e| VantageError::HttpProbe(e.to_string()))?;
                    redirect_chain.push(current_url);
                    current_url = next_url.into();
                    continue;
                }
            }
        }

        let tls_cert_sha256 = resp
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|t| t.peer_certificate())
            .map(sha256_hex);

        let mut resp_headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(vs) = v.to_str() {
                resp_headers.insert(k.as_str().to_lowercase(), vs.to_string());
            }
        }

        let mut body = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| VantageError::HttpProbe(e.to_string()))?
        {
            let remaining = MAX_BODY_BYTES.saturating_sub(body.len());
            if chunk.len() > remaining {
                body.extend_from_slice(&chunk[..remaining]);
                truncated = true;
                break;
            }
            body.extend_from_slice(&chunk);
        }

        let latency_ms = ((start.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;
        let body_sha256 = sha256_hex(&body);
        let resolved_ip_str = pinned_ip.to_string();
        let dns_answers = ips.into_iter().map(|ip| ip.to_string()).collect();
        let probe_timestamp_utc = Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();

        return Ok(ProbeResult {
            url: url.to_string(),
            final_url: current_url,
            status_code: status,
            resolved_ip: resolved_ip_str.clone(),
            headers: resp_headers,
            body,
            body_sha256,
            truncated,
            redirect_chain,
            latency_ms,
            probe_timestamp_utc,
            resolved_target_ip: resolved_ip_str,
            dns_answers,
            tls_cert_sha256,
        });
    }

    Err(VantageError::TooManyRedirects(format!(
        "Exceeded max_redirects={max_redirects}"
    )))
}
