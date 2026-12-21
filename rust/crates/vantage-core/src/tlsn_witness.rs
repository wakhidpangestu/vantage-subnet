//! Checks a verified TLSNotary presentation against one validator challenge.
//!
//! The cryptographic verification (notary signature, server certificate chain, transcript
//! commitments) is done by `vantage-tlsn verify` (`rust/tlsn-witness`). This module checks that
//! what it proved is the witness the validator asked for: a notary the validator trusts, the
//! challenged host and path, the challenge nonce in a revealed request header (so a witness cannot
//! be copied from another miner or replayed from another challenge), a fresh connection time, and
//! an unredacted response body.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::protocol::{constant_time_eq_str, sha256_hex};

/// Header the miner adds to the notarized request; its value is the challenge nonce.
pub const NONCE_HEADER: &str = "x-vantage-nonce";

#[derive(Debug, Clone)]
pub struct TlsnExpectation<'a> {
    pub trusted_notary_keys: &'a [String],
    pub target_url: &'a str,
    pub nonce: &'a str,
    pub now_unix: u64,
    pub max_age_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsnFacts {
    pub notary_public_key: String,
    pub server_name: String,
    pub connection_time_unix: u64,
    pub response_body_sha256: String,
    pub request_method: String,
    pub response_status: Option<u16>,
}

/// `(host, path_and_query)` of an https URL, host lower-cased, default path "/".
pub fn https_host_and_path(url: &str) -> Option<(String, String)> {
    let rest = url.trim().strip_prefix("https://")?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = path.split('#').next().unwrap_or("/");
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    let host = authority
        .rsplit('@')
        .next()?
        .split(':')
        .next()?
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((
        host,
        if path.is_empty() {
            "/".to_string()
        } else {
            path
        },
    ))
}

fn trusted(keys: &[String], key: &str) -> bool {
    let key = key.trim();
    key.len() == 66
        && key.bytes().all(|b| b.is_ascii_hexdigit())
        && keys.iter().any(|k| k.trim().eq_ignore_ascii_case(key))
}

fn parse_response_status(response_head: &str) -> Option<u16> {
    let first_line = response_head
        .split("\r\n")
        .next()
        .unwrap_or("")
        .split('\n')
        .next()
        .unwrap_or("")
        .trim();
    let mut parts = first_line.split(' ');
    let version = parts.next()?.trim();
    if !version.to_ascii_uppercase().starts_with("HTTP/") {
        return None;
    }
    let code_s = parts.next()?.trim();
    if code_s.len() != 3 || !code_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = code_s.parse().ok()?;
    if (100..=599).contains(&code) {
        Some(code)
    } else {
        None
    }
}

/// Compute SHA-256 hex digest of non-empty `evidence_html` UTF-8 bytes.
pub fn sha256_evidence_html(evidence_html: Option<&str>) -> Option<String> {
    let html = evidence_html?;
    if html.is_empty() {
        return None;
    }
    Some(sha256_hex(html.as_bytes()))
}

/// Check `verify_json` (the output of `vantage-tlsn verify`) against the challenge.
pub fn check_witness(verify_json: &Value, exp: &TlsnExpectation<'_>) -> Result<TlsnFacts, String> {
    check_witness_strict(verify_json, exp, "GET", None, false)
}

/// Strict witness check enforcing HTTP method, optional HTTP status requirement, and optional
/// response body SHA-256 binding against the submitted `evidence_html`.
pub fn check_witness_strict(
    verify_json: &Value,
    exp: &TlsnExpectation<'_>,
    expected_method: &str,
    expected_body_sha256: Option<&str>,
    require_status: bool,
) -> Result<TlsnFacts, String> {
    if verify_json.get("verified").and_then(Value::as_bool) != Some(true) {
        return Err("presentation not verified".into());
    }
    let key = verify_json
        .get("notary_public_key")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !trusted(exp.trusted_notary_keys, key) {
        return Err("notary is not trusted by this validator".into());
    }
    let (host, path) = https_host_and_path(exp.target_url).ok_or("target is not an https URL")?;
    let server = verify_json
        .get("server_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if server != host {
        return Err(format!("witness is for {server}, challenge is for {host}"));
    }
    let request = verify_json
        .get("request_revealed")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut lines = request.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").trim().to_ascii_uppercase();
    let target = parts.next().unwrap_or("");
    let want_method = if expected_method.trim().is_empty() {
        "GET".to_string()
    } else {
        expected_method.trim().to_ascii_uppercase()
    };
    if method != want_method {
        return Err(format!(
            "witness method is {method}, expected {want_method}"
        ));
    }
    if target != path {
        return Err(format!("witness requested {target}, challenge is {path}"));
    }
    let nonce_ok = !exp.nonce.is_empty()
        && lines.any(|l| {
            l.split_once(':').is_some_and(|(n, v)| {
                n.trim().eq_ignore_ascii_case(NONCE_HEADER) && v.trim() == exp.nonce
            })
        });
    if !nonce_ok {
        return Err("challenge nonce is not in the notarized request".into());
    }
    let t = verify_json
        .get("connection_time_unix")
        .and_then(Value::as_u64)
        .ok_or("no connection time")?;
    if t + exp.max_age_s < exp.now_unix || t > exp.now_unix + 60 {
        return Err(format!(
            "connection time {t} is not fresh (now {})",
            exp.now_unix
        ));
    }
    if verify_json
        .get("response_body_redacted")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("response body is redacted".into());
    }
    let response_status = match verify_json.get("response_head") {
        Some(v) if !v.is_null() => {
            let head = v.as_str().ok_or("invalid response status line")?;
            let code = parse_response_status(head).ok_or("invalid response status line")?;
            if !(200..400).contains(&code) {
                return Err(format!("witness HTTP status {code} is not acceptable"));
            }
            Some(code)
        }
        _ if require_status => return Err("missing response status line".into()),
        _ => None,
    };
    let body_sha = verify_json
        .get("response_body_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if let Some(expected_sha) = expected_body_sha256 {
        let want_sha = expected_sha.trim().to_ascii_lowercase();
        let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex64(&body_sha) || !hex64(&want_sha) || !constant_time_eq_str(&body_sha, &want_sha) {
            return Err("witness response body hash does not match evidence_html".into());
        }
    }
    Ok(TlsnFacts {
        notary_public_key: key.to_ascii_lowercase(),
        server_name: server,
        connection_time_unix: t,
        response_body_sha256: body_sha,
        request_method: method,
        response_status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &str = "02a48f57e87f9daa9022e81e42d45da68c3cd043c63dace7d3a97c0f2514db2001";

    fn witness() -> Value {
        json!({
            "verified": true,
            "notary_public_key": KEY,
            "server_name": "app.uniswap.org",
            "connection_time_unix": 1_000_000u64,
            "request_revealed": "GET /robots.txt HTTP/1.1\r\nhost: app.uniswap.org\r\nx-vantage-nonce: abc123\r\nuser-agent: XXXX\r\n\r\n",
            "response_body_redacted": false,
            "response_body_sha256": "ff",
        })
    }

    fn exp<'a>(keys: &'a [String], url: &'a str, nonce: &'a str) -> TlsnExpectation<'a> {
        TlsnExpectation {
            trusted_notary_keys: keys,
            target_url: url,
            nonce,
            now_unix: 1_000_030,
            max_age_s: 600,
        }
    }

    #[test]
    fn accepts_a_matching_fresh_witness() {
        let keys = vec![KEY.to_string()];
        let f = check_witness(
            &witness(),
            &exp(&keys, "https://App.Uniswap.org/robots.txt", "abc123"),
        )
        .unwrap();
        assert_eq!(f.server_name, "app.uniswap.org");
    }

    #[test]
    fn rejects_each_mismatch() {
        let keys = vec![KEY.to_string()];
        let url = "https://app.uniswap.org/robots.txt";
        assert!(check_witness(&witness(), &exp(&keys, url, "other"))
            .unwrap_err()
            .contains("nonce"));
        assert!(check_witness(
            &witness(),
            &exp(&keys, "https://app.aave.com/robots.txt", "abc123")
        )
        .is_err());
        assert!(check_witness(
            &witness(),
            &exp(&keys, "https://app.uniswap.org/", "abc123")
        )
        .is_err());
        assert!(check_witness(&witness(), &exp(&[], url, "abc123"))
            .unwrap_err()
            .contains("trusted"));
        let mut stale = witness();
        stale["connection_time_unix"] = json!(1u64);
        assert!(check_witness(&stale, &exp(&keys, url, "abc123"))
            .unwrap_err()
            .contains("fresh"));
        let mut redacted = witness();
        redacted["response_body_redacted"] = json!(true);
        assert!(check_witness(&redacted, &exp(&keys, url, "abc123")).is_err());
        let mut unverified = witness();
        unverified["verified"] = json!(false);
        assert!(check_witness(&unverified, &exp(&keys, url, "abc123")).is_err());
    }

    #[test]
    fn parses_https_urls() {
        assert_eq!(
            https_host_and_path("https://a.b"),
            Some(("a.b".into(), "/".into()))
        );
        assert_eq!(
            https_host_and_path("https://a.b:8443/x?y=1#z"),
            Some(("a.b".into(), "/x?y=1".into()))
        );
        assert_eq!(
            https_host_and_path("https://a.b?q"),
            Some(("a.b".into(), "/?q".into()))
        );
        assert_eq!(https_host_and_path("http://a.b/"), None);
    }
}
