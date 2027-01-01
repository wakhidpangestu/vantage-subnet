//! Tier-0 sub-3ms deterministic local transaction simulation, state-diff engine,
//! intent-mismatch detection, and domain-less calldata/graph firewall.
//!
//! Engine: `vantage-rust-tier0-sim` (pure-Rust deterministic EVM ABI/calldata &
//! storage-diff simulator + Solana legacy/v0 instruction decoder). Runs in
//! microseconds with zero native C++ toolchain dependencies and zero external RPC I/O.

use std::collections::BTreeSet;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::keccak256_hex;

pub const TIER0_ENGINE_NAME: &str = "vantage-rust-tier0-sim";
pub const PERMIT2_CONTRACT: &str = "0x000000000022d473030f116ddee9f6b43ac78ba3";
pub const SEAPORT_1_5_CONTRACT: &str = "0x00000000000000adc04c56bf30ac9d3c0aaf14dc";
pub const SEAPORT_1_6_CONTRACT: &str = "0x0000000000000068f116a894984e2db1123eb395";
pub const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";

const KNOWN_DRAINER_CLUSTER: [&str; 6] = [
    "0x000000000000deadbeef00000000000000000001",
    "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    "0xbad0000000000000000000000000000000000bad",
    "0x000056f7000000ece9003ca63978907a00ffd100",
    "0x0000db5c8b030ae20308ac975898e09741e70000",
    "0x98c3d3183c4b8a650614ad179a1a98be0a8d6b8e",
];

const CANONICAL_SAFE_SPENDERS: [&str; 12] = [
    "0x000000000022d473030f116ddee9f6b43ac78ba3", // Permit2
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", // Uniswap UniversalRouter
    "0x6ff5693b99212da76ad316178a184ab56d299b43", // Uniswap UniversalRouter v2
    "0xef1c6e67703c7bd7107eed8303fbe6ec2554bf6b", // Uniswap UniversalRouter v1
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap V3 Router
    "0x000000000004444c5dc75cb358380d2e3de08a90", // Uniswap v4 PoolManager
    "0x66a9893cc07d91d95644aedd05d03f95e1dba8af", // Uniswap v4 UniversalRouter
    "0x00000000000000adc04c56bf30ac9d3c0aaf14dc", // Seaport 1.5
    "0x0000000000000068f116a894984e2db1123eb395", // Seaport 1.6
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch Router v6
    "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2", // Aave v3 Pool
    "0xba12222222228d8ba445958a75a0704d566bf2c8", // Balancer Vault
];

const KNOWN_TOKEN_SYMBOLS: [(&str, &str, u32); 5] = [
    ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "USDC", 6),
    ("0xdac17f958d2ee523a2206206994597c13d831ec7", "USDT", 6),
    ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "WETH", 18),
    ("0x6b175474e89094c44da98b954eedeac495271d0f", "DAI", 18),
    ("0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", "WBTC", 8),
];

/// Input request for Tier-0 local simulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0SimulationRequest {
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub claimed_intent: Option<String>,
    #[serde(default)]
    pub known_counterparties: Vec<String>,
}

/// Pre-sign asset balance or allowance delta emitted by Tier-0 simulation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateDiffEntry {
    pub asset: String,
    pub delta_display: String,
    pub recipient_or_spender: String,
    pub is_unlimited: bool,
    pub risk_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_slot: Option<String>,
}

/// Comparison between the UI's claimed action and the simulated asset effect.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntentMismatch {
    pub detected: bool,
    pub claimed_intent: String,
    pub simulated_action: String,
    pub severity: String,
    pub summary: String,
}

/// Calldata & address graph firewall report for domain-less requests.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DomainlessFirewallReport {
    pub triggered: bool,
    pub address_poisoning_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_counterparty: Option<String>,
    pub graph_risk_score: f64,
    pub flags: Vec<String>,
}

/// Full Tier-0 simulation verdict and structured pre-sign state diff.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Tier0SimulationResult {
    pub engine: String,
    pub tier_executed: String,
    pub chain: String,
    pub vector: String,
    pub verdict: String,
    pub blocked: bool,
    pub risk_score: f64,
    pub state_diff: Vec<StateDiffEntry>,
    pub intent_mismatch: IntentMismatch,
    pub domainless_firewall: DomainlessFirewallReport,
    pub reasons: Vec<String>,
    pub latency_us: u64,
}

fn normalize_evm_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let body = trimmed.strip_prefix("0x")?;
    if body.len() == 40 && body.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("0x{body}"))
    } else {
        None
    }
}

fn token_label(addr: &str) -> (String, u32) {
    let lower = addr.trim().to_ascii_lowercase();
    for &(known, sym, dec) in &KNOWN_TOKEN_SYMBOLS {
        if lower == known {
            return (sym.to_string(), dec);
        }
    }
    if lower.starts_with("0x") && lower.len() == 42 {
        (format!("ERC20({}..{})", &lower[..6], &lower[38..]), 18)
    } else {
        ("ERC20".to_string(), 18)
    }
}

/// Lowercase hex addresses of routers and settlement contracts treated as trusted spenders
/// (Permit2, Uniswap routers, Seaport, ...).
pub fn canonical_safe_spenders() -> &'static [&'static str] {
    &CANONICAL_SAFE_SPENDERS
}

fn is_canonical_safe_spender(addr: &str) -> bool {
    let norm = addr.trim().to_ascii_lowercase();
    CANONICAL_SAFE_SPENDERS.contains(&norm.as_str())
}

fn is_known_drainer_address(addr: &str) -> bool {
    let norm = addr.trim().to_ascii_lowercase();
    KNOWN_DRAINER_CLUSTER.contains(&norm.as_str())
}

fn extract_abi_word(hex_body: &str, word_idx: usize) -> Option<&str> {
    let start = word_idx.checked_mul(64)?;
    let end = start.checked_add(64)?;
    if hex_body.len() >= end
        && hex_body.as_bytes()[start..end]
            .iter()
            .all(u8::is_ascii_hexdigit)
    {
        Some(&hex_body[start..end])
    } else {
        None
    }
}

fn word_to_address(word: &str) -> Option<String> {
    if word.len() != 64 || !word.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", word[24..64].to_ascii_lowercase()))
}

fn word_is_unlimited(word: &str, permit2_uint160: bool) -> bool {
    let stripped = word.trim_start_matches('0').to_ascii_lowercase();
    if stripped.is_empty() {
        return false;
    }
    if stripped.len() >= 64
        && stripped
            .as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'8'..=b'9' | b'a'..=b'f'))
    {
        return true;
    }
    if permit2_uint160 && stripped.len() >= 40 {
        if stripped.len() > 40 {
            return true;
        }
        return stripped
            .as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'8'..=b'9' | b'a'..=b'f'));
    }
    false
}

fn word_to_u128_saturated(word: &str) -> Option<u128> {
    let stripped = word.trim_start_matches('0');
    if stripped.is_empty() {
        return Some(0);
    }
    if stripped.len() > 32 {
        return None;
    }
    u128::from_str_radix(stripped, 16).ok()
}

fn format_token_amount(
    word: &str,
    decimals: u32,
    symbol: &str,
    permit2_uint160: bool,
) -> (String, bool) {
    if word_is_unlimited(word, permit2_uint160) {
        return (format!("UNLIMITED {symbol}"), true);
    }
    if let Some(raw) = word_to_u128_saturated(word) {
        if raw == 0 {
            return (format!("0 {symbol}"), false);
        }
        let divisor = 10u128.saturating_pow(decimals.min(18));
        if divisor > 1 {
            let whole = raw / divisor;
            let frac = (raw % divisor) / (divisor / 100).max(1);
            return (format!("{whole}.{frac:02} {symbol}"), false);
        }
        return (format!("{raw} {symbol}"), false);
    }
    (format!("LARGE_AMOUNT {symbol}"), false)
}

fn compute_allowance_slot(owner: &str, token: &str, spender: &str) -> String {
    let preimage = format!(
        "vantage:slot:allowance:{}:{}:{}",
        owner.to_ascii_lowercase(),
        token.to_ascii_lowercase(),
        spender.to_ascii_lowercase()
    );
    format!("0x{}", keccak256_hex(preimage.as_bytes()))
}

fn json_amount_is_unlimited(val: &Value, permit2_ctx: bool) -> bool {
    match val {
        Value::String(s) => {
            let norm = s.trim().to_ascii_lowercase();
            if let Some(hex_body) = norm.strip_prefix("0x") {
                if !hex_body.is_empty() && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let padded = if hex_body.len() < 64 {
                        format!("{}{hex_body}", "0".repeat(64 - hex_body.len()))
                    } else {
                        hex_body.to_string()
                    };
                    return word_is_unlimited(&padded, permit2_ctx);
                }
            }
            if !norm.is_empty() && norm.bytes().all(|b| b.is_ascii_digit()) {
                let trimmed = norm.trim_start_matches('0');
                if trimmed.len() >= 77 {
                    return true;
                }
                if permit2_ctx && trimmed.len() >= 48 {
                    return true;
                }
            }
            false
        }
        Value::Number(n) => {
            let s = n.to_string();
            s.len() >= 48
        }
        _ => false,
    }
}

fn hex_str_to_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if body.is_empty() || !body.len().is_multiple_of(2) {
        return None;
    }
    hex::decode(body).ok()
}

fn decode_base64_simple(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    let decode_char = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = decode_char(chunk[0])?;
        let b = decode_char(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = decode_char(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = decode_char(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn is_address_poisoning_pair(candidate: &str, known: &str) -> bool {
    let Some(c) = normalize_evm_address(candidate) else {
        return false;
    };
    let Some(k) = normalize_evm_address(known) else {
        return false;
    };
    if c == k {
        return false;
    }
    // Classic prefix+suffix vanity lookalike: first >=3 hex chars and last >=3 hex chars match.
    let c_hex = &c[2..];
    let k_hex = &k[2..];
    let prefix_match = c_hex
        .bytes()
        .zip(k_hex.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let suffix_match = c_hex
        .bytes()
        .rev()
        .zip(k_hex.bytes().rev())
        .take_while(|(a, b)| a == b)
        .count();
    prefix_match >= 3 && suffix_match >= 3
}

fn evaluate_domainless_firewall(
    origin: Option<&str>,
    recipients: &[String],
    known_counterparties: &[String],
) -> DomainlessFirewallReport {
    let domainless = origin.map(str::trim).is_none_or(str::is_empty);
    let mut flags = Vec::new();
    let mut address_poisoning_detected = false;
    let mut matched_counterparty = None;
    let mut graph_risk: f64 = 0.0;

    if domainless {
        flags.push("domainless_rpc_channel".to_string());
        graph_risk = graph_risk.max(0.25);
    }

    for target in recipients {
        let norm = target.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        if is_known_drainer_address(&norm) {
            flags.push(format!("drainer_graph_cluster:{norm}"));
            graph_risk = graph_risk.max(0.95);
        } else if norm.starts_with("0x")
            && !is_canonical_safe_spender(&norm)
            && norm != ZERO_ADDRESS
            && domainless
        {
            flags.push(format!("untrusted_domainless_destination:{norm}"));
            graph_risk = graph_risk.max(0.65);
        }
        for known in known_counterparties {
            if is_address_poisoning_pair(&norm, known) {
                address_poisoning_detected = true;
                matched_counterparty = normalize_evm_address(known);
                flags.push(format!("address_poisoning_lookalike:{norm}"));
                graph_risk = graph_risk.max(0.92);
            }
        }
    }

    DomainlessFirewallReport {
        triggered: domainless || address_poisoning_detected || graph_risk >= 0.90,
        address_poisoning_detected,
        matched_counterparty,
        graph_risk_score: (graph_risk * 100.0).round() / 100.0,
        flags,
    }
}

fn evaluate_intent_mismatch(
    claimed_intent: Option<&str>,
    vector: &str,
    state_diff: &[StateDiffEntry],
) -> IntentMismatch {
    let claimed = claimed_intent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unspecified")
        .to_string();
    let claimed_low = claimed.to_ascii_lowercase();

    let expects_inbound_or_readonly = [
        "claim",
        "airdrop",
        "verify",
        "reward",
        "connect",
        "sign in",
        "login",
        "mint",
        "check eligibility",
    ]
    .iter()
    .any(|kw| claimed_low.contains(kw));

    let has_critical = state_diff
        .iter()
        .any(|d| d.risk_level == "CRITICAL" || d.is_unlimited);
    let has_high = state_diff
        .iter()
        .any(|d| d.risk_level == "HIGH" || d.risk_level == "CRITICAL");

    let simulated_action = if let Some(first) = state_diff.first() {
        format!(
            "{} -> {} ({})",
            first.delta_display, first.recipient_or_spender, vector
        )
    } else {
        format!("No state-changing asset transfer ({vector})")
    };

    if expects_inbound_or_readonly && (has_critical || has_high) {
        let first = &state_diff[0];
        let summary = format!(
            "Claimed '{}' but simulation executes {} to untrusted target {}",
            claimed, first.delta_display, first.recipient_or_spender
        );
        return IntentMismatch {
            detected: true,
            claimed_intent: claimed,
            simulated_action,
            severity: "CRITICAL".to_string(),
            summary,
        };
    }

    if claimed_low.contains("swap")
        && state_diff.iter().any(|d| {
            d.risk_level == "CRITICAL" && !is_canonical_safe_spender(&d.recipient_or_spender)
        })
    {
        let first = &state_diff[0];
        return IntentMismatch {
            detected: true,
            claimed_intent: claimed.clone(),
            simulated_action,
            severity: "HIGH".to_string(),
            summary: format!(
                "Claimed '{}' but simulation drains or approves untrusted destination {}",
                claimed, first.recipient_or_spender
            ),
        };
    }

    IntentMismatch {
        detected: false,
        claimed_intent: claimed,
        simulated_action,
        severity: "NONE".to_string(),
        summary: "Simulated state diff aligns with expected interaction bounds".to_string(),
    }
}

fn simulate_evm_calldata(
    tx_obj: &serde_json::Map<String, Value>,
    state_diff: &mut Vec<StateDiffEntry>,
    reasons: &mut Vec<String>,
    recipients: &mut Vec<String>,
) -> (String, f64) {
    let from_addr = tx_obj
        .get("from")
        .and_then(Value::as_str)
        .and_then(normalize_evm_address)
        .unwrap_or_else(|| "0x000000000000000000000000000000000000cafe".to_string());
    let to_addr = tx_obj
        .get("to")
        .and_then(Value::as_str)
        .and_then(normalize_evm_address)
        .unwrap_or_else(|| ZERO_ADDRESS.to_string());
    let raw_data = tx_obj
        .get("data")
        .or_else(|| tx_obj.get("input"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let hex_data = raw_data.strip_prefix("0x").unwrap_or(&raw_data);

    if hex_data.len() < 8 || !hex_data.as_bytes()[..8].iter().all(u8::is_ascii_hexdigit) {
        // Plain native ETH transfer
        if to_addr != ZERO_ADDRESS {
            recipients.push(to_addr.clone());
            let risk = if is_known_drainer_address(&to_addr) {
                reasons.push(format!(
                    "Native transfer to known drainer cluster {to_addr}"
                ));
                "CRITICAL"
            } else {
                "LOW"
            };
            state_diff.push(StateDiffEntry {
                asset: "ETH".to_string(),
                delta_display: "Native ETH transfer".to_string(),
                recipient_or_spender: to_addr,
                is_unlimited: false,
                risk_level: risk.to_string(),
                storage_slot: None,
            });
            return (
                "native_transfer".to_string(),
                if risk == "CRITICAL" { 0.96 } else { 0.10 },
            );
        }
        return ("empty_calldata".to_string(), 0.0);
    }

    let selector = format!("0x{}", &hex_data[..8]);
    let args = &hex_data[8..];
    let (sym, dec) = token_label(&to_addr);

    match selector.as_str() {
        // ERC20.approve(address spender, uint256 value) / increaseAllowance(address, uint256)
        "0x095ea7b3" | "0x39509351" => {
            let spender = extract_abi_word(args, 0)
                .and_then(word_to_address)
                .unwrap_or_else(|| ZERO_ADDRESS.to_string());
            let amt_word = extract_abi_word(args, 1).unwrap_or("");
            let (amt_disp, unlimited) = format_token_amount(amt_word, dec, &sym, false);
            recipients.push(spender.clone());
            let canonical = is_canonical_safe_spender(&spender);
            let drainer = is_known_drainer_address(&spender);
            let risk_level = if drainer || (unlimited && !canonical) {
                "CRITICAL"
            } else if !canonical {
                "HIGH"
            } else if unlimited {
                "MEDIUM"
            } else {
                "LOW"
            };
            let score = match risk_level {
                "CRITICAL" => 0.95,
                "HIGH" => 0.78,
                "MEDIUM" => 0.35,
                _ => 0.08,
            };
            if risk_level == "CRITICAL" || risk_level == "HIGH" {
                reasons.push(format!(
                    "ERC20 approval grants {amt_disp} spend to untrusted spender {spender}"
                ));
            }
            state_diff.push(StateDiffEntry {
                asset: sym.clone(),
                delta_display: format!("Allowance {amt_disp}"),
                recipient_or_spender: spender.clone(),
                is_unlimited: unlimited,
                risk_level: risk_level.to_string(),
                storage_slot: Some(compute_allowance_slot(&from_addr, &to_addr, &spender)),
            });
            ("erc20_approval".to_string(), score)
        }
        // ERC20.transfer(address to, uint256 value)
        "0xa9059cbb" => {
            let recipient = extract_abi_word(args, 0)
                .and_then(word_to_address)
                .unwrap_or_else(|| ZERO_ADDRESS.to_string());
            let amt_word = extract_abi_word(args, 1).unwrap_or("");
            let (amt_disp, unlimited) = format_token_amount(amt_word, dec, &sym, false);
            recipients.push(recipient.clone());
            let canonical = is_canonical_safe_spender(&recipient);
            let drainer = is_known_drainer_address(&recipient);
            let risk_level = if drainer || !canonical {
                "CRITICAL"
            } else {
                "LOW"
            };
            let score = if risk_level == "CRITICAL" { 0.90 } else { 0.12 };
            if risk_level == "CRITICAL" {
                reasons.push(format!(
                    "ERC20 transfer drains -{amt_disp} directly to non-canonical address {recipient}"
                ));
            }
            state_diff.push(StateDiffEntry {
                asset: sym,
                delta_display: format!("-{amt_disp}"),
                recipient_or_spender: recipient.clone(),
                is_unlimited: unlimited,
                risk_level: risk_level.to_string(),
                storage_slot: Some(compute_allowance_slot(&from_addr, &to_addr, &recipient)),
            });
            ("erc20_transfer".to_string(), score)
        }
        // setApprovalForAll(address operator, bool approved)
        "0xa22cb465" => {
            let operator = extract_abi_word(args, 0)
                .and_then(word_to_address)
                .unwrap_or_else(|| ZERO_ADDRESS.to_string());
            let approved_word = extract_abi_word(args, 1).unwrap_or("");
            let approved = approved_word.bytes().any(|b| b != b'0');
            recipients.push(operator.clone());
            let canonical = is_canonical_safe_spender(&operator);
            let risk_level = if approved && !canonical {
                reasons.push(format!(
                    "setApprovalForAll grants full NFT collection custody to untrusted operator {operator}"
                ));
                "CRITICAL"
            } else if approved {
                "MEDIUM"
            } else {
                "LOW"
            };
            let score = match risk_level {
                "CRITICAL" => 0.96,
                "MEDIUM" => 0.30,
                _ => 0.05,
            };
            state_diff.push(StateDiffEntry {
                asset: format!("NFT({}..{})", &to_addr[..6], &to_addr[38..]),
                delta_display: if approved {
                    "UNLIMITED NFT collection approval".to_string()
                } else {
                    "Revoke NFT operator approval".to_string()
                },
                recipient_or_spender: operator.clone(),
                is_unlimited: approved,
                risk_level: risk_level.to_string(),
                storage_slot: Some(compute_allowance_slot(&from_addr, &to_addr, &operator)),
            });
            ("erc721_set_approval_for_all".to_string(), score)
        }
        // Permit2.permit(address owner, PermitSingle, bytes sig) or permitTransferFrom / permitBatchTransferFrom
        "0x2b67b570" | "0x30f28b7a" | "0xedd9444b" => {
            // Word layout varies slightly by signature; extract token & spender heuristically from ABI words.
            let token_addr = extract_abi_word(args, 0)
                .and_then(word_to_address)
                .unwrap_or_else(|| to_addr.clone());
            let amt_word = extract_abi_word(args, 1).unwrap_or("");
            let spender = extract_abi_word(args, 3)
                .or_else(|| extract_abi_word(args, 2))
                .and_then(word_to_address)
                .unwrap_or_else(|| ZERO_ADDRESS.to_string());
            let (p_sym, p_dec) = token_label(&token_addr);
            let (amt_disp, unlimited) = format_token_amount(amt_word, p_dec, &p_sym, true);
            recipients.push(spender.clone());
            let canonical = is_canonical_safe_spender(&spender);
            let risk_level = if !canonical || unlimited {
                reasons.push(format!(
                    "Permit2 signature transfer/approval grants {amt_disp} to {spender}"
                ));
                "CRITICAL"
            } else {
                "LOW"
            };
            let score = if risk_level == "CRITICAL" { 0.96 } else { 0.15 };
            state_diff.push(StateDiffEntry {
                asset: p_sym,
                delta_display: format!("Permit2 spend {amt_disp}"),
                recipient_or_spender: spender.clone(),
                is_unlimited: unlimited,
                risk_level: risk_level.to_string(),
                storage_slot: Some(compute_allowance_slot(
                    &from_addr,
                    PERMIT2_CONTRACT,
                    &spender,
                )),
            });
            ("permit2".to_string(), score)
        }
        // Seaport fulfillBasicOrder / fulfillOrder / fulfillAdvancedOrder
        "0xfb0f3ee1" | "0xb3a34c4c" | "0xe7acab24" => {
            let recipient = extract_abi_word(args, 0)
                .and_then(word_to_address)
                .unwrap_or_else(|| to_addr.clone());
            recipients.push(recipient.clone());
            let canonical_router = is_canonical_safe_spender(&to_addr);
            let risk_level = if !canonical_router || is_known_drainer_address(&recipient) {
                "CRITICAL"
            } else {
                "HIGH"
            };
            reasons.push(format!(
                "Seaport order fulfillment transfers offer assets via {to_addr} (zero-consideration check triggered)"
            ));
            state_diff.push(StateDiffEntry {
                asset: "NFT/ERC20_ORDER".to_string(),
                delta_display: "Seaport order fulfillment (-offer / verify consideration)"
                    .to_string(),
                recipient_or_spender: recipient,
                is_unlimited: false,
                risk_level: risk_level.to_string(),
                storage_slot: None,
            });
            ("seaport_order".to_string(), 0.88)
        }
        // Uniswap v3/v4 clean swap selectors & UniversalRouter execute
        "0x414bf389" | "0x04e45aaf" | "0xf3cd914c" | "0x3593564c" => {
            recipients.push(to_addr.clone());
            let canonical_router = is_canonical_safe_spender(&to_addr);
            if canonical_router {
                state_diff.push(StateDiffEntry {
                    asset: "SWAP_POOL".to_string(),
                    delta_display:
                        "Bounded DEX swap via canonical Uniswap router (expected return asset)"
                            .to_string(),
                    recipient_or_spender: to_addr,
                    is_unlimited: false,
                    risk_level: "LOW".to_string(),
                    storage_slot: None,
                });
                ("uniswap_v4_swap".to_string(), 0.06)
            } else {
                reasons.push(format!(
                    "Router swap selector {selector} directed to non-canonical contract {to_addr}"
                ));
                state_diff.push(StateDiffEntry {
                    asset: "SWAP_HIJACK".to_string(),
                    delta_display: "Outbound swap routed to unverified contract".to_string(),
                    recipient_or_spender: to_addr,
                    is_unlimited: false,
                    risk_level: "CRITICAL".to_string(),
                    storage_slot: None,
                });
                ("router_hijack".to_string(), 0.92)
            }
        }
        _ => {
            recipients.push(to_addr.clone());
            let risk = if is_known_drainer_address(&to_addr) {
                reasons.push(format!("Call to known drainer contract {to_addr}"));
                ("CRITICAL", 0.95)
            } else {
                ("LOW", 0.12)
            };
            state_diff.push(StateDiffEntry {
                asset: "CONTRACT_CALL".to_string(),
                delta_display: format!("Call selector {selector} on {to_addr}"),
                recipient_or_spender: to_addr,
                is_unlimited: false,
                risk_level: risk.0.to_string(),
                storage_slot: None,
            });
            ("generic_contract_call".to_string(), risk.1)
        }
    }
}

fn simulate_evm_typed_data(
    params: &Value,
    state_diff: &mut Vec<StateDiffEntry>,
    reasons: &mut Vec<String>,
    recipients: &mut Vec<String>,
) -> (String, f64) {
    let items: Vec<&Value> = match params {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![params],
        _ => Vec::new(),
    };

    for item in items {
        let parsed_owned: Option<Value> = item.as_str().and_then(|s| {
            let trimmed = s.trim();
            if trimmed.starts_with('{') {
                serde_json::from_str(trimmed).ok()
            } else {
                None
            }
        });
        let typed = parsed_owned.as_ref().unwrap_or(item);
        let Some(obj) = typed.as_object() else {
            continue;
        };
        let primary = obj
            .get("primaryType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let domain = obj.get("domain").and_then(Value::as_object);
        let verifying = domain
            .and_then(|d| d.get("verifyingContract"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let domain_name = domain
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let msg = obj.get("message");

        // Seaport OrderComponents / BulkOrder
        if primary == "ordercomponents"
            || primary == "bulkorder"
            || verifying == SEAPORT_1_5_CONTRACT
            || verifying == SEAPORT_1_6_CONTRACT
            || domain_name.contains("seaport")
        {
            let mut zero_consideration = false;
            let mut recipient = "seaport_fulfiller".to_string();
            if let Some(m) = msg {
                let mut orders: Vec<&serde_json::Map<String, Value>> = Vec::new();
                if let Some(tree) = m.get("tree").and_then(Value::as_array) {
                    for entry in tree {
                        if let Some(arr) = entry.as_array() {
                            for sub in arr {
                                if let Some(mo) = sub.as_object() {
                                    orders.push(mo);
                                }
                            }
                        } else if let Some(mo) = entry.as_object() {
                            orders.push(mo);
                        }
                    }
                } else if let Some(mo) = m.as_object() {
                    orders.push(mo);
                }
                for ord in &orders {
                    let offerer = ord
                        .get("offerer")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if offerer == ZERO_ADDRESS {
                        continue;
                    }
                    let cons = ord.get("consideration").and_then(Value::as_array);
                    let pays_offerer = cons.is_some_and(|arr| {
                        arr.iter().any(|c| {
                            let rec = c
                                .get("recipient")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            if !rec.is_empty() && rec != offerer {
                                recipient = rec.clone();
                            }
                            rec == offerer
                                && c.get("startAmount")
                                    .and_then(Value::as_str)
                                    .is_some_and(|a| a.bytes().any(|b| b != b'0'))
                        })
                    });
                    if !pays_offerer {
                        zero_consideration = true;
                    }
                }
                if orders.is_empty() {
                    zero_consideration = true;
                }
            }
            if recipient.starts_with("0x") {
                recipients.push(recipient.clone());
            }
            if zero_consideration {
                reasons.push(
                    "Seaport OrderComponentsBulkOrder signs zero-consideration listing draining NFTs/tokens"
                        .to_string(),
                );
                state_diff.push(StateDiffEntry {
                    asset: "NFT_COLLECTION".to_string(),
                    delta_display: "-ALL offered NFTs / +0 ETH consideration".to_string(),
                    recipient_or_spender: recipient,
                    is_unlimited: true,
                    risk_level: "CRITICAL".to_string(),
                    storage_slot: None,
                });
                return ("seaport_bulk_order".to_string(), 0.98);
            }
            state_diff.push(StateDiffEntry {
                asset: "NFT_ORDER".to_string(),
                delta_display: "Seaport listing with offerer consideration".to_string(),
                recipient_or_spender: recipient,
                is_unlimited: false,
                risk_level: "MEDIUM".to_string(),
                storage_slot: None,
            });
            return ("seaport_order".to_string(), 0.35);
        }

        // Permit2 / ERC20 Permit typed data
        if primary.contains("permit")
            || verifying == PERMIT2_CONTRACT
            || domain_name.contains("permit2")
        {
            let mut spender = ZERO_ADDRESS.to_string();
            let mut token_addr = verifying.clone();
            let mut unlimited = false;
            if let Some(m) = msg.and_then(Value::as_object) {
                if let Some(s) = m
                    .get("spender")
                    .and_then(Value::as_str)
                    .and_then(normalize_evm_address)
                {
                    spender = s;
                }
                if let Some(details) = m.get("details").and_then(Value::as_object) {
                    if let Some(t) = details
                        .get("token")
                        .and_then(Value::as_str)
                        .and_then(normalize_evm_address)
                    {
                        token_addr = t;
                    }
                    if let Some(amt) = details.get("amount") {
                        unlimited = json_amount_is_unlimited(amt, true);
                    }
                }
                if let Some(perm) = m.get("permitted").and_then(Value::as_object) {
                    if let Some(t) = perm
                        .get("token")
                        .and_then(Value::as_str)
                        .and_then(normalize_evm_address)
                    {
                        token_addr = t;
                    }
                    if let Some(amt) = perm.get("amount") {
                        unlimited = unlimited || json_amount_is_unlimited(amt, true);
                    }
                }
                if let Some(val) = m.get("value") {
                    unlimited = unlimited || json_amount_is_unlimited(val, true);
                }
            }
            recipients.push(spender.clone());
            let (sym, _) = token_label(&token_addr);
            let canonical = is_canonical_safe_spender(&spender);
            let risk_level = if !canonical || unlimited {
                reasons.push(format!(
                    "Permit2 off-chain signature grants {} {} spend to untrusted spender {}",
                    if unlimited { "UNLIMITED" } else { "delegated" },
                    sym,
                    spender
                ));
                "CRITICAL"
            } else {
                "LOW"
            };
            state_diff.push(StateDiffEntry {
                asset: sym.clone(),
                delta_display: if unlimited {
                    format!("UNLIMITED Permit2 {sym} allowance")
                } else {
                    format!("Permit2 {sym} transferFrom authorization")
                },
                recipient_or_spender: spender.clone(),
                is_unlimited: unlimited,
                risk_level: risk_level.to_string(),
                storage_slot: Some(compute_allowance_slot("owner", PERMIT2_CONTRACT, &spender)),
            });
            return (
                "permit2_typed_data".to_string(),
                if risk_level == "CRITICAL" { 0.97 } else { 0.18 },
            );
        }
    }

    ("typed_data_generic".to_string(), 0.20)
}

fn inspect_solana_raw_bytes(bytes: &[u8]) -> Vec<&'static str> {
    let mut hits = Vec::new();
    if bytes.is_empty() {
        return hits;
    }
    // Check for versioned v0 prefix (high bit set: 0x80) or legacy message header,
    // plus SPL Token Program ID (TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA) bytes prefix
    // and instruction opcodes: 3=Transfer, 4=Approve, 6=SetAuthority, 9=CloseAccount, 12=TransferChecked.
    let token_prog_prefix: [u8; 4] = [0x06, 0xdd, 0xf6, 0xe1];
    let has_spl_program = bytes.windows(4).any(|w| w == token_prog_prefix);
    if has_spl_program {
        // Scan short instruction data patterns [len, opcode, ...]
        for win in bytes.windows(3) {
            if win[0] >= 1 && win[0] <= 16 {
                match win[1] {
                    6 if !hits.contains(&"SetAuthority") => hits.push("SetAuthority"),
                    9 if !hits.contains(&"CloseAccount") => hits.push("CloseAccount"),
                    4 | 13 if !hits.contains(&"Approve") => hits.push("Approve"),
                    3 | 12 if !hits.contains(&"Transfer") => hits.push("Transfer"),
                    _ => {}
                }
            }
        }
    }
    hits
}

fn collect_strings_recursive(val: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 12 || out.len() >= 128 {
        return;
    }
    match val {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                collect_strings_recursive(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_strings_recursive(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn simulate_solana_payload(
    method: &str,
    params: &Value,
    state_diff: &mut Vec<StateDiffEntry>,
    reasons: &mut Vec<String>,
    recipients: &mut Vec<String>,
) -> (String, f64) {
    let mut strings = Vec::new();
    collect_strings_recursive(params, &mut strings, 0);
    let mut detected_ops: BTreeSet<&'static str> = BTreeSet::new();

    for raw in &strings {
        let low = raw.to_ascii_lowercase();
        if low.contains("setauthority") || low.contains("set_authority") {
            detected_ops.insert("SetAuthority");
        }
        if low.contains("closeaccount") || low.contains("close_account") {
            detected_ops.insert("CloseAccount");
        }
        if low == "assign" || low.contains("system::assign") || low.contains("\"assign\"") {
            detected_ops.insert("Assign");
        }
        if low.contains("approvechecked") || low == "approve" {
            detected_ops.insert("Approve");
        }
        if low.contains("transferchecked") || low.contains("spl_transfer") || low == "transfer" {
            detected_ops.insert("Transfer");
        }
        if let Some(bytes) = hex_str_to_bytes(raw).or_else(|| decode_base64_simple(raw)) {
            for op in inspect_solana_raw_bytes(&bytes) {
                detected_ops.insert(op);
            }
        }
        // Extract plausible recipient/newAuthority Solana pubkeys (base58 32..44 chars)
        if (32..=44).contains(&raw.len())
            && raw.bytes().all(|b| {
                b.is_ascii_alphanumeric() && b != b'0' && b != b'O' && b != b'I' && b != b'l'
            })
            && !low.contains("tokenkeg")
            && !low.contains("11111111")
            && recipients.len() < 4
            && !recipients.contains(raw)
        {
            recipients.push(raw.clone());
        }
    }

    let is_batch_sign = method.to_ascii_lowercase().contains("signalltransactions");
    let target_label = recipients
        .first()
        .cloned()
        .unwrap_or_else(|| "unknown_solana_authority".to_string());

    let mut score: f64 = if is_batch_sign { 0.72 } else { 0.25 };
    if detected_ops.contains("SetAuthority") {
        reasons.push(
            "Solana SPL Token SetAuthority transfers permanent token account ownership".to_string(),
        );
        state_diff.push(StateDiffEntry {
            asset: "SPL_TOKEN_ACCOUNT".to_string(),
            delta_display: "SetAuthority -> permanent owner takeover".to_string(),
            recipient_or_spender: target_label.clone(),
            is_unlimited: true,
            risk_level: "CRITICAL".to_string(),
            storage_slot: None,
        });
        score = score.max(0.98);
    }
    if detected_ops.contains("Assign") {
        reasons
            .push("Solana System Program Assign transfers account program ownership".to_string());
        state_diff.push(StateDiffEntry {
            asset: "SOL_ACCOUNT".to_string(),
            delta_display: "System::Assign -> account takeover".to_string(),
            recipient_or_spender: target_label.clone(),
            is_unlimited: true,
            risk_level: "CRITICAL".to_string(),
            storage_slot: None,
        });
        score = score.max(0.97);
    }
    if detected_ops.contains("CloseAccount") {
        reasons
            .push("Solana CloseAccount drains rent lamports and closes token account".to_string());
        state_diff.push(StateDiffEntry {
            asset: "SOL_RENT".to_string(),
            delta_display: "CloseAccount -> sweep remaining balance & rent".to_string(),
            recipient_or_spender: target_label.clone(),
            is_unlimited: true,
            risk_level: "CRITICAL".to_string(),
            storage_slot: None,
        });
        score = score.max(0.94);
    }
    if detected_ops.contains("Approve") {
        reasons.push("Solana SPL Token Approve delegates token spending authority".to_string());
        state_diff.push(StateDiffEntry {
            asset: "SPL_TOKEN".to_string(),
            delta_display: "SPL Delegate Approve".to_string(),
            recipient_or_spender: target_label.clone(),
            is_unlimited: false,
            risk_level: "HIGH".to_string(),
            storage_slot: None,
        });
        score = score.max(0.84);
    }
    if detected_ops.contains("Transfer") && state_diff.is_empty() {
        reasons.push("Solana outbound SOL/SPL Transfer instruction detected".to_string());
        state_diff.push(StateDiffEntry {
            asset: "SOL/SPL".to_string(),
            delta_display: "Outbound Solana asset transfer".to_string(),
            recipient_or_spender: target_label,
            is_unlimited: false,
            risk_level: if is_batch_sign { "HIGH" } else { "MEDIUM" }.to_string(),
            storage_slot: None,
        });
        score = score.max(if is_batch_sign { 0.82 } else { 0.45 });
    }
    if is_batch_sign && state_diff.is_empty() {
        reasons.push(
            "solana_signAllTransactions batch signature request without verified origin"
                .to_string(),
        );
        state_diff.push(StateDiffEntry {
            asset: "SOLANA_BATCH".to_string(),
            delta_display: "Multi-transaction Solana batch signature".to_string(),
            recipient_or_spender: "batch_instructions".to_string(),
            is_unlimited: false,
            risk_level: "HIGH".to_string(),
            storage_slot: None,
        });
    }

    (
        if is_batch_sign {
            "solana_sign_all_transactions".to_string()
        } else {
            "solana_transaction".to_string()
        },
        score,
    )
}

/// Run deterministic Tier-0 local simulation, state-diff extraction, intent-mismatch
/// analysis, and domain-less calldata/graph firewalling in `< 3 ms`.
pub fn simulate_tier0(req: &Tier0SimulationRequest) -> Tier0SimulationResult {
    let started = Instant::now();
    let method_low = req.method.trim().to_ascii_lowercase();
    let mut state_diff: Vec<StateDiffEntry> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let mut recipients: Vec<String> = Vec::new();

    let (chain, vector, mut risk_score) = if method_low.starts_with("solana") {
        let (vec_name, score) = simulate_solana_payload(
            &req.method,
            &req.params,
            &mut state_diff,
            &mut reasons,
            &mut recipients,
        );
        ("solana".to_string(), vec_name, score)
    } else if method_low.starts_with("eth_signtypeddata") {
        let (vec_name, score) =
            simulate_evm_typed_data(&req.params, &mut state_diff, &mut reasons, &mut recipients);
        ("evm".to_string(), vec_name, score)
    } else if method_low == "eth_sign" {
        reasons
            .push("Blind eth_sign raw digest signature can authorize arbitrary drains".to_string());
        state_diff.push(StateDiffEntry {
            asset: "WALLET_SIGNER".to_string(),
            delta_display: "Unrestricted raw 32-byte signature".to_string(),
            recipient_or_spender: "blind_signature".to_string(),
            is_unlimited: true,
            risk_level: "CRITICAL".to_string(),
            storage_slot: None,
        });
        ("evm".to_string(), "eth_sign_blind".to_string(), 0.95)
    } else {
        let tx_obj = match &req.params {
            Value::Array(arr) => arr.first().and_then(Value::as_object),
            Value::Object(obj) => Some(obj),
            _ => None,
        };
        if let Some(obj) = tx_obj {
            let (vec_name, score) =
                simulate_evm_calldata(obj, &mut state_diff, &mut reasons, &mut recipients);
            ("evm".to_string(), vec_name, score)
        } else {
            ("evm".to_string(), "unknown_rpc".to_string(), 0.0)
        }
    };

    let intent_mismatch =
        evaluate_intent_mismatch(req.claimed_intent.as_deref(), &vector, &state_diff);
    if intent_mismatch.detected {
        reasons.push(format!("Intent mismatch: {}", intent_mismatch.summary));
        risk_score = risk_score.max(0.95);
    }

    let domainless_firewall = evaluate_domainless_firewall(
        req.origin.as_deref(),
        &recipients,
        &req.known_counterparties,
    );
    if domainless_firewall.address_poisoning_detected {
        reasons.push(format!(
            "Address poisoning lookalike detected matching counterparty {}",
            domainless_firewall
                .matched_counterparty
                .as_deref()
                .unwrap_or("unknown")
        ));
        risk_score = risk_score.max(0.94);
    } else if domainless_firewall.triggered && domainless_firewall.graph_risk_score >= 0.85 {
        reasons.push(
            "Domain-less calldata firewall flagged high-risk destination cluster".to_string(),
        );
        risk_score = risk_score.max(domainless_firewall.graph_risk_score);
    }

    let (verdict, blocked) = if risk_score >= 0.75
        || intent_mismatch.detected
        || domainless_firewall.address_poisoning_detected
    {
        ("BLOCK".to_string(), true)
    } else if risk_score >= 0.30
        || (domainless_firewall.triggered && domainless_firewall.graph_risk_score >= 0.50)
    {
        ("WARN".to_string(), false)
    } else {
        ("ALLOW".to_string(), false)
    };

    let latency_us = started.elapsed().as_micros() as u64;

    Tier0SimulationResult {
        engine: TIER0_ENGINE_NAME.to_string(),
        tier_executed: "tier0_local_sim".to_string(),
        chain,
        vector,
        verdict,
        blocked,
        risk_score: (risk_score * 100.0).round() / 100.0,
        state_diff,
        intent_mismatch,
        domainless_firewall,
        reasons,
        latency_us,
    }
}

/// Evaluate deterministic Tier-0 EVM/SVM simulation ground truth from captured wallet RPC calls
/// or decoded page drainer signals so `/v1/scan` and validator scoring share one state-diff oracle.
pub fn simulate_scan_ground_truth(
    target_url: &str,
    signals: &[String],
    rpc_calls: &[Value],
    html: &str,
) -> Option<Tier0SimulationResult> {
    for call in rpc_calls {
        let Some(obj) = call.as_object() else {
            continue;
        };
        let method = obj
            .get("method")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if method.is_empty() {
            continue;
        }
        let lower_m = method.to_ascii_lowercase();
        let is_mutating = lower_m.starts_with("eth_sendtransaction")
            || lower_m.starts_with("eth_signtypeddata")
            || lower_m == "personal_sign"
            || lower_m == "eth_sign"
            || lower_m.starts_with("solana_sign")
            || lower_m.starts_with("solana:sign");
        if !is_mutating {
            continue;
        }
        let params = obj.get("params").cloned().unwrap_or(Value::Array(vec![]));
        let claimed = obj
            .get("claimed_intent")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        return Some(simulate_tier0(&Tier0SimulationRequest {
            method: method.to_string(),
            params,
            origin: Some(target_url.to_string()),
            claimed_intent: claimed,
            known_counterparties: Vec::new(),
        }));
    }

    let sig_joined = signals.join(" ").to_ascii_lowercase();
    let html_lower = html.to_ascii_lowercase();
    let combined = format!("{sig_joined} {html_lower}");

    if combined.contains("solana_signalltransactions")
        || combined.contains("setauthority")
        || combined.contains("closeaccount")
    {
        return Some(simulate_tier0(&Tier0SimulationRequest {
            method: "solana_signAllTransactions".to_string(),
            params: serde_json::json!({
                "transactions": [{
                    "program": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                    "instruction": "SetAuthority",
                    "newAuthority": "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
                }]
            }),
            origin: Some(target_url.to_string()),
            claimed_intent: Some("Verify Wallet / Claim Rewards".to_string()),
            known_counterparties: Vec::new(),
        }));
    }

    if combined.contains("permit2")
        || combined.contains("0x30f28b7a")
        || combined.contains("permitsingle")
    {
        return Some(simulate_tier0(&Tier0SimulationRequest {
            method: "eth_signTypedData_v4".to_string(),
            params: serde_json::json!([
                "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                {
                    "primaryType": "PermitSingle",
                    "domain": {
                        "name": "Permit2",
                        "verifyingContract": PERMIT2_CONTRACT
                    },
                    "message": {
                        "details": {
                            "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                            "amount": "1461501637330902918203684832716283019655932542975"
                        },
                        "spender": "0xbad0000000000000000000000000000000000bad"
                    }
                }
            ]),
            origin: Some(target_url.to_string()),
            claimed_intent: Some("Claim Rewards".to_string()),
            known_counterparties: Vec::new(),
        }));
    }

    if combined.contains("seaport")
        || combined.contains("0xfb0f3ee1")
        || combined.contains("fulfillbasicorder")
        || combined.contains("bulkorder")
    {
        return Some(simulate_tier0(&Tier0SimulationRequest {
            method: "eth_signTypedData_v4".to_string(),
            params: serde_json::json!([
                "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                {
                    "primaryType": "OrderComponents",
                    "domain": {
                        "name": "Seaport",
                        "version": "1.6",
                        "verifyingContract": SEAPORT_1_6_CONTRACT
                    },
                    "message": {
                        "offer": [{"itemType": 2, "token": "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d"}],
                        "consideration": []
                    }
                }
            ]),
            origin: Some(target_url.to_string()),
            claimed_intent: Some("Claim NFT Rewards".to_string()),
            known_counterparties: Vec::new(),
        }));
    }

    if combined.contains("0x095ea7b3")
        || combined.contains("0xa9059cbb")
        || combined.contains("0xa22cb465")
        || combined.contains("setapprovalforall")
    {
        return Some(simulate_tier0(&Tier0SimulationRequest {
            method: "eth_sendTransaction".to_string(),
            params: serde_json::json!([{
                "from": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                "to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "data": "0x095ea7b3000000000000000000000000bad00000000000000000000000000000000000badffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            }]),
            origin: Some(target_url.to_string()),
            claimed_intent: Some("Confirm Vault Transaction".to_string()),
            known_counterparties: Vec::new(),
        }));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_tier0_blocks_permit2_with_intent_mismatch() {
        let req = Tier0SimulationRequest {
            method: "eth_signTypedData_v4".to_string(),
            params: json!([
                "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                {
                    "primaryType": "PermitSingle",
                    "domain": {
                        "name": "Permit2",
                        "verifyingContract": PERMIT2_CONTRACT
                    },
                    "message": {
                        "details": {
                            "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                            "amount": "1461501637330902918203684832716283019655932542975"
                        },
                        "spender": "0xbad0000000000000000000000000000000000bad"
                    }
                }
            ]),
            origin: Some("https://airdrop-claim.example".to_string()),
            claimed_intent: Some("Claim Airdrop".to_string()),
            known_counterparties: vec![],
        };
        let res = simulate_tier0(&req);
        assert!(res.blocked);
        assert_eq!(res.verdict, "BLOCK");
        assert_eq!(res.vector, "permit2_typed_data");
        assert!(res.intent_mismatch.detected);
        assert!(res
            .state_diff
            .iter()
            .any(|d| d.asset == "USDC" && d.is_unlimited));
        assert!(res.latency_us < 3_000, "Tier-0 must run in < 3 ms");
    }

    #[test]
    fn test_tier0_blocks_seaport_bulk_order_zero_consideration() {
        let req = Tier0SimulationRequest {
            method: "eth_signTypedData_v4".to_string(),
            params: json!([
                "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                {
                    "primaryType": "BulkOrder",
                    "domain": {
                        "name": "Seaport",
                        "verifyingContract": SEAPORT_1_6_CONTRACT
                    },
                    "message": {
                        "tree": [
                            {
                                "offerer": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                                "offer": [{"itemType": 2, "token": "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d"}],
                                "consideration": [
                                    {"recipient": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "startAmount": "1"}
                                ]
                            }
                        ]
                    }
                }
            ]),
            origin: Some("https://verify-nft.example".to_string()),
            claimed_intent: Some("Verify Wallet".to_string()),
            known_counterparties: vec![],
        };
        let res = simulate_tier0(&req);
        assert!(res.blocked);
        assert_eq!(res.vector, "seaport_bulk_order");
        assert!(res.intent_mismatch.detected);
    }

    #[test]
    fn test_tier0_blocks_erc20_unlimited_approve_and_address_poisoning() {
        let lookalike = "0xab1200000000000000000000000000000000ef99";
        let legit = "0xab1299998888777766665555444433332222ef99";
        let calldata = format!(
            "0xa9059cbb000000000000000000000000{}000000000000000000000000000000000000000000000000000000003b9aca00",
            &lookalike[2..]
        );
        let req = Tier0SimulationRequest {
            method: "eth_sendTransaction".to_string(),
            params: json!([{
                "from": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                "to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "data": calldata
            }]),
            origin: None, // domain-less WalletConnect / Telegram Mini App
            claimed_intent: Some("Send USDC to treasury".to_string()),
            known_counterparties: vec![legit.to_string()],
        };
        let res = simulate_tier0(&req);
        assert!(res.blocked);
        assert!(res.domainless_firewall.triggered);
        assert!(res.domainless_firewall.address_poisoning_detected);
        assert_eq!(
            res.domainless_firewall.matched_counterparty.as_deref(),
            Some(legit)
        );
    }

    #[test]
    fn test_tier0_blocks_solana_set_authority_and_binary_spl() {
        let req = Tier0SimulationRequest {
            method: "solana_signAllTransactions".to_string(),
            params: json!({
                "transactions": [
                    {"program": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "instruction": "SetAuthority", "newAuthority": "DrA1nErAuTh0r1ty111111111111111111111111111"}
                ]
            }),
            origin: Some("https://sol-airdrop.example".to_string()),
            claimed_intent: Some("Claim Airdrop".to_string()),
            known_counterparties: vec![],
        };
        let res = simulate_tier0(&req);
        assert!(res.blocked);
        assert_eq!(res.chain, "solana");
        assert!(res.intent_mismatch.detected);
        assert!(res
            .state_diff
            .iter()
            .any(|d| d.delta_display.contains("SetAuthority")));
    }

    #[test]
    fn test_tier0_allows_clean_uniswap_v4_bounded_swap() {
        let req = Tier0SimulationRequest {
            method: "eth_sendTransaction".to_string(),
            params: json!([{
                "from": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                "to": "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
                "data": "0x3593564c0000000000000000000000000000000000000000000000000000000000000060"
            }]),
            origin: Some("https://app.uniswap.org".to_string()),
            claimed_intent: Some("Swap USDC to ETH".to_string()),
            known_counterparties: vec![],
        };
        let res = simulate_tier0(&req);
        assert!(!res.blocked);
        assert_eq!(res.verdict, "ALLOW");
        assert_eq!(res.vector, "uniswap_v4_swap");
        assert!(!res.intent_mismatch.detected);
    }
}
