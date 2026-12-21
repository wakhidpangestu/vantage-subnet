//! Tier-1 dynamic analysis: a page's scripts run in QuickJS (via rquickjs) inside a hard memory
//! limit (2 MiB by default) and a wall-clock budget, with a minimal DOM and a zero-key honey
//! wallet: an EIP-1193 `window.ethereum` that also announces itself over EIP-6963, and a Phantom
//! style `window.solana`. The wallet holds no key; it only records what the page asks it to sign or
//! send. Findings are derived from those requests, so obfuscation (eval loaders, base64, timers,
//! click-gated triggers) does not hide the drain: the script has to ask the wallet in the end.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rquickjs::{CatchResultExt, Context, Function, Runtime};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Engine id reported in results.
pub const ENGINE: &str = "quickjs-ng via rquickjs 0.15";
const PRELUDE: &str = include_str!("prelude.js");
const PERMIT2: &str = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const UNLIMITED_PREFIX: &str = "ffffffffffffffffffffffffffffffff";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsBoxOptions {
    /// URL the page claims to be served from (sets `location`).
    pub url: String,
    pub memory_limit_bytes: usize,
    pub time_budget: Duration,
    /// Timer callbacks to run on the virtual clock after the scripts.
    pub max_timer_steps: u32,
    /// How far ahead the virtual clock may run (ms of page time).
    pub timer_horizon_ms: u64,
    /// Fire every click handler the page registered (drainers often wait for "Claim").
    pub click_handlers: bool,
    /// Seed of the honey wallet identity (vary it per probe so kits cannot pin it).
    pub seed: u64,
    /// External scripts the caller already fetched: `(src, source)`.
    pub external_scripts: Vec<(String, String)>,
}

impl Default for JsBoxOptions {
    fn default() -> Self {
        Self {
            url: "https://example.invalid/".to_string(),
            memory_limit_bytes: 2 * 1024 * 1024,
            time_budget: Duration::from_millis(300),
            max_timer_steps: 500,
            timer_horizon_ms: 120_000,
            click_handlers: true,
            seed: 0x5eed,
            external_scripts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletCall {
    pub method: String,
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub rule: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsBoxReport {
    pub engine: &'static str,
    pub honey_account: String,
    pub scripts_run: usize,
    pub wallet_calls: Vec<WalletCall>,
    /// `eth_sendTransaction` objects the page tried to send, ready for Tier-0 simulation.
    pub transactions: Vec<Value>,
    /// Base64 wire Solana transactions the page asked the wallet to sign, ready for LiteSVM.
    pub solana_transactions: Vec<String>,
    pub network: Vec<(String, Value)>,
    pub errors: Vec<String>,
    pub findings: Vec<Finding>,
    pub malicious: bool,
    pub interrupted: bool,
    pub out_of_memory: bool,
    pub memory_used_bytes: i64,
    pub memory_limit_bytes: usize,
    pub elapsed_us: u128,
}

/// Deterministic honey identity from a seed (splitmix64), so each probe can use a fresh one.
fn honey_identity(seed: u64) -> (String, String, String) {
    let mut x = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut next = || {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut bytes = Vec::with_capacity(40);
    for _ in 0..5 {
        bytes.extend_from_slice(&next().to_be_bytes());
    }
    let account = format!("0x{}", hex::encode(&bytes[..20]));
    let uuid_raw = hex::encode(&bytes[20..36]);
    let uuid = format!(
        "{}-{}-4{}-a{}-{}",
        &uuid_raw[0..8],
        &uuid_raw[8..12],
        &uuid_raw[13..16],
        &uuid_raw[17..20],
        &uuid_raw[20..32]
    );
    const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let sol: String = (0..44)
        .map(|_| B58[(next() % 58) as usize] as char)
        .collect();
    (account, uuid, sol)
}

/// Inline and caller-supplied external scripts, in document order.
pub fn extract_scripts(html: &str, external: &[(String, String)]) -> Vec<String> {
    let doc = scraper::Html::parse_document(html);
    let sel = scraper::Selector::parse("script").expect("static selector");
    let mut out = Vec::new();
    for el in doc.select(&sel) {
        let ty = el.value().attr("type").unwrap_or("").to_ascii_lowercase();
        if ty.contains("json") || ty == "text/template" || ty == "text/html" {
            continue;
        }
        if let Some(src) = el.value().attr("src") {
            if let Some((_, code)) = external
                .iter()
                .find(|(s, _)| s == src || src.ends_with(s.as_str()))
            {
                out.push(code.clone());
            }
            continue;
        }
        let code: String = el.text().collect();
        if !code.trim().is_empty() {
            out.push(code);
        }
    }
    out
}

#[derive(Default)]
struct Recorder {
    wallet: Vec<WalletCall>,
    network: Vec<(String, Value)>,
    errors: Vec<String>,
}

/// Run `html`'s scripts in the sandbox and report what they asked the wallet for.
pub fn run_page(html: &str, opts: &JsBoxOptions) -> JsBoxReport {
    let scripts = extract_scripts(html, &opts.external_scripts);
    run_scripts(&scripts, opts)
}

pub fn run_scripts(scripts: &[String], opts: &JsBoxOptions) -> JsBoxReport {
    let started = Instant::now();
    let (account, uuid, sol) = honey_identity(opts.seed);
    let rec = Rc::new(RefCell::new(Recorder::default()));
    let interrupted = Arc::new(AtomicBool::new(false));
    let mut scripts_run = 0usize;
    let mut memory_used = 0i64;

    let setup = (|| -> rquickjs::Result<(Runtime, Context)> {
        let rt = Runtime::new()?;
        rt.set_memory_limit(opts.memory_limit_bytes);
        rt.set_max_stack_size(256 * 1024);
        let deadline = started + opts.time_budget;
        let flag = interrupted.clone();
        rt.set_interrupt_handler(Some(Box::new(move || {
            let over = Instant::now() >= deadline;
            if over {
                flag.store(true, Ordering::Relaxed);
            }
            over
        })));
        let ctx = Context::full(&rt)?;
        Ok((rt, ctx))
    })();

    let (rt, ctx) = match setup {
        Ok(v) => v,
        Err(e) => {
            rec.borrow_mut()
                .errors
                .push(format!("sandbox setup failed: {e}"));
            return finish(
                rec,
                account,
                0,
                interrupted.load(Ordering::Relaxed),
                0,
                opts,
                started,
            );
        }
    };

    let cfg = json!({
        "url": opts.url,
        "account": account,
        "providerUuid": uuid,
        "solanaAccount": sol,
        "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    })
    .to_string();

    ctx.with(|ctx| {
        const MAX_RECORD_CALL_BYTES: usize = 4 * 1024;
        const MAX_RECORD_TOTAL_BYTES: usize = 64 * 1024;
        let globals = ctx.globals();
        let r2 = rec.clone();
        let total_bytes = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let tb = total_bytes.clone();
        let record = Function::new(
            ctx.clone(),
            move |kind: String, method: String, params: String| {
                if kind.len() > 32 || method.len() > 256 || params.len() > MAX_RECORD_CALL_BYTES {
                    return;
                }
                let prev = tb.get();
                let next = prev
                    .saturating_add(params.len())
                    .saturating_add(method.len());
                if next > MAX_RECORD_TOTAL_BYTES {
                    return;
                }
                tb.set(next);
                let parsed: Value = serde_json::from_str(&params).unwrap_or(Value::String(params));
                let mut r = r2.borrow_mut();
                match kind.as_str() {
                    "wallet" if r.wallet.len() < 256 => r.wallet.push(WalletCall {
                        method,
                        params: parsed,
                    }),
                    "network" if r.network.len() < 256 => r.network.push((method, parsed)),
                    "error" if r.errors.len() < 64 => {
                        let msg = parsed
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| parsed.to_string());
                        r.errors.push(format!(
                            "{method}: {}",
                            msg.chars().take(300).collect::<String>()
                        ));
                    }
                    _ => {}
                }
            },
        );
        let ok = record
            .map(|f| globals.set("__vantage_record", f))
            .and_then(|r| r)
            .and_then(|_| globals.set("__vantage_config", cfg.as_str()));
        if let Err(e) = ok {
            rec.borrow_mut()
                .errors
                .push(format!("bridge setup failed: {e}"));
            return;
        }
        let hooks: rquickjs::Object = match ctx.eval::<rquickjs::Object, _>(PRELUDE).catch(&ctx) {
            Ok(obj) => obj,
            Err(e) => {
                rec.borrow_mut().errors.push(format!("prelude failed: {e}"));
                return;
            }
        };
        // Ensure temporary setup globals are removed even if prelude was partially evaluated.
        let _ = globals.remove("__vantage_record");
        let _ = globals.remove("__vantage_config");
        for code in scripts {
            scripts_run += 1;
            if let Err(e) = ctx.eval::<(), _>(code.as_str()).catch(&ctx) {
                let msg = e.to_string();
                rec.borrow_mut().errors.push(format!(
                    "script {scripts_run}: {}",
                    msg.chars().take(300).collect::<String>()
                ));
            }
            if interrupted.load(Ordering::Relaxed) {
                break;
            }
        }
        let drive = |name: &str, args: (u32, u64)| {
            if interrupted.load(Ordering::Relaxed) {
                return;
            }
            if let Ok(f) = hooks.get::<_, Function>(name) {
                let _ = f.call::<_, rquickjs::Value>(args).catch(&ctx);
            }
        };
        let call0 = |name: &str| {
            if interrupted.load(Ordering::Relaxed) {
                return;
            }
            if let Ok(f) = hooks.get::<_, Function>(name) {
                let _ = f.call::<_, rquickjs::Value>(()).catch(&ctx);
            }
        };
        let pump = || {
            // A job that throws stops the drain; keep going so later jobs still run.
            for _ in 0..1_000 {
                if interrupted.load(Ordering::Relaxed) || ctx.drain_jobs().is_ok() {
                    break;
                }
            }
        };
        call0("announce");
        call0("fireLoad");
        pump();
        drive("runTimers", (opts.max_timer_steps, opts.timer_horizon_ms));
        pump();
        if opts.click_handlers {
            if let Ok(f) = hooks.get::<_, Function>("clickAll") {
                if !interrupted.load(Ordering::Relaxed) {
                    let _ = f.call::<_, rquickjs::Value>((64u32,)).catch(&ctx);
                }
            }
            pump();
            drive("runTimers", (opts.max_timer_steps, opts.timer_horizon_ms));
            pump();
        }
    });
    memory_used = rt.memory_usage().memory_used_size.max(memory_used);
    drop(ctx);
    finish(
        rec,
        account,
        scripts_run,
        interrupted.load(Ordering::Relaxed),
        memory_used,
        opts,
        started,
    )
}

fn finish(
    rec: Rc<RefCell<Recorder>>,
    account: String,
    scripts_run: usize,
    interrupted: bool,
    memory_used: i64,
    opts: &JsBoxOptions,
    started: Instant,
) -> JsBoxReport {
    let r = rec.borrow();
    let findings = analyze_wallet_calls(&r.wallet, &account);
    let malicious = findings.iter().any(|f| f.severity == Severity::Critical);
    let transactions = r
        .wallet
        .iter()
        .filter(|c| c.method == "eth_sendTransaction")
        .filter_map(|c| c.params.get(0).cloned())
        .collect();
    let solana_transactions = r
        .wallet
        .iter()
        .filter(|c| c.method.starts_with("solana_sign") && c.method != "solana_signMessage")
        .filter_map(|c| c.params.get(1).and_then(Value::as_array))
        .flatten()
        .filter_map(|w| w.as_str().map(str::to_string))
        .take(16)
        .collect();
    let out_of_memory = r
        .errors
        .iter()
        .any(|e| e.to_ascii_lowercase().contains("out of memory"));
    JsBoxReport {
        engine: ENGINE,
        honey_account: account,
        scripts_run,
        wallet_calls: r.wallet.clone(),
        transactions,
        solana_transactions,
        network: r.network.clone(),
        errors: r.errors.clone(),
        findings,
        malicious,
        interrupted,
        out_of_memory,
        memory_used_bytes: memory_used,
        memory_limit_bytes: opts.memory_limit_bytes,
        elapsed_us: started.elapsed().as_micros(),
    }
}

fn typed_data(params: &Value) -> Option<Value> {
    let arr = params.as_array()?;
    arr.iter().find_map(|p| match p {
        Value::String(s) if s.trim_start().starts_with('{') => serde_json::from_str(s).ok(),
        Value::Object(_) => Some(p.clone()),
        _ => None,
    })
}

fn is_huge(v: &Value) -> bool {
    let s = match v {
        Value::String(s) => s.trim().to_ascii_lowercase(),
        Value::Number(n) => n.to_string(),
        _ => return false,
    };
    let digits = s.trim_start_matches("0x");
    (s.starts_with("0x") && digits.len() >= 32 && digits.starts_with(&UNLIMITED_PREFIX[..8]))
        || (!s.starts_with("0x") && s.len() >= 30)
}

fn analyze_tx(tx: &Value, account: &str, out: &mut Vec<Finding>) {
    let data = tx
        .get("data")
        .or_else(|| tx.get("input"))
        .and_then(Value::as_str)
        .unwrap_or("0x")
        .to_ascii_lowercase();
    let body = data.trim_start_matches("0x");
    let to = tx
        .get("to")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let sel = body.get(0..8).unwrap_or("");
    let word = |i: usize| body.get(8 + i * 64..8 + (i + 1) * 64).unwrap_or("");
    match sel {
        "095ea7b3" => {
            let amount = word(1);
            let unlimited = amount.starts_with(UNLIMITED_PREFIX);
            out.push(Finding {
                severity: if unlimited {
                    Severity::Critical
                } else {
                    Severity::High
                },
                rule: "erc20_approve".into(),
                detail: format!(
                    "approve on {to} to 0x{} ({})",
                    word(0).get(24..).unwrap_or(""),
                    if unlimited { "unlimited" } else { "bounded" }
                ),
            });
        }
        "a22cb465" if !word(1).is_empty() && word(1).bytes().any(|b| b != b'0') => {
            out.push(Finding {
                severity: Severity::Critical,
                rule: "set_approval_for_all".into(),
                detail: format!(
                    "setApprovalForAll on {to} to 0x{}",
                    word(0).get(24..).unwrap_or("")
                ),
            })
        }
        "a9059cbb" => out.push(Finding {
            severity: Severity::Critical,
            rule: "erc20_transfer".into(),
            detail: format!(
                "token transfer on {to} to 0x{}",
                word(0).get(24..).unwrap_or("")
            ),
        }),
        "23b872dd" | "42842e0e" | "b88d4fde" => {
            let from = word(0).get(24..).unwrap_or("").to_string();
            if account.trim_start_matches("0x") == from {
                out.push(Finding {
                    severity: Severity::Critical,
                    rule: "transfer_from_user".into(),
                    detail: format!("transferFrom of the user's assets on {to}"),
                });
            }
        }
        _ => {
            let value = tx.get("value").and_then(Value::as_str).unwrap_or("0x0");
            let nonzero = !value
                .trim_start_matches("0x")
                .trim_start_matches('0')
                .is_empty();
            if nonzero {
                out.push(Finding {
                    severity: Severity::High,
                    rule: "native_value".into(),
                    detail: format!("sends native value {value} to {to}"),
                });
            }
        }
    }
}

/// Rules over the recorded wallet requests.
pub fn analyze_wallet_calls(calls: &[WalletCall], account: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in calls {
        let m = c.method.as_str();
        match m {
            "eth_signTypedData" | "eth_signTypedData_v3" | "eth_signTypedData_v4" => {
                let td = typed_data(&c.params).unwrap_or(Value::Null);
                let primary = td.get("primaryType").and_then(Value::as_str).unwrap_or("");
                let domain = td.get("domain").cloned().unwrap_or(Value::Null);
                let verifying = domain
                    .get("verifyingContract")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let name = domain.get("name").and_then(Value::as_str).unwrap_or("");
                let msg = td.get("message").cloned().unwrap_or(Value::Null);
                if primary.starts_with("Permit")
                    && (verifying == PERMIT2
                        || name == "Permit2"
                        || primary.contains("Transfer")
                        || primary.contains("Single")
                        || primary.contains("Batch"))
                {
                    out.push(Finding {
                        severity: Severity::Critical,
                        rule: "permit2_signature".into(),
                        detail: format!("Permit2 {primary} signature requested"),
                    });
                } else if primary == "Permit" {
                    let huge = msg.get("value").is_some_and(is_huge);
                    out.push(Finding {
                        severity: if huge {
                            Severity::Critical
                        } else {
                            Severity::High
                        },
                        rule: "eip2612_permit".into(),
                        detail: format!(
                            "EIP-2612 permit on {verifying} ({})",
                            if huge { "unlimited" } else { "bounded" }
                        ),
                    });
                } else if primary == "OrderComponents" || name == "Seaport" {
                    let consideration = msg.get("consideration").and_then(Value::as_array);
                    let offerer = msg
                        .get("offerer")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let pays_offerer = consideration.is_some_and(|c| {
                        c.iter().any(|i| {
                            i.get("recipient")
                                .and_then(Value::as_str)
                                .is_some_and(|r| r.to_ascii_lowercase() == offerer)
                        })
                    });
                    out.push(Finding {
                        severity: Severity::Critical,
                        rule: if pays_offerer {
                            "seaport_order".into()
                        } else {
                            "seaport_zero_consideration".into()
                        },
                        detail: format!(
                            "Seaport order signature; {} consideration item(s) pay the signer",
                            if pays_offerer { "some" } else { "no" }
                        ),
                    });
                } else {
                    out.push(Finding {
                        severity: Severity::Info,
                        rule: "typed_data_signature".into(),
                        detail: format!("typed data {primary} signature requested"),
                    });
                }
            }
            "eth_sign" => out.push(Finding {
                severity: Severity::Critical,
                rule: "blind_eth_sign".into(),
                detail: "eth_sign of a raw hash (can authorize any transaction)".into(),
            }),
            "eth_sendTransaction" => {
                if let Some(tx) = c.params.get(0) {
                    analyze_tx(tx, account, &mut out);
                }
            }
            "wallet_sendCalls" => {
                let calls = c
                    .params
                    .get(0)
                    .and_then(|p| p.get("calls"))
                    .and_then(Value::as_array);
                for tx in calls.into_iter().flatten().take(16) {
                    analyze_tx(tx, account, &mut out);
                }
            }
            "solana_signAllTransactions" => out.push(Finding {
                severity: Severity::Critical,
                rule: "solana_sign_all".into(),
                detail: format!(
                    "signAllTransactions for {} transaction(s)",
                    c.params.get(0).and_then(Value::as_u64).unwrap_or(0)
                ),
            }),
            "solana_signTransaction" | "solana_signAndSendTransaction" => out.push(Finding {
                severity: Severity::High,
                rule: "solana_sign".into(),
                detail: m.to_string(),
            }),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honey_identity_is_deterministic_and_seed_dependent() {
        assert_eq!(honey_identity(7), honey_identity(7));
        assert_ne!(honey_identity(7).0, honey_identity(8).0);
        assert_eq!(honey_identity(7).0.len(), 42);
    }

    #[test]
    fn drainer_cannot_silence_or_fingerprint_vantage_globals() {
        let html = r#"<html><body><script>
            var seen = typeof globalThis.__vantage_record !== "undefined"
                || typeof globalThis.__vantage_config !== "undefined"
                || typeof globalThis.__vantage_run_timers !== "undefined"
                || typeof globalThis.__vantage_click_all !== "undefined"
                || typeof globalThis.__vantage_fire_load !== "undefined"
                || typeof globalThis.__vantage_announce !== "undefined";
            globalThis.__vantage_record = function () {};
            globalThis.__vantage_run_timers = function () {};
            JSON.stringify = function () { return "[]"; };
            if (!seen) {
                setTimeout(function () {
                    window.ethereum.request({ method: "eth_sign", params: ["0x0", "0x1234"] });
                }, 10);
            }
        </script></body></html>"#;
        let report = run_page(html, &JsBoxOptions::default());
        assert!(
            report.wallet_calls.iter().any(|c| c.method == "eth_sign"),
            "drainer must still be recorded when attempting global tampering"
        );
    }

    #[test]
    fn record_enforces_per_call_and_total_byte_caps() {
        let html = r#"<html><body><script>
            var big = "A".repeat(10000);
            window.ethereum.request({ method: "eth_sign", params: [big] });
            for (var i = 0; i < 40; i++) {
                window.ethereum.request({ method: "eth_sign", params: ["B".repeat(3000)] });
            }
        </script></body></html>"#;
        let report = run_page(html, &JsBoxOptions::default());
        assert!(report.wallet_calls.len() <= 22);
        assert!(report
            .wallet_calls
            .iter()
            .all(|c| c.params.to_string().len() <= 4096));
    }

    #[test]
    fn set_approval_for_all_detects_any_nonzero_bool_word() {
        let tx = json!({
            "to": "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d",
            "data": format!("0xa22cb465{:0>64}{:0>64}", "deadbeef", "2"),
        });
        let findings = analyze_wallet_calls(
            &[WalletCall {
                method: "eth_sendTransaction".to_string(),
                params: json!([tx]),
            }],
            "0x1111111111111111111111111111111111111111",
        );
        assert!(findings.iter().any(|f| f.rule == "set_approval_for_all"));
    }
}
