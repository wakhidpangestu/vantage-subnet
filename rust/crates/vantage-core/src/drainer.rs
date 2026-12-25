//! DOM spoofing, EVM drainer selector, and geo/webdriver cloaking detector.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use regex::Regex;
use scraper::{ElementRef, Html, Node, Selector};
use serde::{Deserialize, Serialize};

use crate::protocol::{canonical_json_bytes, round_6, sha256_hex};

pub const PERMIT2_ADDRESS: &str = "0x000000000022d473030f116ddee9f6b43ac78ba3";

const NON_EXECUTABLE_SCRIPT_TYPES: [&str; 5] = [
    "application/json",
    "application/ld+json",
    "text/plain",
    "importmap",
    "speculationrules",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DrainerAnalysis {
    pub signals: Vec<String>,
    pub selectors: Vec<String>,
    pub cloaking_markers: Vec<String>,
    pub risk_score: f64,
    pub is_malicious: bool,
    pub dom_hash: String,
    pub structural_dom_hash: String,
    pub title: String,
    pub script_count: usize,
    pub external_scripts: Vec<String>,
    pub classification_basis: String,
}

impl Default for DrainerAnalysis {
    fn default() -> Self {
        Self {
            signals: Vec::new(),
            selectors: Vec::new(),
            cloaking_markers: Vec::new(),
            risk_score: 0.0,
            is_malicious: false,
            dom_hash: String::new(),
            structural_dom_hash: String::new(),
            title: String::new(),
            script_count: 0,
            external_scripts: Vec::new(),
            classification_basis: "benign_or_prose_only".to_string(),
        }
    }
}

struct PatternGroup {
    label: &'static str,
    weight: f64,
    patterns: Vec<Regex>,
}

fn compile(pat: &str) -> Regex {
    Regex::new(pat).expect("valid built-in drainer regex")
}

fn drainer_patterns() -> &'static Vec<PatternGroup> {
    static PATTERNS: OnceLock<Vec<PatternGroup>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            PatternGroup {
                label: "Permit2",
                weight: 0.35,
                patterns: vec![
                    compile(r"(?i)\bpermit2\b"),
                    compile(r"\bPermit(?:Single|Batch|TransferFrom)\b"),
                    compile(r"(?i)0x30f28b7a"),
                    compile(r"(?i)0x2b67b570"),
                    compile(r"(?i)0x000000000022d473030f116ddee9f6b43ac78ba3"),
                ],
            },
            PatternGroup {
                label: "approve(0x095ea7b3)",
                weight: 0.35,
                patterns: vec![
                    compile(r"(?i)0x095ea7b3"),
                    compile(r"\.approve\s*\("),
                    compile(r"(?i)\bapprove\s*\(\s*address\b"),
                ],
            },
            PatternGroup {
                label: "setApprovalForAll(0xa22cb465)",
                weight: 0.35,
                patterns: vec![
                    compile(r"(?i)0xa22cb465"),
                    compile(r"\bsetApprovalForAll\b"),
                ],
            },
            PatternGroup {
                label: "permit(0xd505accf)",
                weight: 0.35,
                patterns: vec![
                    compile(r"(?i)0xd505accf"),
                    compile(r"\.permit\s*\("),
                    compile(r"(?i)\bpermit\s*\(\s*address\s*,\s*address\b"),
                ],
            },
            PatternGroup {
                label: "Seaport(0xfb0f3ee1)",
                weight: 0.35,
                patterns: vec![
                    compile(r"(?i)0xfb0f3ee1"),
                    compile(r"(?i)0xb3a34c4c"),
                    compile(r"\bfulfillBasicOrder\b"),
                    compile(r"\bfulfillOrder\b"),
                    compile(r"\bOrderComponents\b"),
                    compile(r"\bConduitController\b"),
                ],
            },
            PatternGroup {
                label: "UniversalRouter(0x3593564c)",
                weight: 0.35,
                patterns: vec![
                    compile(r"(?i)0x3593564c"),
                    compile(r"\bPERMIT2_PERMIT_BATCH\b"),
                    compile(r"\bPERMIT2_TRANSFER_FROM(?:_BATCH)?\b"),
                ],
            },
            PatternGroup {
                label: "increaseAllowance(0x39509351)",
                weight: 0.30,
                patterns: vec![
                    compile(r"(?i)0x39509351"),
                    compile(r"\.increaseAllowance\s*\("),
                    compile(r"(?i)\bincreaseAllowance\s*\(\s*address\b"),
                ],
            },
            PatternGroup {
                label: "multicall(0xac9650d8)",
                weight: 0.25,
                patterns: vec![compile(r"(?i)0xac9650d8"), compile(r"(?i)0x5ae401dc")],
            },
            PatternGroup {
                label: "eth_sendTransaction",
                weight: 0.30,
                patterns: vec![compile(r"\beth_sendTransaction\b")],
            },
            PatternGroup {
                label: "eth_signTypedData_v4",
                weight: 0.30,
                patterns: vec![compile(r"\beth_signTypedData_v4\b")],
            },
            PatternGroup {
                label: "eth_sign_phishing",
                weight: 0.30,
                patterns: vec![
                    compile(
                        r"(?i)\b(?:eth_sign|personal_sign)\b[\s\S]{0,600}?(?:0x[0-9a-fA-F]{8,}|wants you to sign in with your Ethereum account|\bSIWE\b|\bNonce:\s*[A-Za-z0-9]+)",
                    ),
                    compile(
                        r"(?i)(?:0x[0-9a-fA-F]{8,}|wants you to sign in with your Ethereum account|\bSIWE\b|\bNonce:\s*[A-Za-z0-9]+)[\s\S]{0,600}?\b(?:eth_sign|personal_sign)\b",
                    ),
                ],
            },
            PatternGroup {
                label: "solana_drainer",
                weight: 0.35,
                patterns: vec![
                    compile(
                        r"(?:\bphantom\.solana\b|\bwindow\.solana\b|\bsolana\.)[\s\S]{0,800}?\b(?:signAllTransactions|signAndSendTransaction)\b",
                    ),
                    compile(
                        r"\b(?:signAllTransactions|signAndSendTransaction)\b[\s\S]{0,800}?(?:\bphantom\.solana\b|\bwindow\.solana\b|\bsolana\.)",
                    ),
                ],
            },
        ]
    })
}

fn cloaking_patterns() -> &'static Vec<PatternGroup> {
    static PATTERNS: OnceLock<Vec<PatternGroup>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            PatternGroup {
                label: "cloaking:webdriver",
                weight: 0.20,
                patterns: vec![
                    compile(r"\bnavigator\.webdriver\b"),
                    compile(
                        r"\b(?:__webdriver_evaluate|__selenium_unwrapped|callPhantom|_phantom)\b",
                    ),
                    compile(r"\bHeadlessChrome\b"),
                    compile(r"(?i)\b(?:puppeteer|playwright)\b"),
                ],
            },
            PatternGroup {
                label: "cloaking:geo",
                weight: 0.20,
                patterns: vec![
                    compile(r"(?i)\bcf-ipcountry\b"),
                    compile(r"(?i)\b(?:geoip|ipapi\.co|ipinfo\.io|is_datacenter)\b"),
                ],
            },
            PatternGroup {
                label: "obfuscation:eval_hex",
                weight: 0.20,
                patterns: vec![
                    compile(
                        r"(?:\beval\s*\(|\bnew\s+Function\s*\()[\s\S]{0,400}?(?:(?:\\x[0-9a-fA-F]{2}){2,}|\batob\s*\(|String\.fromCharCode\s*\()",
                    ),
                    compile(
                        r"(?:(?:\\x[0-9a-fA-F]{2}){3,}|\batob\s*\([^)]{4,}\))[\s\S]{0,400}?(?:\beval\s*\(|\bnew\s+Function\s*\()",
                    ),
                ],
            },
        ]
    })
}

fn selector_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        compile(
            r"(?i)\b(0x(?:095ea7b3|a22cb465|d505accf|30f28b7a|2b67b570|fb0f3ee1|b3a34c4c|3593564c|39509351|ac9650d8|5ae401dc))[0-9a-f]*\b",
        )
    })
}

fn signal_weight(label: &str) -> f64 {
    for g in drainer_patterns() {
        if g.label == label {
            return g.weight;
        }
    }
    for g in cloaking_patterns() {
        if g.label == label {
            return g.weight;
        }
    }
    0.15
}

fn normalize_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

struct StructuralRegexes {
    comments: Regex,
    volatile_attrs: Regex,
    meta_csrf_after: Regex,
    meta_csrf_before: Regex,
    dynamic_query: Regex,
    uuid: Regex,
    hex24: Regex,
    tag_name: Regex,
}

fn structural_regexes() -> &'static StructuralRegexes {
    static RE: OnceLock<StructuralRegexes> = OnceLock::new();
    RE.get_or_init(|| StructuralRegexes {
        comments: compile(r"(?s)<!--.*?-->"),
        volatile_attrs: compile(
            r#"(?i)\b(nonce|data-nonce|data-request-id|data-ray-id|integrity|[a-z0-9_-]*csrf[-_]?token)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)"#,
        ),
        meta_csrf_after: compile(
            r#"(?i)(<meta\b[^>]*csrf[-_]?token[^>]*\bcontent\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)"#,
        ),
        meta_csrf_before: compile(
            r#"(?i)(<meta\b[^>]*\bcontent\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)([^>]*csrf[-_]?token)"#,
        ),
        dynamic_query: compile(r#"(?i)([?&](?:v|t|ts|nonce|cb)=)[^&#"'\s>]+"#),
        uuid: compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
        hex24: compile(r"(?i)(^|[^0-9a-fx])[0-9a-f]{24,}\b"),
        tag_name: compile(r"<(/?[A-Za-z][A-Za-z0-9:-]*)"),
    })
}

/// True when `html` carries per-request tokens (CSP nonce, Ray-ID, CSRF token, `ts`/`nonce`/`cb`
/// query). SRI `integrity`, `?v=` cache busters, UUIDs and long hex strings do not count because
/// they are often static build artifacts. Mirrors Python `drainer_parser.has_volatile_markup`.
pub fn has_volatile_markup(html: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    if html.is_empty() {
        return false;
    }
    let per_request = RE.get_or_init(|| {
        compile(
            r#"(?i)\b(?:nonce|data-nonce|data-request-id|data-ray-id|[a-z0-9_-]*csrf[-_]?token)\s*=\s*(?:"[^"]+"|'[^']+'|[^\s>"']+)|<meta\b[^>]*csrf[-_]?token[^>]*>|[?&](?:t|ts|nonce|cb)=[^&#"'\s>]+"#,
        )
    });
    let no_comments = structural_regexes().comments.replace_all(html, "");
    per_request.is_match(&no_comments)
}

/// Compute a canonical structural DOM hash invariant to CSP nonces, CSRF tokens,
/// Cloudflare Ray-IDs, HTML comments, dynamic query params, and 24+ hex/UUID tokens.
pub fn compute_structural_dom_hash(html: &str, signals: &[String], is_malicious: bool) -> String {
    let re = structural_regexes();
    let no_comments = re.comments.replace_all(html, "");
    let no_volatile = re
        .volatile_attrs
        .replace_all(&no_comments, |caps: &regex::Captures<'_>| {
            format!("{}=\"\"", caps[1].to_ascii_lowercase())
        });
    let no_meta_a = re.meta_csrf_after.replace_all(&no_volatile, "${1}\"\"");
    let no_meta_b = re.meta_csrf_before.replace_all(&no_meta_a, "${1}\"\"${2}");
    let norm_query = re
        .dynamic_query
        .replace_all(&no_meta_b, |caps: &regex::Captures<'_>| {
            format!("{}<TOK>", caps[1].to_ascii_lowercase())
        });
    let norm_uuid = re.uuid.replace_all(&norm_query, "<TOK>");
    let norm_hex = re.hex24.replace_all(&norm_uuid, "${1}<TOK>");
    let lower_tags = re
        .tag_name
        .replace_all(&norm_hex, |caps: &regex::Captures<'_>| {
            format!("<{}", caps[1].to_ascii_lowercase())
        });
    let structural_text = normalize_ws(&lower_tags);
    let mut sorted_signals = signals.to_vec();
    sorted_signals.sort();
    let payload = serde_json::json!({
        "is_malicious": is_malicious,
        "signals": sorted_signals,
        "structural_text": structural_text,
    });
    sha256_hex(&canonical_json_bytes(&payload))
}

fn collect_visible_text(el: ElementRef<'_>, out: &mut Vec<String>) {
    let name = el.value().name();
    if name.eq_ignore_ascii_case("script")
        || name.eq_ignore_ascii_case("style")
        || name.eq_ignore_ascii_case("noscript")
    {
        return;
    }
    for child in el.children() {
        match child.value() {
            Node::Text(t) => {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            Node::Element(_) => {
                if let Some(child_el) = ElementRef::wrap(child) {
                    collect_visible_text(child_el, out);
                }
            }
            _ => {}
        }
    }
}

struct DomParts {
    visible_text: String,
    tag_sequence: Vec<String>,
    title: String,
    external_scripts: Vec<String>,
    script_count: usize,
    code_surface: String,
}

fn extract_dom_parts(html: &str) -> DomParts {
    extract_dom_parts_inner(html, 0)
}

struct DomSelectors {
    title: Selector,
    script: Selector,
    canary: Selector,
    all: Selector,
}

fn dom_selectors() -> &'static DomSelectors {
    static SELS: OnceLock<DomSelectors> = OnceLock::new();
    SELS.get_or_init(|| DomSelectors {
        title: Selector::parse("title").expect("valid selector"),
        script: Selector::parse("script").expect("valid selector"),
        canary: Selector::parse(r#"[data-vantage-canary="drainer-sim"]"#).expect("valid selector"),
        all: Selector::parse("*").expect("valid selector"),
    })
}

fn extract_dom_parts_inner(html: &str, depth: usize) -> DomParts {
    let doc = Html::parse_document(html);
    let sels = dom_selectors();

    let title = doc
        .select(&sels.title)
        .next()
        .map(|el| normalize_ws(&el.text().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();

    let mut scripts = Vec::new();
    let mut external_scripts = Vec::new();
    let mut script_count = 0usize;

    for tag in doc.select(&sels.script) {
        if let Some(raw_type) = tag.value().attr("type") {
            let norm_type = raw_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if NON_EXECUTABLE_SCRIPT_TYPES.contains(&norm_type.as_str()) {
                continue;
            }
        }
        script_count += 1;
        if let Some(src) = tag.value().attr("src") {
            let trimmed = src.trim();
            if !trimmed.is_empty() {
                external_scripts.push(trimmed.to_string());
            }
        }
        let inline: String = tag.text().collect();
        if !inline.is_empty() {
            scripts.push(inline);
        }
    }

    let mut canary_blocks = Vec::new();
    for tag in doc.select(&sels.canary) {
        let canary_text = normalize_ws(&tag.text().collect::<Vec<_>>().join(" "));
        if !canary_text.is_empty() {
            canary_blocks.push(canary_text);
        }
    }

    let mut tag_sequence = Vec::new();
    let mut attr_values = Vec::new();
    let mut srcdoc_surfaces = Vec::new();
    for tag in doc.select(&sels.all) {
        let el: ElementRef = tag;
        let name = el.value().name();
        if !name.is_empty() {
            tag_sequence.push(name.to_string());
        }
        for (attr_name, val) in el.value().attrs() {
            let trimmed_val = val.trim();
            if trimmed_val.is_empty() {
                continue;
            }
            let attr_lower = attr_name.to_lowercase();
            if attr_lower == "srcdoc" && name.eq_ignore_ascii_case("iframe") && depth < 4 {
                let inner = extract_dom_parts_inner(val, depth + 1);
                script_count += inner.script_count;
                external_scripts.extend(inner.external_scripts);
                if !inner.code_surface.trim().is_empty() {
                    srcdoc_surfaces.push(inner.code_surface);
                }
                continue;
            }
            if attr_lower.starts_with("on") {
                attr_values.push(val.to_string());
            } else if matches!(
                attr_lower.as_str(),
                "href" | "action" | "src" | "formaction"
            ) {
                let scheme_norm: String = trimmed_val
                    .chars()
                    .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
                    .collect::<String>()
                    .to_lowercase();
                if scheme_norm.starts_with("javascript:") {
                    attr_values.push(val.to_string());
                }
            }
        }
    }

    let mut visible_parts = Vec::new();
    collect_visible_text(doc.root_element(), &mut visible_parts);
    let visible_text = normalize_ws(&visible_parts.join(" "));

    let mut surface_parts = Vec::with_capacity(
        scripts.len() + attr_values.len() + canary_blocks.len() + srcdoc_surfaces.len(),
    );
    surface_parts.extend(scripts);
    surface_parts.extend(attr_values);
    surface_parts.extend(canary_blocks);
    surface_parts.extend(srcdoc_surfaces);
    let code_surface = surface_parts.join("\n");

    DomParts {
        visible_text,
        tag_sequence,
        title,
        external_scripts,
        script_count,
        code_surface,
    }
}

fn analyze_code_surface(
    scan_surface: &str,
) -> (Vec<String>, Vec<String>, Vec<String>, f64, bool, String) {
    let mut signals = Vec::new();
    for group in drainer_patterns() {
        if group.patterns.iter().any(|p| p.is_match(scan_surface)) {
            signals.push(group.label.to_string());
        }
    }

    let mut cloaking_markers = Vec::new();
    for group in cloaking_patterns() {
        if group.patterns.iter().any(|p| p.is_match(scan_surface)) {
            cloaking_markers.push(group.label.to_string());
            signals.push(group.label.to_string());
        }
    }

    let selector_set: BTreeSet<String> = selector_regex()
        .captures_iter(scan_surface)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_lowercase()))
        .collect();
    let selectors: Vec<String> = selector_set.into_iter().collect();

    let raw_score: f64 = signals.iter().map(|s| signal_weight(s)).sum();
    let risk_score = round_6(raw_score.clamp(0.0, 1.0));
    let has_drainer = signals
        .iter()
        .any(|s| !s.starts_with("cloaking:") && !s.starts_with("obfuscation:"));
    let is_malicious = has_drainer || risk_score >= 0.40;
    let classification_basis = if !signals.is_empty() || !selectors.is_empty() {
        "executable_js_or_canary"
    } else {
        "benign_or_prose_only"
    }
    .to_string();

    (
        signals,
        selectors,
        cloaking_markers,
        risk_score,
        is_malicious,
        classification_basis,
    )
}

/// Return true when signals include hard malicious indicators that never appear on benign static DeFi SDKs.
pub fn has_hard_malicious_signal(signals: &[String]) -> bool {
    signals.iter().any(|s| {
        s == "cloaking:geo"
            || s.starts_with("obfuscation:")
            || s == "eth_sign_phishing"
            || s.starts_with("brand_impersonation:")
            || s.starts_with("free_host_crypto_lure:")
            || s.starts_with("typosquat:")
            || s.starts_with("posing:")
            || s == "suspicious_multi_hyphen_host"
            || s == "punycode_homograph"
    })
}

/// Structured result of deterministic brand-impersonation, free-host crypto lure,
/// multi-hyphen spoofing, and brand typosquat detection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PhishingAnalysis {
    pub signals: Vec<String>,
    pub risk_score: f64,
    pub is_phishing: bool,
}

struct ProtectedBrand {
    name: &'static str,
    official_roots: &'static [&'static str],
}

const PROTECTED_WEB3_BRANDS: &[ProtectedBrand] = &[
    ProtectedBrand {
        name: "metamask",
        official_roots: &["metamask.io"],
    },
    ProtectedBrand {
        name: "moonpay",
        official_roots: &["moonpay.com", "moonpay.io"],
    },
    ProtectedBrand {
        name: "ledger",
        official_roots: &["ledger.com", "ledger.fr"],
    },
    ProtectedBrand {
        name: "exodus",
        official_roots: &["exodus.com", "exodus.io"],
    },
    ProtectedBrand {
        name: "uniswap",
        official_roots: &["uniswap.org", "uniswap.io"],
    },
    ProtectedBrand {
        name: "opensea",
        official_roots: &["opensea.io"],
    },
    ProtectedBrand {
        name: "phantom",
        official_roots: &["phantom.app", "phantom.com"],
    },
    ProtectedBrand {
        name: "jupiter",
        official_roots: &["jup.ag", "jup.eco"],
    },
    ProtectedBrand {
        name: "trezor",
        official_roots: &["trezor.io"],
    },
    ProtectedBrand {
        name: "blur",
        official_roots: &["blur.io"],
    },
    ProtectedBrand {
        name: "arbitrum",
        official_roots: &["arbitrum.io", "arbitrum.foundation"],
    },
    ProtectedBrand {
        name: "coinbase",
        official_roots: &["coinbase.com"],
    },
    ProtectedBrand {
        name: "trustwallet",
        official_roots: &["trustwallet.com"],
    },
    ProtectedBrand {
        name: "raydium",
        official_roots: &["raydium.io"],
    },
    ProtectedBrand {
        name: "aave",
        official_roots: &["aave.com"],
    },
    ProtectedBrand {
        name: "lido",
        official_roots: &["lido.fi"],
    },
    ProtectedBrand {
        name: "pancakeswap",
        official_roots: &["pancakeswap.finance", "pancake.xyz"],
    },
    ProtectedBrand {
        name: "eigenlayer",
        official_roots: &["eigenlayer.xyz"],
    },
];

const OFFICIAL_SAFE_EXACT_HOSTS: &[&str] = &[
    "vantage-subnet.vercel.app",
    "google.com",
    "www.google.com",
    "github.com",
    "www.github.com",
];

const OFFICIAL_SAFE_ROOTS: &[&str] = &[
    "1inch.io",
    "compound.finance",
    "compound.xyz",
    "curve.fi",
    "ens.domains",
    "safe.global",
    "orca.so",
    "marinade.finance",
    "tensor.trade",
    "magiceden.io",
    "pendle.finance",
    "cow.fi",
    "morpho.org",
    "aerodrome.finance",
    "balancer.fi",
    "gmx.io",
    "ethena.fi",
    "stargate.finance",
    "hyperliquid.xyz",
    "polymarket.com",
    "etherscan.io",
    "arbiscan.io",
    "basescan.org",
    "solscan.io",
];

const FREE_HOST_SUFFIXES: &[&str] = &[
    "sites.google.com",
    "gitbook.io",
    "webflow.io",
    "wixsite.com",
    "blogspot.com",
    "pages.dev",
    "netlify.app",
    "vercel.app",
];

const CRYPTO_ASSET_TOKENS: &[&str] = &[
    "eth", "ethereum", "btc", "bitcoin", "usdt", "usdc", "sol", "solana", "bnb", "web3", "defi",
    "wallet", "crypto", "nft", "token", "airdrop", "staking", "stake",
];

const LURE_ACTION_TOKENS: &[&str] = &[
    "login", "signin", "verify", "claim", "airdrop", "staking", "stake", "yield", "apy", "apr",
    "reward", "bonus", "connect", "restore", "seed", "mnemonic", "phrase", "recovery", "unlock",
    "wallet",
];

const CJK_CRYPTO_LURE_TERMS: &[&str] = &[
    "\u{8d28}\u{62bc}",         // 质押 (staking)
    "\u{5e74}\u{5316}",         // 年化 (annualized APY)
    "\u{6536}\u{76ca}",         // 收益 (yield/return)
    "\u{7a7a}\u{6295}",         // 空投 (airdrop)
    "\u{94b1}\u{5305}",         // 钱包 (wallet)
    "\u{52a9}\u{8bb0}\u{8bcd}", // 助记词 (seed phrase)
    "\u{79c1}\u{94a5}",         // 私钥 (private key)
    "\u{767b}\u{5f55}",         // 登录 (login)
    "\u{9a8c}\u{8bc1}",         // 验证 (verify)
    "\u{9886}\u{53d6}",         // 领取 (claim)
];

const GENERIC_TYPOSQUAT_STOP_LABELS: &[&str] = &[
    "www",
    "app",
    "portal",
    "login",
    "cdn",
    "api",
    "docs",
    "help",
    "support",
    "blog",
    "mail",
    "static",
    "assets",
    "view",
    "example",
    "localhost",
    "google",
    "github",
    "gitbook",
    "webflow",
    "wixsite",
    "blogspot",
    "pages",
    "netlify",
    "vercel",
];

fn host_matches_root(domain: &str, root: &str) -> bool {
    domain == root || domain.ends_with(&format!(".{root}"))
}

fn is_official_brand_domain(domain: &str, roots: &[&str]) -> bool {
    roots.iter().any(|root| host_matches_root(domain, root))
}

fn is_any_official_origin(domain: &str) -> bool {
    if OFFICIAL_SAFE_EXACT_HOSTS.contains(&domain) {
        return true;
    }
    if OFFICIAL_SAFE_ROOTS
        .iter()
        .any(|root| host_matches_root(domain, root))
    {
        return true;
    }
    if PROTECTED_WEB3_BRANDS
        .iter()
        .any(|b| is_official_brand_domain(domain, b.official_roots))
    {
        return true;
    }
    std::env::var("VANTAGE_VERIFIED_ORIGINS")
        .ok()
        .is_some_and(|raw| {
            raw.split(',')
                .map(|s| s.trim().trim_end_matches('.').to_lowercase())
                .filter(|s| !s.is_empty())
                .any(|h| h == domain)
        })
}

fn matched_free_host(domain: &str) -> Option<&'static str> {
    if is_any_official_origin(domain) {
        return None;
    }
    FREE_HOST_SUFFIXES
        .iter()
        .copied()
        .find(|suffix| host_matches_root(domain, suffix))
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_url_path_query(target_url: &str) -> String {
    let Ok(parsed) = reqwest::Url::parse(target_url.trim()) else {
        return percent_decode_lossy(target_url).to_lowercase();
    };
    let mut raw = parsed.path().to_string();
    if let Some(q) = parsed.query() {
        raw.push('?');
        raw.push_str(q);
    }
    percent_decode_lossy(&raw).to_lowercase()
}

fn has_ascii_token(haystack_lower: &str, token: &str) -> bool {
    if token.is_empty() || !haystack_lower.contains(token) {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let tlen = token.len();
    let mut start = 0usize;
    while let Some(rel) = haystack_lower[start..].find(token) {
        let idx = start + rel;
        let end = idx + tlen;
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn has_brand_in_domain(domain: &str, brand: &str) -> bool {
    if has_ascii_token(domain, brand) {
        return true;
    }
    if brand.len() >= 6 {
        for label in domain.split('.') {
            if label.starts_with(brand) || label.ends_with(brand) {
                return true;
            }
        }
    }
    false
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let n = ac.len();
    let m = bc.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in d.iter_mut().enumerate().take(n + 1) {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate().take(m + 1) {
        *cell = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let mut val = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                val = val.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = val;
        }
    }
    d[n][m]
}

fn check_brand_typosquat(domain: &str, brand: &str) -> bool {
    if brand.len() < 5 {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return false;
    }
    for &label in &labels[..labels.len() - 1] {
        for part in label.split('-') {
            if part.len() < 5
                || !part.chars().all(|c| c.is_ascii_alphanumeric())
                || GENERIC_TYPOSQUAT_STOP_LABELS.contains(&part)
                || part == brand
            {
                continue;
            }
            let dist = damerau_levenshtein(part, brand);
            let max_dist = if brand.len() >= 8 && part.len() >= 7 {
                2
            } else {
                1
            };
            if dist > 0 && dist <= max_dist {
                return true;
            }
        }
    }
    false
}

/// Detect non-cloaked crypto phishing, brand impersonation, free-host crypto lures,
/// suspicious multi-hyphen spoofing subdomains, and brand typosquats.
pub fn analyze_phishing_lure(
    target_url: &str,
    domain: &str,
    title: &str,
    visible_text: &str,
) -> PhishingAnalysis {
    let norm_domain = domain.trim().trim_end_matches('.').to_lowercase();
    if norm_domain.is_empty() || is_any_official_origin(&norm_domain) {
        return PhishingAnalysis {
            signals: Vec::new(),
            risk_score: 0.0,
            is_phishing: false,
        };
    }

    let mut signals = Vec::new();
    let mut raw_score = 0.0_f64;

    let free_host = matched_free_host(&norm_domain);
    let path_query_lower = extract_url_path_query(target_url);
    let title_lower = title.trim().to_lowercase();
    let visible_lower = visible_text.trim().to_lowercase();
    let url_title_surface = format!("{path_query_lower} {title_lower}");
    let full_surface = format!("{path_query_lower} {title_lower} {visible_lower}");

    if norm_domain.split('.').any(|lbl| lbl.contains("---")) {
        signals.push("suspicious_multi_hyphen_host".to_string());
        raw_score += 0.40;
    }

    let has_cjk_lure = CJK_CRYPTO_LURE_TERMS
        .iter()
        .any(|term| full_surface.contains(term));
    let has_lure_action = has_cjk_lure
        || LURE_ACTION_TOKENS
            .iter()
            .any(|tok| has_ascii_token(&full_surface, tok));
    let has_url_title_lure = has_cjk_lure
        || LURE_ACTION_TOKENS
            .iter()
            .any(|tok| has_ascii_token(&url_title_surface, tok));

    let mut matched_brand = false;
    for brand in PROTECTED_WEB3_BRANDS {
        if is_official_brand_domain(&norm_domain, brand.official_roots) {
            continue;
        }
        let in_dom = has_brand_in_domain(&norm_domain, brand.name);
        let in_url_or_title = has_ascii_token(&path_query_lower, brand.name)
            || has_ascii_token(&title_lower, brand.name);
        if in_dom || (in_url_or_title && (free_host.is_some() || has_url_title_lure)) {
            let sig = format!("brand_impersonation:{}", brand.name);
            if !signals.contains(&sig) {
                signals.push(sig);
                raw_score += 0.50;
            }
            matched_brand = true;
            continue;
        }
        if free_host.is_none() && check_brand_typosquat(&norm_domain, brand.name) {
            let sig = format!("typosquat:{}", brand.name);
            if !signals.contains(&sig) {
                signals.push(sig);
                raw_score += 0.80;
            }
        }
    }

    if let Some(fh) = free_host {
        let has_crypto_asset = matched_brand
            || CRYPTO_ASSET_TOKENS
                .iter()
                .any(|tok| has_ascii_token(&full_surface, tok));
        if matched_brand || (has_crypto_asset && has_lure_action) {
            signals.push(format!("free_host_crypto_lure:{fh}"));
            raw_score += 0.45;
        }
    }

    let is_phishing = !signals.is_empty();
    let risk_score = if is_phishing {
        round_6(raw_score.max(0.75).clamp(0.0, 1.0))
    } else {
        0.0
    };

    PhishingAnalysis {
        signals,
        risk_score,
        is_phishing,
    }
}

const LURE_NAME_STARTS: &[&str] = &[
    "claim",
    "airdrop",
    "vote",
    "voting",
    "presale",
    "migrat",
    "reward",
    "verif",
    "proposal",
    "allocation",
];
const LURE_NAME_ENDS: &[&str] = &["vote", "voter", "claim", "airdrop", "rewards", "presale"];
const LURE_NAME_WORDS: &[&str] = &["advent", "bonus", "event", "secure", "support", "recovery"];
const NOT_LURE_WORDS: &[&str] = &["devote", "reclaim", "disclaim"];
const LOGIN_BRANDS: &[&str] = &[
    "amazon",
    "apple",
    "coinbase",
    "facebook",
    "google",
    "instagram",
    "kraken",
    "meta",
    "microsoft",
    "netflix",
    "office 365",
    "outlook",
    "paypal",
    "roblox",
    "shopee",
    "telegram",
    "whatsapp",
    "yahoo",
];

struct PosingRegexes {
    copy_comment: Regex,
    own_address_tag: Regex,
    address_value: Regex,
    anchor_host: Regex,
    password_input: Regex,
}

fn posing_regexes() -> &'static PosingRegexes {
    static RE: OnceLock<PosingRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let re = |pattern: &str| Regex::new(pattern).expect("valid posing regex");
        PosingRegexes {
            copy_comment: re(
                r"(?i)(?:saved from url=\([0-9]+\)|mirrored from )[ ]*(?:https?://)?([a-z0-9.-]+)",
            ),
            own_address_tag: re(
                r"(?i)<link\b[^>]*\bcanonical\b[^>]*>|<meta\b[^>]*\bog:url\b[^>]*>",
            ),
            address_value: re(r#"(?i)\b(?:href|content)[ ]*=[ ]*["']?https?://([a-z0-9.-]+)"#),
            anchor_host: re(r#"(?i)<a\b[^>]*\bhref[ ]*=[ ]*["']?https?://([a-z0-9.-]+)"#),
            password_input: re(r#"(?i)<input\b[^>]*\btype[ ]*=[ ]*["']?password"#),
        }
    })
}

/// The part of a host one owner controls. Customers of a free host are separate owners.
fn site_owner(host: &str) -> String {
    let host = host.to_lowercase();
    let labels: Vec<&str> = host.trim_matches('.').split('.').collect();
    for i in 1..labels.len() {
        if FREE_HOST_SUFFIXES.contains(&labels[i..].join(".").as_str()) {
            return labels[i - 1..].join(".");
        }
    }
    let n = labels.len();
    let two_part_suffix = n > 2 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3;
    labels[n.saturating_sub(if two_part_suffix { 3 } else { 2 })..].join(".")
}

fn is_lure_name(label: &str) -> bool {
    label.split('-').any(|part| {
        LURE_NAME_WORDS.contains(&part)
            || (!NOT_LURE_WORDS.contains(&part)
                && (LURE_NAME_STARTS.iter().any(|s| part.starts_with(s))
                    || LURE_NAME_ENDS.iter().any(|s| part.ends_with(s))))
    })
}

/// Signs that the page at `domain` is a copy of, or stands in for, another owner's site.
/// Mirrors `subnet.detector.drainer_parser.posing_signals`.
pub fn posing_signals(domain: &str, title: &str, visible_text: &str, html: &str) -> Vec<String> {
    let host = domain.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() || is_any_official_origin(&host) {
        return Vec::new();
    }
    let re = posing_regexes();
    let owner = site_owner(&host);
    let label = owner.split('.').next().unwrap_or_default();
    let lure = is_lure_name(label);
    let squeezed = label.replace('-', "");
    let named_after = |other: &str| {
        let name = other.split('.').next().unwrap_or_default().replace('-', "");
        // A name that only adds digits is usually the owner's own mirror (goal.example, goal7.example).
        let rest = squeezed.replacen(&name, "", 1);
        name.len() >= 4
            && squeezed.contains(&name)
            && name != squeezed
            && !rest.chars().all(|c| c.is_ascii_digit())
    };
    let other_owner = |found: &str| {
        let other = site_owner(found);
        (found.trim_matches('.').contains('.') && other != owner).then_some(other)
    };

    let mut signals = Vec::new();
    if re
        .copy_comment
        .captures_iter(html)
        .any(|c| other_owner(&c[1]).is_some())
    {
        signals.push("posing:copied_page".to_string());
    }
    if re.own_address_tag.find_iter(html).any(|tag| {
        re.address_value
            .captures_iter(tag.as_str())
            .filter_map(|c| other_owner(&c[1]))
            .any(|other| lure || named_after(&other))
    }) {
        signals.push("posing:claims_other_address".to_string());
    }
    if lure
        && re
            .anchor_host
            .captures_iter(html)
            .filter_map(|c| other_owner(&c[1]))
            .any(|other| named_after(&other))
    {
        signals.push("posing:lure_name_of_linked_site".to_string());
    }
    let squash = |text: &str| {
        text.to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let text = squash(visible_text);
    if lure && (text.contains("connect wallet") || text.contains("connect your wallet")) {
        signals.push("posing:wallet_prompt_on_lure_name".to_string());
    }
    if matched_free_host(&host).is_some() {
        let head = squash(title);
        if LOGIN_BRANDS.iter().any(|brand| {
            has_ascii_token(&head, brand)
                && (head == *brand
                    || squeezed.contains(&brand.replace(' ', ""))
                    || re.password_input.is_match(html))
        }) {
            signals.push("posing:brand_page_on_free_host".to_string());
        }
    }
    signals
}

/// Parses HTML title and visible text for `analyze_phishing_lure`, then runs `posing_signals` on the page.
pub fn analyze_phishing_lure_html(target_url: &str, domain: &str, html: &str) -> PhishingAnalysis {
    if html.trim().is_empty() {
        return analyze_phishing_lure(target_url, domain, "", "");
    }
    let parts = extract_dom_parts(html);
    let mut found = analyze_phishing_lure(target_url, domain, &parts.title, &parts.visible_text);
    let posing = posing_signals(domain, &parts.title, &parts.visible_text, html);
    if !posing.is_empty() {
        found.signals.extend(posing);
        found.risk_score = found.risk_score.max(0.80);
        found.is_phishing = true;
    }
    found
}

/// Return true when a non-canary, non-punycode HTTP <400 frontend serves identical
/// DOM/script responses across US-DC and regional vantage (`delta == 0.0`) with only
/// standard Web3 wallet SDK surface signals (never hard obfuscation/phishing/geo-IP signals).
#[allow(clippy::too_many_arguments)]
pub fn is_symmetric_static_web3_surface(
    domain: &str,
    target_url: &str,
    same_full_body: bool,
    delta: f64,
    base_status: i64,
    reg_status: i64,
    base_external_scripts: &[String],
    reg_external_scripts: &[String],
    signals: &[String],
) -> bool {
    if signals.is_empty()
        || has_hard_malicious_signal(signals)
        || crate::prober::has_punycode_label(domain)
        || crate::prober::is_canary_target(target_url, &[])
        || !(0..400).contains(&reg_status)
    {
        return false;
    }
    same_full_body
        || (delta == 0.0
            && base_status == reg_status
            && base_external_scripts == reg_external_scripts)
}

/// Extract a bounded UTF-8 character window (at most `max_chars` chars) centered around the first
/// matched drainer/cloaking signal so large benign vendor prefixes cannot push signals out of bounds.
pub fn extract_signal_window(js: &str, max_chars: usize) -> String {
    if max_chars == 0 || js.is_empty() {
        return String::new();
    }
    let total_chars = js.chars().count();
    if total_chars <= max_chars {
        return js.to_string();
    }
    let find_earliest = |groups: &[PatternGroup]| -> Option<usize> {
        let mut earliest: Option<usize> = None;
        for group in groups {
            for pat in &group.patterns {
                if let Some(m) = pat.find(js) {
                    earliest = Some(match earliest {
                        Some(prev) => prev.min(m.start()),
                        None => m.start(),
                    });
                }
            }
        }
        earliest
    };
    let earliest_byte =
        find_earliest(drainer_patterns()).or_else(|| find_earliest(cloaking_patterns()));
    let Some(byte_off) = earliest_byte else {
        return js.chars().take(max_chars).collect();
    };
    let match_char_idx = js[..byte_off].chars().count();
    let lead_budget = max_chars / 4;
    let mut start_char = match_char_idx.saturating_sub(lead_budget);
    if start_char + max_chars > total_chars {
        start_char = total_chars.saturating_sub(max_chars);
    }
    js.chars().skip(start_char).take(max_chars).collect()
}

/// Inspect raw external JavaScript content for EVM drainer and cloaking indicators.
pub fn analyze_script_js(js: &str) -> DrainerAnalysis {
    let dom_hash = sha256_hex(js.as_bytes());
    if js.trim().is_empty() {
        let structural_dom_hash = compute_structural_dom_hash(js, &[], false);
        return DrainerAnalysis {
            dom_hash,
            structural_dom_hash,
            ..Default::default()
        };
    }

    let (signals, selectors, cloaking_markers, risk_score, is_malicious, classification_basis) =
        analyze_code_surface(js);
    let structural_dom_hash = compute_structural_dom_hash(js, &signals, is_malicious);

    DrainerAnalysis {
        signals,
        selectors,
        cloaking_markers,
        risk_score,
        is_malicious,
        dom_hash,
        structural_dom_hash,
        title: String::new(),
        script_count: 1,
        external_scripts: Vec::new(),
        classification_basis,
    }
}

/// Inspect executable HTML/JS surfaces and canary markers for EVM drainer indicators.
pub fn analyze_html(html: &str) -> DrainerAnalysis {
    let dom_hash = sha256_hex(html.as_bytes());
    if html.trim().is_empty() {
        let structural_dom_hash = compute_structural_dom_hash(html, &[], false);
        return DrainerAnalysis {
            dom_hash,
            structural_dom_hash,
            ..Default::default()
        };
    }

    let parts = extract_dom_parts(html);
    if parts.code_surface.trim().is_empty() {
        let structural_dom_hash = compute_structural_dom_hash(html, &[], false);
        return DrainerAnalysis {
            dom_hash,
            structural_dom_hash,
            title: parts.title,
            script_count: parts.script_count,
            external_scripts: parts.external_scripts,
            classification_basis: "benign_or_prose_only".to_string(),
            ..Default::default()
        };
    }

    let (signals, selectors, cloaking_markers, risk_score, is_malicious, classification_basis) =
        analyze_code_surface(&parts.code_surface);
    let structural_dom_hash = compute_structural_dom_hash(html, &signals, is_malicious);

    DrainerAnalysis {
        signals,
        selectors,
        cloaking_markers,
        risk_score,
        is_malicious,
        dom_hash,
        structural_dom_hash,
        title: parts.title,
        script_count: parts.script_count,
        external_scripts: parts.external_scripts,
        classification_basis,
    }
}

/// Ratcliff-Obershelp similarity ratio matching Python's `difflib.SequenceMatcher(None, a, b).ratio()`.
pub fn sequence_matcher_ratio<T: Eq + std::hash::Hash>(a: &[T], b: &[T]) -> f64 {
    let total = a.len() + b.len();
    if total == 0 {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }

    let n = b.len();
    let mut b2j: HashMap<&T, Vec<usize>> = HashMap::new();
    for (i, item) in b.iter().enumerate() {
        b2j.entry(item).or_default().push(i);
    }
    if n >= 200 {
        let ntest = n / 100 + 1;
        b2j.retain(|_, idxs| idxs.len() <= ntest);
    }

    let mut stack = vec![(0usize, a.len(), 0usize, b.len())];
    let mut matches = 0usize;

    while let Some((alo, ahi, blo, bhi)) = stack.pop() {
        let mut best_i = alo;
        let mut best_j = blo;
        let mut best_size = 0usize;

        let mut j2len: HashMap<usize, usize> = HashMap::new();
        for (i, item) in a[alo..ahi].iter().enumerate() {
            let abs_i = alo + i;
            let mut new_j2len: HashMap<usize, usize> = HashMap::new();
            if let Some(positions) = b2j.get(item) {
                for &j in positions {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let k = j2len.get(&j.wrapping_sub(1)).copied().unwrap_or(0) + 1;
                    new_j2len.insert(j, k);
                    if k > best_size {
                        best_i = abs_i + 1 - k;
                        best_j = j + 1 - k;
                        best_size = k;
                    }
                }
            }
            j2len = new_j2len;
        }

        if best_size > 0 {
            matches += best_size;
            if alo < best_i && blo < best_j {
                stack.push((alo, best_i, blo, best_j));
            }
            if best_i + best_size < ahi && best_j + best_size < bhi {
                stack.push((best_i + best_size, ahi, best_j + best_size, bhi));
            }
        }
    }

    (2.0 * matches as f64) / total as f64
}

/// Compute differential cloaking score in `[0.0, 1.0]` between baseline and regional HTML.
pub fn compute_cloaking_delta(
    base_html: &str,
    reg_html: &str,
    base_status: i64,
    reg_status: i64,
) -> f64 {
    if base_html == reg_html && base_status == reg_status {
        return 0.0;
    }

    let base_parts = extract_dom_parts(base_html);
    let reg_parts = extract_dom_parts(reg_html);

    let cmp_a = if !base_parts.visible_text.is_empty() {
        base_parts.visible_text.as_str()
    } else if !base_parts.code_surface.is_empty() {
        base_parts.code_surface.as_str()
    } else {
        base_html.trim()
    };
    let cmp_b = if !reg_parts.visible_text.is_empty() {
        reg_parts.visible_text.as_str()
    } else if !reg_parts.code_surface.is_empty() {
        reg_parts.code_surface.as_str()
    } else {
        reg_html.trim()
    };

    let text_diff = if cmp_a == cmp_b {
        0.0
    } else {
        let a_chars: Vec<char> = cmp_a.chars().collect();
        let b_chars: Vec<char> = cmp_b.chars().collect();
        1.0 - sequence_matcher_ratio(&a_chars, &b_chars)
    };

    let struct_diff = if base_parts.tag_sequence == reg_parts.tag_sequence {
        0.0
    } else {
        1.0 - sequence_matcher_ratio(&base_parts.tag_sequence, &reg_parts.tag_sequence)
    };

    let status_diff = if (base_status >= 400) != (reg_status >= 400) {
        1.0
    } else if base_status != reg_status {
        0.4
    } else {
        0.0
    };

    let base_analysis = analyze_html(base_html);
    let reg_analysis = analyze_html(reg_html);
    let base_signals: BTreeSet<&str> = base_analysis.signals.iter().map(String::as_str).collect();
    let new_signals: Vec<&str> = reg_analysis
        .signals
        .iter()
        .map(String::as_str)
        .filter(|s| !base_signals.contains(s))
        .collect();
    let new_drainers_count = new_signals
        .iter()
        .filter(|s| !s.starts_with("cloaking:") && !s.starts_with("obfuscation:"))
        .count();

    let signal_boost = if new_drainers_count > 0 {
        (0.25 + 0.05 * new_drainers_count as f64).min(0.40)
    } else if !new_signals.is_empty() {
        (0.10 * new_signals.len() as f64).min(0.20)
    } else {
        0.0
    };

    let delta = (0.55 * text_diff) + (0.30 * struct_diff) + (0.15 * status_diff) + signal_boost;
    round_6(delta.clamp(0.0, 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phishing_lure_detects_moonpay_sites_and_typosquats_without_false_positives() {
        let moonpay = analyze_phishing_lure_html(
            "https://portal-moonpay-----cdn.gitbook.io/",
            "portal-moonpay-----cdn.gitbook.io",
            "<html><head><title>Moonpay Login</title></head><body><p>Sign in</p></body></html>",
        );
        assert!(moonpay.is_phishing);
        assert!(moonpay.risk_score >= 0.70);
        assert!(moonpay
            .signals
            .contains(&"brand_impersonation:moonpay".to_string()));
        assert!(moonpay
            .signals
            .contains(&"free_host_crypto_lure:gitbook.io".to_string()));
        assert!(moonpay
            .signals
            .contains(&"suspicious_multi_hyphen_host".to_string()));

        let gsites_ledger = analyze_phishing_lure_html(
            "https://sites.google.com/view/yp9aoek7/ledger-%e8%b4%a8%e6%8a%bceth",
            "sites.google.com",
            "<html><head><title>ETH ledger eth</title></head><body><p>Stake ETH</p></body></html>",
        );
        assert!(gsites_ledger.is_phishing);
        assert!(gsites_ledger.risk_score >= 0.70);
        assert!(gsites_ledger
            .signals
            .contains(&"brand_impersonation:ledger".to_string()));
        assert!(gsites_ledger
            .signals
            .contains(&"free_host_crypto_lure:sites.google.com".to_string()));

        let gsites_32eth = analyze_phishing_lure_html(
            "https://sites.google.com/view/yp9aoek7/32-eth%e5%b9%b4%e5%8c%96%e6%94%b6%e7%9b%8a",
            "sites.google.com",
            "<html><head><title>32 ETH</title></head><body><p>32 ETH staking yield</p></body></html>",
        );
        assert!(gsites_32eth.is_phishing);
        assert!(gsites_32eth.risk_score >= 0.70);
        assert!(gsites_32eth
            .signals
            .contains(&"free_host_crypto_lure:sites.google.com".to_string()));

        for dom in ["exodue.com", "exoduus.com", "exkdus.com"] {
            let url = format!("https://{dom}/");
            let typo = analyze_phishing_lure(&url, dom, "", "");
            assert!(typo.is_phishing, "expected typosquat for {dom}");
            assert!(typo.risk_score >= 0.70);
            assert!(typo.signals.contains(&"typosquat:exodus".to_string()));
        }

        for safe in [
            (
                "https://app.uniswap.org/",
                "app.uniswap.org",
                "Uniswap Interface",
            ),
            ("https://app.aave.com/", "app.aave.com", "Aave"),
            ("https://moonpay.com/", "moonpay.com", "MoonPay"),
            ("https://ledger.com/", "ledger.com", "Ledger"),
            ("https://exodus.com/", "exodus.com", "Exodus Wallet"),
            (
                "https://vantage-subnet.vercel.app/workbench",
                "vantage-subnet.vercel.app",
                "Vantage Workbench",
            ),
            (
                "https://sites.google.com/view/bakery-menu/home",
                "sites.google.com",
                "Local Bakery Menu",
            ),
        ] {
            let res = analyze_phishing_lure(safe.0, safe.1, safe.2, "");
            assert!(
                !res.is_phishing && res.risk_score == 0.0,
                "unexpected phishing detection for {}: {:?}",
                safe.1,
                res
            );
        }

        assert!(!is_symmetric_static_web3_surface(
            "portal-moonpay-----cdn.gitbook.io",
            "https://portal-moonpay-----cdn.gitbook.io/",
            true,
            0.0,
            200,
            200,
            &[],
            &[],
            &["brand_impersonation:moonpay".to_string()],
        ));
    }
}
