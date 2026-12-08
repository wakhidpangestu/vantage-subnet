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
    signals
        .iter()
        .any(|s| s == "cloaking:geo" || s.starts_with("obfuscation:") || s == "eth_sign_phishing")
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
