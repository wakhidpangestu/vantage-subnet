"""DOM spoofing, EVM drainer selector, and geo/webdriver cloaking detector."""

from dataclasses import dataclass, field
from difflib import SequenceMatcher
import hashlib
import json
import os
import re
from typing import Dict, Iterable, List, Optional, Pattern, Sequence, Set, Tuple
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup

PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3"

VERIFIED_DEFI_ORIGINS = frozenset(
    {
        "app.uniswap.org",
        "uniswap.org",
        "opensea.io",
        "app.aave.com",
        "app.1inch.io",
        "blur.io",
        "app.compound.finance",
        "app.compound.xyz",
        "app.curve.fi",
        "curve.fi",
        "stake.lido.fi",
        "lido.fi",
        "app.ens.domains",
        "app.safe.global",
        "jup.ag",
        "raydium.io",
        "orca.so",
        "marinade.finance",
        "tensor.trade",
        "magiceden.io",
        "app.pendle.finance",
        "swap.cow.fi",
        "pancakeswap.finance",
        "pancake.xyz",
        "app.morpho.org",
        "aerodrome.finance",
        "app.balancer.fi",
        "app.gmx.io",
        "app.ethena.fi",
        "stargate.finance",
        "app.eigenlayer.xyz",
        "eigenlayer.xyz",
        "app.hyperliquid.xyz",
        "polymarket.com",
    }
)


def _normalize_verified_origin_token(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return ""
    if "://" in cleaned:
        try:
            return (urlsplit(cleaned).hostname or "").rstrip(".").lower()
        except ValueError:
            return ""
    return cleaned.rstrip("/").rstrip(".")


def is_verified_defi_origin(domain: str) -> bool:
    """Return True if domain is in VERIFIED_DEFI_ORIGINS or VANTAGE_VERIFIED_ORIGINS."""
    norm = (domain or "").strip().rstrip(".").lower()
    if not norm:
        return False
    if norm in VERIFIED_DEFI_ORIGINS:
        return True
    extra = {
        _normalize_verified_origin_token(part)
        for part in os.getenv("VANTAGE_VERIFIED_ORIGINS", "").split(",")
        if part.strip()
    }
    return norm in extra


def has_hard_malicious_signal(signals: Sequence[str]) -> bool:
    """Return True when signals include hard obfuscation, eth_sign phishing, brand impersonation, or geo-IP evasion.

    Standalone browser-detection markers (``cloaking:webdriver``) or Solana wallet adapter
    methods (``solana_drainer``) on symmetric ``delta == 0.0`` DeFi origins are captured
    in ``detected_web3_surface`` unless paired with obfuscation, brand impersonation, or eth_sign phishing.
    """
    return any(
        s == "cloaking:geo"
        or s.startswith("obfuscation:")
        or s == "eth_sign_phishing"
        or s.startswith("brand_impersonation:")
        or s.startswith("free_host_crypto_lure:")
        or s.startswith("typosquat:")
        or s.startswith("posing:")
        or s == "suspicious_multi_hyphen_host"
        or s == "punycode_homograph"
        for s in signals
    )


def _is_canary_url_for_web3_gate(target_url: str) -> bool:
    cleaned = (target_url or "").strip()
    if not cleaned:
        return False
    try:
        host = (urlsplit(cleaned).hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    canary_hosts = {
        h.strip().rstrip(".").lower()
        for h in os.getenv("VANTAGE_CANARY_HOSTS", "").split(",")
        if h.strip()
    }
    return bool(host and host in canary_hosts)


def is_symmetric_static_web3_surface(
    domain: str,
    target_url: str,
    *,
    same_full_body: bool,
    delta: float,
    base_status: int,
    reg_status: int,
    base_external_scripts: Sequence[str],
    reg_external_scripts: Sequence[str],
    signals: Sequence[str],
) -> bool:
    """Return True when a non-canary, non-punycode HTTP <400 frontend serves identical
    DOM/script responses across US-DC and regional vantage (`delta == 0.0`) with only
    standard Web3 wallet SDK surface signals.
    """
    norm_domain = (domain or "").strip().rstrip(".").lower()
    has_punycode = any(lbl.startswith("xn--") for lbl in norm_domain.split(".") if lbl)
    if (
        not signals
        or has_hard_malicious_signal(signals)
        or has_punycode
        or _is_canary_url_for_web3_gate(target_url)
        or not (0 <= int(reg_status) < 400)
    ):
        return False
    return bool(
        same_full_body
        or (
            delta == 0.0
            and int(base_status) == int(reg_status)
            and list(base_external_scripts) == list(reg_external_scripts)
        )
    )

_NON_EXECUTABLE_SCRIPT_TYPES = frozenset({
    "application/json",
    "application/ld+json",
    "text/plain",
    "importmap",
    "speculationrules",
})

# Map canonical signal names to compiled regex patterns.
# Keep function-name patterns scoped to JS/ABI call syntax to avoid prose false positives.
DRAINER_PATTERNS: Dict[str, Tuple[Pattern[str], ...]] = {
    "Permit2": (
        re.compile(r"\bpermit2\b", re.IGNORECASE),
        re.compile(r"\bPermit(?:Single|Batch|TransferFrom)\b"),
        re.compile(r"0x30f28b7a", re.IGNORECASE),
        re.compile(r"0x2b67b570", re.IGNORECASE),
        re.compile(re.escape(PERMIT2_ADDRESS), re.IGNORECASE),
    ),
    "approve(0x095ea7b3)": (
        re.compile(r"0x095ea7b3", re.IGNORECASE),
        re.compile(r"\.approve\s*\("),
        re.compile(r"\bapprove\s*\(\s*address\b", re.IGNORECASE),
    ),
    "setApprovalForAll(0xa22cb465)": (
        re.compile(r"0xa22cb465", re.IGNORECASE),
        re.compile(r"\bsetApprovalForAll\b"),
    ),
    "permit(0xd505accf)": (
        re.compile(r"0xd505accf", re.IGNORECASE),
        re.compile(r"\.permit\s*\("),
        re.compile(r"\bpermit\s*\(\s*address\s*,\s*address\b", re.IGNORECASE),
    ),
    "Seaport(0xfb0f3ee1)": (
        re.compile(r"0xfb0f3ee1", re.IGNORECASE),
        re.compile(r"0xb3a34c4c", re.IGNORECASE),
        re.compile(r"\bfulfillBasicOrder\b"),
        re.compile(r"\bfulfillOrder\b"),
        re.compile(r"\bOrderComponents\b"),
        re.compile(r"\bConduitController\b"),
    ),
    "UniversalRouter(0x3593564c)": (
        re.compile(r"0x3593564c", re.IGNORECASE),
        re.compile(r"\bPERMIT2_PERMIT_BATCH\b"),
        re.compile(r"\bPERMIT2_TRANSFER_FROM(?:_BATCH)?\b"),
    ),
    "increaseAllowance(0x39509351)": (
        re.compile(r"0x39509351", re.IGNORECASE),
        re.compile(r"\.increaseAllowance\s*\("),
        re.compile(r"\bincreaseAllowance\s*\(\s*address\b", re.IGNORECASE),
    ),
    "multicall(0xac9650d8)": (
        re.compile(r"0xac9650d8", re.IGNORECASE),
        re.compile(r"0x5ae401dc", re.IGNORECASE),
    ),
    "eth_sendTransaction": (
        re.compile(r"\beth_sendTransaction\b"),
    ),
    "eth_signTypedData_v4": (
        re.compile(r"\beth_signTypedData_v4\b"),
    ),
    "eth_sign_phishing": (
        re.compile(
            r"\b(?:eth_sign|personal_sign)\b[\s\S]{0,600}?"
            r"(?:0x[0-9a-fA-F]{8,}|wants you to sign in with your Ethereum account|\bSIWE\b|\bNonce:\s*[A-Za-z0-9]+)",
            re.IGNORECASE,
        ),
        re.compile(
            r"(?:0x[0-9a-fA-F]{8,}|wants you to sign in with your Ethereum account|\bSIWE\b|\bNonce:\s*[A-Za-z0-9]+)"
            r"[\s\S]{0,600}?\b(?:eth_sign|personal_sign)\b",
            re.IGNORECASE,
        ),
    ),
    "solana_drainer": (
        re.compile(
            r"(?:\bphantom\.solana\b|\bwindow\.solana\b|\bsolana\.)[\s\S]{0,800}?"
            r"\b(?:signAllTransactions|signAndSendTransaction)\b"
        ),
        re.compile(
            r"\b(?:signAllTransactions|signAndSendTransaction)\b[\s\S]{0,800}?"
            r"(?:\bphantom\.solana\b|\bwindow\.solana\b|\bsolana\.)"
        ),
    ),
}

SELECTOR_PATTERN = re.compile(
    r"\b(0x(?:095ea7b3|a22cb465|d505accf|30f28b7a|2b67b570|fb0f3ee1|b3a34c4c|3593564c|39509351|ac9650d8|5ae401dc))[0-9a-f]*\b",
    re.IGNORECASE,
)

_MAX_SRCDOC_DEPTH = 4
_CTRL_WS_RE = re.compile(r"[\x00-\x20\x7f]+")

CLOAKING_PATTERNS: Dict[str, Tuple[Pattern[str], ...]] = {
    "cloaking:webdriver": (
        re.compile(r"\bnavigator\.webdriver\b"),
        re.compile(r"\b(?:__webdriver_evaluate|__selenium_unwrapped|callPhantom|_phantom)\b"),
        re.compile(r"\bHeadlessChrome\b"),
        re.compile(r"\b(?:puppeteer|playwright)\b", re.IGNORECASE),
    ),
    "cloaking:geo": (
        re.compile(r"\bcf-ipcountry\b", re.IGNORECASE),
        re.compile(r"\b(?:geoip|ipapi\.co|ipinfo\.io|is_datacenter)\b", re.IGNORECASE),
    ),
    "obfuscation:eval_hex": (
        re.compile(
            r"(?:\beval\s*\(|\bnew\s+Function\s*\()[\s\S]{0,400}?"
            r"(?:(?:\\x[0-9a-fA-F]{2}){2,}|\batob\s*\(|String\.fromCharCode\s*\()"
        ),
        re.compile(
            r"(?:(?:\\x[0-9a-fA-F]{2}){3,}|\batob\s*\([^)]{4,}\))[\s\S]{0,400}?"
            r"(?:\beval\s*\(|\bnew\s+Function\s*\()"
        ),
    ),
}

_SIGNAL_WEIGHTS: Dict[str, float] = {
    "Permit2": 0.35,
    "approve(0x095ea7b3)": 0.35,
    "setApprovalForAll(0xa22cb465)": 0.35,
    "permit(0xd505accf)": 0.35,
    "Seaport(0xfb0f3ee1)": 0.35,
    "UniversalRouter(0x3593564c)": 0.35,
    "increaseAllowance(0x39509351)": 0.30,
    "multicall(0xac9650d8)": 0.25,
    "eth_sendTransaction": 0.30,
    "eth_signTypedData_v4": 0.30,
    "eth_sign_phishing": 0.30,
    "solana_drainer": 0.35,
    "cloaking:webdriver": 0.20,
    "cloaking:geo": 0.20,
    "obfuscation:eval_hex": 0.20,
}


@dataclass
class DrainerAnalysis:
    """Structured result of static HTML/JS drainer and cloaking inspection."""

    signals: List[str] = field(default_factory=list)
    selectors: List[str] = field(default_factory=list)
    cloaking_markers: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    is_malicious: bool = False
    dom_hash: str = ""
    structural_dom_hash: str = ""
    title: str = ""
    script_count: int = 0
    external_scripts: List[str] = field(default_factory=list)
    classification_basis: str = "benign_or_prose_only"


def _validate_html(html: str, name: str = "html") -> None:
    if not isinstance(html, str):
        raise TypeError(f"{name} must be a str")


def _extract_dom_parts_inner(
    html: str,
    depth: int = 0,
) -> Tuple[str, List[str], str, List[str], int, str]:
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""

    scripts: List[str] = []
    external_scripts: List[str] = []
    script_count = 0
    for tag in soup.find_all("script"):
        raw_type = tag.get("type")
        if isinstance(raw_type, list):
            raw_type = " ".join(str(item) for item in raw_type)
        if isinstance(raw_type, str):
            norm_type = raw_type.split(";", 1)[0].strip().lower()
            if norm_type in _NON_EXECUTABLE_SCRIPT_TYPES:
                continue
        script_count += 1
        src = tag.get("src")
        if isinstance(src, str) and src.strip():
            external_scripts.append(src.strip())
        inline = tag.string or tag.get_text() or ""
        if inline:
            scripts.append(inline)

    canary_blocks: List[str] = []
    for tag in soup.find_all(attrs={"data-vantage-canary": "drainer-sim"}):
        canary_text = tag.get_text(" ", strip=True)
        if canary_text:
            canary_blocks.append(canary_text)

    tag_sequence = [tag.name for tag in soup.find_all(True) if tag.name]

    attr_values: List[str] = []
    iframe_surfaces: List[str] = []
    for tag in soup.find_all(True):
        if tag.name == "iframe" and depth < _MAX_SRCDOC_DEPTH:
            srcdoc = tag.get("srcdoc")
            if isinstance(srcdoc, str) and srcdoc.strip():
                _, _, _, sub_ext, sub_sc, sub_surface = _extract_dom_parts_inner(srcdoc, depth + 1)
                external_scripts.extend(sub_ext)
                script_count += sub_sc
                if sub_surface:
                    iframe_surfaces.append(sub_surface)
        for attr_name, raw_val in tag.attrs.items():
            if not isinstance(attr_name, str):
                continue
            attr_lower = attr_name.lower()
            val = " ".join(raw_val) if isinstance(raw_val, list) else raw_val
            if not isinstance(val, str) or not val.strip():
                continue
            if attr_lower.startswith("on"):
                attr_values.append(val)
            elif attr_lower in ("href", "action", "src", "formaction"):
                # Strip ASCII control chars & whitespace so "java\tscript:" cannot evade detection.
                compact = _CTRL_WS_RE.sub("", val).lower()
                if compact.startswith("javascript:"):
                    attr_values.append(val)

    # Strip non-visible tags before computing visible text diff
    for hidden in soup(["script", "style", "noscript"]):
        hidden.decompose()
    visible_text = " ".join(soup.get_text(" ", strip=True).split())

    code_surface = "\n".join(scripts + attr_values + canary_blocks + iframe_surfaces)
    return visible_text, tag_sequence, title, external_scripts, script_count, code_surface


def _extract_dom_parts(html: str) -> Tuple[str, List[str], str, List[str], int, str]:
    return _extract_dom_parts_inner(html, 0)


_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_VOLATILE_ATTR_RE = re.compile(
    r"""\b(nonce|data-nonce|data-request-id|data-ray-id|integrity|[a-z0-9_-]*csrf[-_]?token)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)""",
    re.IGNORECASE,
)
_META_CSRF_AFTER_RE = re.compile(
    r"""(<meta\b[^>]*csrf[-_]?token[^>]*\bcontent\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)""",
    re.IGNORECASE,
)
_META_CSRF_BEFORE_RE = re.compile(
    r"""(<meta\b[^>]*\bcontent\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)([^>]*csrf[-_]?token)""",
    re.IGNORECASE,
)
_DYNAMIC_QUERY_RE = re.compile(r"""([?&](?:v|t|ts|nonce|cb)=)[^&#"'\s>]+""", re.IGNORECASE)
_UUID_TOKEN_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_HEX24_TOKEN_RE = re.compile(r"(^|[^0-9a-fx])[0-9a-f]{24,}\b", re.IGNORECASE)
_TAG_NAME_RE = re.compile(r"<(/?[A-Za-z][A-Za-z0-9:-]*)")


# Per-request tokens that two independent fetches of the same page can never share byte-for-byte.
# Deliberately narrower than _VOLATILE_ATTR_RE: SRI ``integrity`` hashes, ``?v=`` cache busters,
# UUIDs and long hex strings are often static build artifacts, so they do not count here.
_PER_REQUEST_MARKUP_RE = re.compile(
    r"""\b(?:nonce|data-nonce|data-request-id|data-ray-id|[a-z0-9_-]*csrf[-_]?token)\s*=\s*(?:"[^"]+"|'[^']+'|[^\s>"']+)"""
    r"""|<meta\b[^>]*csrf[-_]?token[^>]*>"""
    r"""|[?&](?:t|ts|nonce|cb)=[^&#"'\s>]+""",
    re.IGNORECASE,
)


def has_volatile_markup(html: str) -> bool:
    """True when ``html`` carries per-request tokens (CSP nonce, Ray-ID, CSRF, ts/nonce/cb query).

    Used by the cross-miner mirror detector: two miners on different ``/24`` prefixes returning
    byte-identical bytes for such a page fetched one copy and shared it. Mirrored in Rust as
    ``vantage_core::drainer::has_volatile_markup``.
    """
    if not isinstance(html, str) or not html:
        return False
    return _PER_REQUEST_MARKUP_RE.search(_HTML_COMMENT_RE.sub("", html)) is not None


def compute_structural_dom_hash(html: str, signals: List[str], is_malicious: bool) -> str:
    """Compute a canonical structural DOM hash invariant to volatile dynamic tokens."""
    _validate_html(html, "html")
    s = _HTML_COMMENT_RE.sub("", html)
    s = _VOLATILE_ATTR_RE.sub(lambda m: f'{m.group(1).lower()}=""', s)
    s = _META_CSRF_AFTER_RE.sub(r'\1""', s)
    s = _META_CSRF_BEFORE_RE.sub(r'\1""\2', s)
    s = _DYNAMIC_QUERY_RE.sub(lambda m: f"{m.group(1).lower()}<TOK>", s)
    s = _UUID_TOKEN_RE.sub("<TOK>", s)
    s = _HEX24_TOKEN_RE.sub(r"\1<TOK>", s)
    s = _TAG_NAME_RE.sub(lambda m: f"<{m.group(1).lower()}", s)
    structural_text = " ".join(s.split())
    payload = {
        "is_malicious": bool(is_malicious),
        "signals": sorted(str(sig) for sig in signals),
        "structural_text": structural_text,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _analyze_code_surface(
    scan_surface: str,
) -> Tuple[List[str], List[str], List[str], float, bool, str]:
    signals: List[str] = []
    for label, patterns in DRAINER_PATTERNS.items():
        if any(pat.search(scan_surface) for pat in patterns):
            signals.append(label)

    cloaking_markers: List[str] = []
    for label, patterns in CLOAKING_PATTERNS.items():
        if any(pat.search(scan_surface) for pat in patterns):
            cloaking_markers.append(label)
            signals.append(label)

    selectors = sorted({m.lower() for m in SELECTOR_PATTERN.findall(scan_surface)})

    raw_score = sum(_SIGNAL_WEIGHTS.get(sig, 0.15) for sig in signals)
    risk_score = round(min(1.0, max(0.0, raw_score)), 6)
    has_drainer = any(not s.startswith(("cloaking:", "obfuscation:")) for s in signals)
    is_malicious = has_drainer or risk_score >= 0.40
    classification_basis = "executable_js_or_canary" if (signals or selectors) else "benign_or_prose_only"
    return signals, selectors, cloaking_markers, risk_score, is_malicious, classification_basis


def extract_signal_window(js: str, max_chars: int) -> str:
    """Extract a bounded window (<= max_chars) around the first matched drainer/cloaking signal."""
    _validate_html(js, "js")
    if max_chars <= 0 or not js:
        return ""
    if len(js) <= max_chars:
        return js
    def _find_earliest(groups: Sequence[Tuple[Pattern[str], ...]]) -> Optional[int]:
        pos_min: Optional[int] = None
        for patterns in groups:
            for pat in patterns:
                m = pat.search(js)
                if m is not None:
                    pos = m.start()
                    if pos_min is None or pos < pos_min:
                        pos_min = pos
        return pos_min

    earliest = _find_earliest(tuple(DRAINER_PATTERNS.values()))
    if earliest is None:
        earliest = _find_earliest(tuple(CLOAKING_PATTERNS.values()))
    if earliest is None:
        return js[:max_chars]
    lead_budget = max_chars // 4
    start = max(0, earliest - lead_budget)
    if start + max_chars > len(js):
        start = max(0, len(js) - max_chars)
    return js[start : start + max_chars]


def analyze_script_js(js: str) -> DrainerAnalysis:
    """Inspect raw external JavaScript content for EVM drainer and cloaking indicators."""
    _validate_html(js, "js")
    dom_hash = hashlib.sha256(js.encode("utf-8", errors="replace")).hexdigest()
    if not js.strip():
        return DrainerAnalysis(
            dom_hash=dom_hash,
            structural_dom_hash=compute_structural_dom_hash(js, [], False),
        )

    signals, selectors, cloaking_markers, risk_score, is_malicious, classification_basis = _analyze_code_surface(js)
    return DrainerAnalysis(
        signals=signals,
        selectors=selectors,
        cloaking_markers=cloaking_markers,
        risk_score=risk_score,
        is_malicious=is_malicious,
        dom_hash=dom_hash,
        structural_dom_hash=compute_structural_dom_hash(js, signals, is_malicious),
        title="",
        script_count=1,
        external_scripts=[],
        classification_basis=classification_basis,
    )


def analyze_html(html: str) -> DrainerAnalysis:
    """Inspect executable HTML/JS surfaces and canary markers for EVM drainer indicators."""
    _validate_html(html, "html")
    dom_hash = hashlib.sha256(html.encode("utf-8", errors="replace")).hexdigest()
    if not html.strip():
        return DrainerAnalysis(
            dom_hash=dom_hash,
            structural_dom_hash=compute_structural_dom_hash(html, [], False),
        )

    _, _, title, external_scripts, script_count, code_surface = _extract_dom_parts(html)
    if not code_surface.strip():
        return DrainerAnalysis(
            dom_hash=dom_hash,
            structural_dom_hash=compute_structural_dom_hash(html, [], False),
            title=title,
            script_count=script_count,
            external_scripts=external_scripts,
            classification_basis="benign_or_prose_only",
        )

    signals, selectors, cloaking_markers, risk_score, is_malicious, classification_basis = _analyze_code_surface(
        code_surface
    )
    structural_dom_hash = compute_structural_dom_hash(html, signals, is_malicious)

    return DrainerAnalysis(
        signals=signals,
        selectors=selectors,
        cloaking_markers=cloaking_markers,
        risk_score=risk_score,
        is_malicious=is_malicious,
        dom_hash=dom_hash,
        structural_dom_hash=structural_dom_hash,
        title=title,
        script_count=script_count,
        external_scripts=external_scripts,
        classification_basis=classification_basis,
    )


def compute_cloaking_delta(
    base_html: str,
    reg_html: str,
    base_status: int = 200,
    reg_status: int = 200,
) -> float:
    """Compute differential cloaking score in [0.0, 1.0] between baseline and regional HTML."""
    _validate_html(base_html, "base_html")
    _validate_html(reg_html, "reg_html")

    if base_html == reg_html and base_status == reg_status:
        return 0.0

    base_text, base_tags, _, _, _, base_code = _extract_dom_parts(base_html)
    reg_text, reg_tags, _, _, _, reg_code = _extract_dom_parts(reg_html)

    cmp_a = base_text or base_code or base_html.strip()
    cmp_b = reg_text or reg_code or reg_html.strip()
    if cmp_a == cmp_b:
        text_diff = 0.0
    else:
        text_diff = 1.0 - SequenceMatcher(None, cmp_a, cmp_b).ratio()

    if base_tags == reg_tags:
        struct_diff = 0.0
    else:
        struct_diff = 1.0 - SequenceMatcher(None, base_tags, reg_tags).ratio()

    if (base_status >= 400) != (reg_status >= 400):
        status_diff = 1.0
    elif base_status != reg_status:
        status_diff = 0.4
    else:
        status_diff = 0.0

    base_signals: Set[str] = set(analyze_html(base_html).signals)
    reg_signals: Set[str] = set(analyze_html(reg_html).signals)
    new_signals = reg_signals - base_signals
    new_drainers = [s for s in new_signals if not s.startswith(("cloaking:", "obfuscation:"))]

    signal_boost = 0.0
    if new_drainers:
        signal_boost = min(0.40, 0.25 + 0.05 * len(new_drainers))
    elif new_signals:
        signal_boost = min(0.20, 0.10 * len(new_signals))

    delta = (0.55 * text_diff) + (0.30 * struct_diff) + (0.15 * status_diff) + signal_boost
    return round(min(1.0, max(0.0, delta)), 6)


_ZERO_EVM_ADDRESS = "0x0000000000000000000000000000000000000000"
_UR_MSG_SENDER = "0x0000000000000000000000000000000000000001"
_UR_ADDRESS_THIS = "0x0000000000000000000000000000000000000002"


def _abi_read_u256(data: bytes, byte_offset: int) -> Optional[int]:
    if byte_offset < 0 or byte_offset + 32 > len(data):
        return None
    return int.from_bytes(data[byte_offset : byte_offset + 32], "big")


def _abi_read_address(data: bytes, byte_offset: int) -> Optional[str]:
    if byte_offset < 0 or byte_offset + 32 > len(data):
        return None
    return "0x" + data[byte_offset + 12 : byte_offset + 32].hex()


def _abi_read_bytes(data: bytes, byte_offset: int, max_bytes: int = 16384) -> Optional[bytes]:
    length = _abi_read_u256(data, byte_offset)
    if length is None or length > max_bytes or byte_offset + 32 + length > len(data):
        return None
    return data[byte_offset + 32 : byte_offset + 32 + length]


def _is_trusted_router_recipient(
    addr: str,
    from_addr: str,
    canonical_spenders: Sequence[str] | Set[str] | frozenset[str],
) -> bool:
    norm = addr.lower()
    if norm in (_ZERO_EVM_ADDRESS, _UR_MSG_SENDER, _UR_ADDRESS_THIS):
        return True
    if from_addr and norm == from_addr:
        return True
    return norm in canonical_spenders


def inspect_router_marketplace_calldata(
    selector: str,
    params_hex: str,
    from_addr: str,
    canonical_spenders: Sequence[str] | Set[str] | frozenset[str],
) -> List[str]:
    """Decode UniversalRouter (`0x3593564c`) and Seaport (`0xfb0f3ee1`/`0xb3a34c4c`) calldata recipients.

    Returns human-readable hijack reason strings whenever decoded calldata routes assets
    to an unverified third-party recipient or specifies zero consideration.
    """
    clean_hex = (params_hex or "").strip().lower()
    if len(clean_hex) < 64 or len(clean_hex) % 2 != 0:
        return []
    try:
        data = bytes.fromhex(clean_hex)
    except ValueError:
        return []

    norm_from = (from_addr or "").strip().lower()
    reasons: List[str] = []

    if selector == "0x3593564c":
        cmd_off = _abi_read_u256(data, 0)
        inputs_off = _abi_read_u256(data, 32)
        if cmd_off is None or inputs_off is None:
            return []
        commands = _abi_read_bytes(data, cmd_off, max_bytes=64)
        inputs_len = _abi_read_u256(data, inputs_off)
        if commands is None or inputs_len is None or inputs_len > 64:
            return []
        array_base = inputs_off + 32
        for idx in range(min(len(commands), inputs_len)):
            elem_rel = _abi_read_u256(data, array_base + idx * 32)
            if elem_rel is None:
                continue
            elem_bytes = _abi_read_bytes(data, array_base + elem_rel, max_bytes=8192)
            if elem_bytes is None:
                continue
            cmd = commands[idx] & 0x3F
            recipient: Optional[str] = None
            if cmd in (0x04, 0x05, 0x06, 0x02):
                # SWEEP(0x04), TRANSFER(0x05), PAY_PORTION(0x06), PERMIT2_TRANSFER_FROM(0x02): word 1 is recipient
                recipient = _abi_read_address(elem_bytes, 32)
            elif cmd in (0x00, 0x01, 0x08, 0x09, 0x0B, 0x0C):
                # Swaps / WRAP_ETH / UNWRAP_WETH: word 0 is recipient
                recipient = _abi_read_address(elem_bytes, 0)
            if (
                recipient is not None
                and recipient != _ZERO_EVM_ADDRESS
                and not _is_trusted_router_recipient(recipient, norm_from, canonical_spenders)
            ):
                msg = (
                    f"UniversalRouter calldata command 0x{cmd:02x} routes assets to "
                    f"unverified third-party recipient {recipient}"
                )
                if msg not in reasons:
                    reasons.append(msg)
        return reasons

    if selector == "0xfb0f3ee1":
        # fulfillBasicOrder(BasicOrderParameters parameters)
        base = _abi_read_u256(data, 0)
        if base is None or base + 17 * 32 > len(data):
            return []
        cons_amount = _abi_read_u256(data, base + 2 * 32)
        offerer = _abi_read_address(data, base + 3 * 32)
        offer_token = _abi_read_address(data, base + 5 * 32)
        offer_amount = _abi_read_u256(data, base + 7 * 32)
        addl_rel = _abi_read_u256(data, base + 16 * 32)
        if cons_amount == 0:
            reasons.append("Seaport fulfillBasicOrder calldata specifies zero considerationAmount")
        if offer_token == _ZERO_EVM_ADDRESS and offer_amount == 0:
            if offerer and not _is_trusted_router_recipient(offerer, norm_from, canonical_spenders):
                reasons.append(
                    f"Seaport fulfillBasicOrder calldata routes consideration to third-party {offerer} with zero offer"
                )
        if addl_rel is not None:
            arr_base = base + addl_rel
            arr_len = _abi_read_u256(data, arr_base)
            if arr_len is not None and arr_len <= 32:
                for j in range(arr_len):
                    amt = _abi_read_u256(data, arr_base + 32 + j * 64)
                    rec = _abi_read_address(data, arr_base + 32 + j * 64 + 32)
                    if (
                        amt
                        and amt > 0
                        and rec is not None
                        and rec != _ZERO_EVM_ADDRESS
                        and not _is_trusted_router_recipient(rec, norm_from, canonical_spenders)
                    ):
                        msg = (
                            f"Seaport fulfillBasicOrder calldata routes additionalRecipient payout "
                            f"to unverified third-party {rec}"
                        )
                        if msg not in reasons:
                            reasons.append(msg)
        return reasons

    if selector == "0xb3a34c4c":
        # fulfillOrder((OrderParameters parameters, bytes signature) order, bytes32 fulfillerConduitKey)
        order_base = _abi_read_u256(data, 0)
        if order_base is None:
            return []
        op_rel = _abi_read_u256(data, order_base)
        if op_rel is None:
            return []
        op_base = order_base + op_rel
        if op_base + 4 * 32 > len(data):
            return []
        offerer = _abi_read_address(data, op_base)
        cons_rel = _abi_read_u256(data, op_base + 3 * 32)
        if cons_rel is None:
            return []
        cons_base = op_base + cons_rel
        cons_len = _abi_read_u256(data, cons_base)
        if cons_len is None or cons_len > 32:
            return []
        if cons_len == 0:
            reasons.append("Seaport fulfillOrder calldata specifies empty consideration")
            return reasons
        nonzero_recipients: List[str] = []
        for j in range(cons_len):
            item_base = cons_base + 32 + j * 192
            start_amt = _abi_read_u256(data, item_base + 3 * 32)
            end_amt = _abi_read_u256(data, item_base + 4 * 32)
            rec = _abi_read_address(data, item_base + 5 * 32)
            if rec is None:
                continue
            if (start_amt or 0) > 0 or (end_amt or 0) > 0:
                nonzero_recipients.append(rec)
                if (
                    rec != _ZERO_EVM_ADDRESS
                    and rec != offerer
                    and not _is_trusted_router_recipient(rec, norm_from, canonical_spenders)
                ):
                    msg = (
                        f"Seaport fulfillOrder calldata consideration routes payout to "
                        f"unverified third-party {rec}"
                    )
                    if msg not in reasons:
                        reasons.append(msg)
        if not nonzero_recipients:
            reasons.append("Seaport fulfillOrder calldata has zero consideration amounts")
        return reasons

    return reasons


PROTECTED_WEB3_BRANDS: Dict[str, Tuple[str, ...]] = {
    "metamask": ("metamask.io",),
    "moonpay": ("moonpay.com", "moonpay.io"),
    "ledger": ("ledger.com", "ledger.fr"),
    "exodus": ("exodus.com", "exodus.io"),
    "uniswap": ("uniswap.org", "uniswap.io"),
    "opensea": ("opensea.io",),
    "phantom": ("phantom.app", "phantom.com"),
    "jupiter": ("jup.ag", "jup.eco"),
    "trezor": ("trezor.io",),
    "blur": ("blur.io",),
    "arbitrum": ("arbitrum.io", "arbitrum.foundation"),
    "coinbase": ("coinbase.com",),
    "trustwallet": ("trustwallet.com",),
    "raydium": ("raydium.io",),
    "aave": ("aave.com",),
    "lido": ("lido.fi",),
    "pancakeswap": ("pancakeswap.finance", "pancake.xyz"),
    "eigenlayer": ("eigenlayer.xyz",),
}

_OFFICIAL_SAFE_EXACT_HOSTS = frozenset({
    "vantage-subnet.vercel.app",
    "google.com",
    "www.google.com",
    "github.com",
    "www.github.com",
})

_OFFICIAL_SAFE_ROOTS = (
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
)

_FREE_HOST_SUFFIXES = (
    "sites.google.com",
    "gitbook.io",
    "webflow.io",
    "wixsite.com",
    "blogspot.com",
    "pages.dev",
    "netlify.app",
    "vercel.app",
)

_CRYPTO_ASSET_TOKENS = (
    "eth",
    "ethereum",
    "btc",
    "bitcoin",
    "usdt",
    "usdc",
    "sol",
    "solana",
    "bnb",
    "web3",
    "defi",
    "wallet",
    "crypto",
    "nft",
    "token",
    "airdrop",
    "staking",
    "stake",
)

_LURE_ACTION_TOKENS = (
    "login",
    "signin",
    "verify",
    "claim",
    "airdrop",
    "staking",
    "stake",
    "yield",
    "apy",
    "apr",
    "reward",
    "bonus",
    "connect",
    "restore",
    "seed",
    "mnemonic",
    "phrase",
    "recovery",
    "unlock",
    "wallet",
)

_CJK_CRYPTO_LURE_TERMS = (
    "\u8d28\u62bc",
    "\u5e74\u5316",
    "\u6536\u76ca",
    "\u7a7a\u6295",
    "\u94b1\u5305",
    "\u52a9\u8bb0\u8bcd",
    "\u79c1\u94a5",
    "\u767b\u5f55",
    "\u9a8c\u8bc1",
    "\u9886\u53d6",
)

_GENERIC_TYPOSQUAT_STOP_LABELS = frozenset({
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
})


# A page that poses as somebody else's site. Kits are mostly copies of the real page, and the copy still
# names the original: in a "saved from" comment, in its canonical address, or in its links. Regexes and
# lists are mirrored in Rust (vantage_core::drainer::posing_signals).
_COPY_COMMENT_RE = re.compile(
    r"(?i)(?:saved from url=\([0-9]+\)|mirrored from )[ ]*(?:https?://)?([a-z0-9.-]+)"
)
_OWN_ADDRESS_TAG_RE = re.compile(r"(?i)<link\b[^>]*\bcanonical\b[^>]*>|<meta\b[^>]*\bog:url\b[^>]*>")
_ADDRESS_VALUE_RE = re.compile(r"(?i)\b(?:href|content)[ ]*=[ ]*[\"']?https?://([a-z0-9.-]+)")
_ANCHOR_HOST_RE = re.compile(r"(?i)<a\b[^>]*\bhref[ ]*=[ ]*[\"']?https?://([a-z0-9.-]+)")
_PASSWORD_INPUT_RE = re.compile(r"(?i)<input\b[^>]*\btype[ ]*=[ ]*[\"']?password")

_LURE_NAME_STARTS = ("claim", "airdrop", "vote", "voting", "presale", "migrat", "reward", "verif", "proposal", "allocation")
_LURE_NAME_ENDS = ("vote", "voter", "claim", "airdrop", "rewards", "presale")
_LURE_NAME_WORDS = frozenset({"advent", "bonus", "event", "secure", "support", "recovery"})
_NOT_LURE_WORDS = frozenset({"devote", "reclaim", "disclaim"})

_LOGIN_BRANDS = (
    "amazon", "apple", "coinbase", "facebook", "google", "instagram", "kraken", "meta", "microsoft",
    "netflix", "office 365", "outlook", "paypal", "roblox", "shopee", "telegram", "whatsapp", "yahoo",
)


@dataclass
class PhishingAnalysis:
    """Structured result of deterministic brand-impersonation and phishing lure checks."""

    signals: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    is_phishing: bool = False


def _host_matches_root(domain: str, root: str) -> bool:
    return domain == root or domain.endswith(f".{root}")


def _is_official_brand_domain(domain: str, roots: Sequence[str]) -> bool:
    return any(_host_matches_root(domain, r) for r in roots)


def _is_any_official_origin(domain: str) -> bool:
    if domain in _OFFICIAL_SAFE_EXACT_HOSTS:
        return True
    if any(_host_matches_root(domain, r) for r in _OFFICIAL_SAFE_ROOTS):
        return True
    if any(_is_official_brand_domain(domain, roots) for roots in PROTECTED_WEB3_BRANDS.values()):
        return True
    extra = {
        _normalize_verified_origin_token(part)
        for part in os.getenv("VANTAGE_VERIFIED_ORIGINS", "").split(",")
        if part.strip()
    }
    return domain in extra


def _matched_free_host(domain: str) -> Optional[str]:
    if _is_any_official_origin(domain):
        return None
    for suffix in _FREE_HOST_SUFFIXES:
        if _host_matches_root(domain, suffix):
            return suffix
    return None


def _has_ascii_token(haystack_lower: str, token: str) -> bool:
    if not token or token not in haystack_lower:
        return False
    start = 0
    tlen = len(token)
    while True:
        idx = haystack_lower.find(token, start)
        if idx == -1:
            return False
        end = idx + tlen
        left_ok = idx == 0 or not (haystack_lower[idx - 1].isascii() and haystack_lower[idx - 1].isalnum())
        right_ok = end == len(haystack_lower) or not (
            haystack_lower[end].isascii() and haystack_lower[end].isalnum()
        )
        if left_ok and right_ok:
            return True
        start = idx + 1


def _has_brand_in_domain(domain: str, brand: str) -> bool:
    if _has_ascii_token(domain, brand):
        return True
    if len(brand) >= 6:
        for lbl in domain.split("."):
            if lbl.startswith(brand) or lbl.endswith(brand):
                return True
    return False


def _damerau_levenshtein(a: str, b: str) -> int:
    n, m = len(a), len(b)
    if n == 0:
        return m
    if m == 0:
        return n
    d = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n + 1):
        d[i][0] = i
    for j in range(m + 1):
        d[0][j] = j
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            val = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, d[i - 2][j - 2] + 1)
            d[i][j] = val
    return d[n][m]


def _check_brand_typosquat(domain: str, brand: str) -> bool:
    if len(brand) < 5:
        return False
    labels = [lbl for lbl in domain.split(".") if lbl]
    if len(labels) < 2:
        return False
    for label in labels[:-1]:
        for part in label.split("-"):
            if (
                len(part) < 5
                or not (part.isascii() and part.isalnum())
                or part in _GENERIC_TYPOSQUAT_STOP_LABELS
                or part == brand
            ):
                continue
            dist = _damerau_levenshtein(part, brand)
            max_dist = 2 if len(brand) >= 8 and len(part) >= 7 else 1
            if 0 < dist <= max_dist:
                return True
    return False


def analyze_phishing_lure(
    target_url: str,
    domain: str,
    title: str = "",
    visible_text: str = "",
) -> PhishingAnalysis:
    """Detect non-cloaked crypto phishing, brand impersonation, free-host lures, and typosquats."""
    norm_domain = (domain or "").strip().rstrip(".").lower()
    if not norm_domain or _is_any_official_origin(norm_domain):
        return PhishingAnalysis()

    signals: List[str] = []
    raw_score = 0.0

    free_host = _matched_free_host(norm_domain)
    try:
        parsed = urlsplit((target_url or "").strip())
        raw_pq = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        path_query_lower = unquote(raw_pq).lower()
    except ValueError:
        path_query_lower = unquote(target_url or "").lower()

    title_lower = (title or "").strip().lower()
    visible_lower = (visible_text or "").strip().lower()
    url_title_surface = f"{path_query_lower} {title_lower}"
    full_surface = f"{path_query_lower} {title_lower} {visible_lower}"

    if any("---" in lbl for lbl in norm_domain.split(".")):
        signals.append("suspicious_multi_hyphen_host")
        raw_score += 0.40

    has_cjk_lure = any(term in full_surface for term in _CJK_CRYPTO_LURE_TERMS)
    has_lure_action = has_cjk_lure or any(_has_ascii_token(full_surface, tok) for tok in _LURE_ACTION_TOKENS)
    has_url_title_lure = has_cjk_lure or any(
        _has_ascii_token(url_title_surface, tok) for tok in _LURE_ACTION_TOKENS
    )

    matched_brand = False
    for brand, roots in PROTECTED_WEB3_BRANDS.items():
        if _is_official_brand_domain(norm_domain, roots):
            continue
        in_dom = _has_brand_in_domain(norm_domain, brand)
        in_url_or_title = _has_ascii_token(path_query_lower, brand) or _has_ascii_token(title_lower, brand)
        if in_dom or (in_url_or_title and (free_host is not None or has_url_title_lure)):
            sig = f"brand_impersonation:{brand}"
            if sig not in signals:
                signals.append(sig)
                raw_score += 0.50
            matched_brand = True
            continue
        if free_host is None and _check_brand_typosquat(norm_domain, brand):
            sig = f"typosquat:{brand}"
            if sig not in signals:
                signals.append(sig)
                raw_score += 0.80

    if free_host is not None:
        has_crypto_asset = matched_brand or any(
            _has_ascii_token(full_surface, tok) for tok in _CRYPTO_ASSET_TOKENS
        )
        if matched_brand or (has_crypto_asset and has_lure_action):
            signals.append(f"free_host_crypto_lure:{free_host}")
            raw_score += 0.45

    is_phishing = bool(signals)
    risk_score = round(min(1.0, max(0.75, raw_score)), 6) if is_phishing else 0.0
    return PhishingAnalysis(signals=signals, risk_score=risk_score, is_phishing=is_phishing)


def _site_owner(host: str) -> str:
    """The part of a host one owner controls. Customers of a free host are separate owners."""
    labels = host.lower().strip(".").split(".")
    for i in range(1, len(labels)):
        if ".".join(labels[i:]) in _FREE_HOST_SUFFIXES:
            return ".".join(labels[i - 1 :])
    two_part_suffix = len(labels) > 2 and len(labels[-1]) == 2 and len(labels[-2]) <= 3
    return ".".join(labels[-3:] if two_part_suffix else labels[-2:])


def _is_lure_name(label: str) -> bool:
    return any(
        part in _LURE_NAME_WORDS
        or (part not in _NOT_LURE_WORDS and (part.startswith(_LURE_NAME_STARTS) or part.endswith(_LURE_NAME_ENDS)))
        for part in label.split("-")
    )


def posing_signals(domain: str, title: str, visible_text: str, html: str) -> List[str]:
    """Signs that the page at ``domain`` is a copy of, or stands in for, another owner's site."""
    host = (domain or "").strip().rstrip(".").lower()
    if not host or _is_any_official_origin(host):
        return []
    owner = _site_owner(host)
    label = owner.split(".")[0]
    lure = _is_lure_name(label)
    squeezed = label.replace("-", "")

    def named_after(other: str) -> bool:
        name = other.split(".")[0].replace("-", "")
        # A name that only adds digits is usually the owner's own mirror (goal.example, goal7.example).
        return len(name) >= 4 and name in squeezed and not squeezed.replace(name, "", 1).isdigit() and name != squeezed

    def others(hosts: Iterable[str]) -> List[str]:
        found = (_site_owner(h) for h in hosts if "." in h.strip("."))
        return [o for o in dict.fromkeys(found) if o != owner]

    signals: List[str] = []
    if others(_COPY_COMMENT_RE.findall(html)):
        signals.append("posing:copied_page")
    claimed = [h for tag in _OWN_ADDRESS_TAG_RE.findall(html) for h in _ADDRESS_VALUE_RE.findall(tag)]
    if any(lure or named_after(o) for o in others(claimed)):
        signals.append("posing:claims_other_address")
    if lure and any(named_after(o) for o in others(_ANCHOR_HOST_RE.findall(html))):
        signals.append("posing:lure_name_of_linked_site")
    text = " ".join((visible_text or "").lower().split())
    if lure and ("connect wallet" in text or "connect your wallet" in text):
        signals.append("posing:wallet_prompt_on_lure_name")
    if _matched_free_host(host) is not None:
        head = " ".join((title or "").lower().split())
        for brand in _LOGIN_BRANDS:
            if _has_ascii_token(head, brand) and (
                head == brand or brand.replace(" ", "") in squeezed or _PASSWORD_INPUT_RE.search(html)
            ):
                signals.append("posing:brand_page_on_free_host")
                break
    return signals


def analyze_phishing_lure_html(target_url: str, domain: str, html: str) -> PhishingAnalysis:
    """Run ``analyze_phishing_lure`` on the title and visible text, then ``posing_signals`` on the page."""
    if not (html or "").strip():
        return analyze_phishing_lure(target_url, domain, "", "")
    visible_text, _, title, _, _, _ = _extract_dom_parts(html)
    found = analyze_phishing_lure(target_url, domain, title, visible_text)
    posing = posing_signals(domain, title, visible_text, html)
    if not posing:
        return found
    return PhishingAnalysis(
        signals=[*found.signals, *posing], risk_score=max(found.risk_score, 0.80), is_phishing=True
    )
