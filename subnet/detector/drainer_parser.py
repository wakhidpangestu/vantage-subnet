"""DOM spoofing, EVM drainer selector, and geo/webdriver cloaking detector."""

from dataclasses import dataclass, field
from difflib import SequenceMatcher
import hashlib
import json
import os
import re
from typing import Dict, List, Optional, Pattern, Sequence, Set, Tuple
from urllib.parse import urlsplit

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
        "app.curve.fi",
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
    """Return True when signals include cloaking, obfuscation, eth_sign phishing, or Solana drainers."""
    return any(
        s.startswith("cloaking:")
        or s.startswith("obfuscation:")
        or s in ("eth_sign_phishing", "solana_drainer")
        for s in signals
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
        re.compile(r"resolvedOptions\s*\(\s*\)\s*\.timeZone"),
        re.compile(r"\bcf-ipcountry\b", re.IGNORECASE),
        re.compile(r"\b(?:geoip|ipapi\.co|ipinfo\.io|country_code|is_datacenter)\b", re.IGNORECASE),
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
