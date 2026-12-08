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
    """Return True when signals include hard obfuscation, eth_sign phishing, or geo-IP evasion.

    Standalone browser-detection markers (``cloaking:webdriver``) or Solana wallet adapter
    methods (``solana_drainer``) on symmetric ``delta == 0.0`` DeFi origins are captured
    in ``detected_web3_surface`` unless paired with obfuscation or eth_sign phishing.
    """
    return any(
        s == "cloaking:geo"
        or s.startswith("obfuscation:")
        or s == "eth_sign_phishing"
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
