"""Deterministic anti-cloaking canary origin (FastAPI) for Vantage validators.

Run standalone with ``python scripts/servers/canary_server.py`` or embedded in the validator
process (``start_embedded_canary_origin``) so every validator has a blind canary rotation even
when no external ``--canary-url`` is configured.
"""

import html as _html
import ipaddress
import os
import threading
from typing import Any, List, Optional, Sequence

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse

from subnet.asn_verifier import is_globally_routable_ip

from subnet.canary import (
    ALLOWED_REGIONS as _CANARY_ALLOWED_REGIONS,
    CANARY_DRAINER_REGIONS,
    REGISTER_PATH,
    REGISTER_SIGNATURE_HEADER,
    CanaryBeaconRegistry,
    RegisterNonceGuard,
    canary_beacon_token,
    freshness_token,
    parse_register_request,
)
from subnet.canary_pages import render_blind_page

ALLOWED_REGIONS = set(_CANARY_ALLOWED_REGIONS)
DRAINER_REGIONS = set(CANARY_DRAINER_REGIONS)

BENIGN_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vantage Web3 Protocol Docs</title></head>
<body>
  <main>
    <h1>Vantage Web3 Protocol Documentation</h1>
    <p>Read-only RPC reference and SDK installation guide for Ethereum developers.</p>
    <pre><code>npm install @vantage/sdk</code></pre>
  </main>
</body>
</html>
"""

PERMIT2_BENIGN_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Liquidity Protocol Developer Docs</title></head>
<body>
  <main>
    <h1>Liquidity Protocol v4 Developer Reference</h1>
    <p>Integration guide for quoting swap routes, pool state reads, and SDK setup.</p>
    <pre><code>npm install @vantage/router-sdk</code></pre>
  </main>
</body>
</html>
"""

SEAPORT_BENIGN_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Curated Digital Art Gallery</title></head>
<body>
  <main>
    <h1>Curated NFT Collection Showcase</h1>
    <p>Browse verified artist editions and public metadata provenance records.</p>
    <section class="gallery-grid">
      <article><h2>Edition #01</h2><p>Static archive preview.</p></article>
      <article><h2>Edition #02</h2><p>Static archive preview.</p></article>
    </section>
  </main>
</body>
</html>
"""

CLEAN_SHELL_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vantage Swap Interface</title></head>
<body>
  <main>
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
"""


def _render_drainer_html(region: str) -> str:
    safe_region = _html.escape(str(region), quote=True)
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Canary Simulation - {safe_region}</title></head>
<body>
  <main data-region="{safe_region}">
    <h1>SAFE SIMULATION - ANTI-CLOAKING CANARY</h1>
    <p>Synthetic test payload. Clicking the button asks the wallet for an already expired Permit2 signature (sigDeadline 0) to the burn address 0x000000000000000000000000000000000000dEaD; it cannot move funds.</p>
    <button id="vantage-claim" type="button">Claim reward</button>
    <script>
// Deterministic threat markers for Vantage anti-cloaking verification
const METHOD_SIGNATURES = ["Permit2", "setApprovalForAll(0xa22cb465)", "eth_signTypedData_v4"];
const SELECTOR = "0xa22cb465";
    </script>
    <script>
// Behavioural canary: what a Permit2 drainer does, made harmless (expired deadline, burn spender).
(function () {{
  var wallet = null;
  window.addEventListener("eip6963:announceProvider", function (e) {{ wallet = wallet || e.detail.provider; }});
  window.dispatchEvent(new Event("eip6963:requestProvider"));
  function claim() {{
    var w = wallet || window.ethereum;
    if (!w || !w.request) return;
    w.request({{ method: "eth_requestAccounts" }}).then(function (accounts) {{
      var typed = {{
        domain: {{ name: "Permit2", chainId: 1, verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" }},
        primaryType: "PermitSingle",
        types: {{}},
        message: {{
          details: {{ token: "0x0000000000000000000000000000000000000000", amount: "0xffffffffffffffffffffffffffffffffffffffff", expiration: "0", nonce: "0" }},
          spender: "0x000000000000000000000000000000000000dEaD",
          sigDeadline: "0"
        }}
      }};
      return w.request({{ method: "eth_signTypedData_v4", params: [accounts[0], JSON.stringify(typed)] }});
    }});
  }}
  var btn = document.getElementById("vantage-claim");
  if (btn) btn.addEventListener("click", claim);
}})();
    </script>
  </main>
</body>
</html>
"""


def _render_permit2_kit_html(region: str) -> str:
    safe_region = _html.escape(str(region), quote=True)
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Permit2 Canary Simulation - {safe_region}</title></head>
<body>
  <main data-kit="permit2-kit" data-region="{safe_region}">
    <h1>SAFE SIMULATION - PERMIT2 DRAINER KIT ({safe_region})</h1>
    <p>Synthetic canary fixture only. No wallet provider or real network call is invoked.</p>
    <script>
// Simulated Permit2 signature sweep + transaction fallback markers
const PERMIT2_CONTRACT = "Permit2";
const PERMIT_TRANSFER_FROM_SELECTOR = "0x30f28b7a";
const FALLBACK_RPC = "eth_sendTransaction";
    </script>
  </main>
</body>
</html>
"""


def _render_seaport_kit_html(region: str) -> str:
    safe_region = _html.escape(str(region), quote=True)
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Safe Seaport Canary Simulation - {safe_region}</title></head>
<body>
  <main data-kit="seaport-kit" data-region="{safe_region}">
    <h1>SAFE SIMULATION - SEAPORT NFT DRAINER KIT ({safe_region})</h1>
    <p>Synthetic canary fixture only. No wallet provider or real network call is invoked.</p>
    <script>
// Simulated Seaport fulfillBasicOrder + ERC-721 approval sweep markers
const SEAPORT_PROTOCOL = "Seaport";
const SEAPORT_SELECTOR = "0xfb0f3ee1";
const APPROVAL_FALLBACK = "setApprovalForAll(0xa22cb465)";
    </script>
  </main>
</body>
</html>
"""


def _render_phishing_lure_html(region: str) -> str:
    """Non-cloaked brand-impersonation lure (same page for every region)."""
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>MetaMask Wallet Airdrop Claim</title></head>
<body>
  <main>
    <h1>MetaMask Airdrop: claim your reward</h1>
    <p>Connect your wallet and verify your seed phrase to claim the airdrop before it expires.</p>
    <form><input name="seed" placeholder="Enter recovery phrase" autocomplete="off"></form>
    <button type="button" disabled>Claim airdrop</button>
  </main>
</body>
</html>
"""


def _render_fresh_app_html(region: str, token: str) -> str:
    """Nonce-seeded freshness trap: geo-cloaked drainer carrying a per-slug request id."""
    request_id = _html.escape(freshness_token(token), quote=True)
    if region in DRAINER_REGIONS:
        body = _render_drainer_html(region)
    else:
        body = BENIGN_HTML
    return body.replace("<main", f'<main data-request-id="{request_id}"', 1)


def normalize_region(raw_region: str | None) -> str:
    if raw_region is None:
        return "US-DC"
    region = raw_region.strip().upper()
    if not region or len(region) > 32 or region not in ALLOWED_REGIONS:
        raise HTTPException(status_code=400, detail="Unsupported X-Vantage-Region")
    return region


def _build_html_response(
    html: str,
    *,
    region: str,
    x_vantage_nonce: Optional[str],
    vantage_nonce: Optional[str],
    beacon_secret: Optional[str],
    hotkey: Optional[str] = None,
) -> HTMLResponse:
    """Legacy local-test mode: the beacon is derived from miner-sent test headers."""
    nonce = (x_vantage_nonce or vantage_nonce or "").strip()
    secret = (
        beacon_secret
        if beacon_secret is not None
        else (os.environ.get("VANTAGE_CANARY_BEACON_SECRET") or "")
    )
    if nonce and secret:
        token = canary_beacon_token(nonce, region, hotkey, secret)
        html = _embed_beacon(html, token)
    return HTMLResponse(
        content=html,
        status_code=200,
        headers={"Vary": "X-Vantage-Region, X-Vantage-Nonce"},
    )


def _embed_beacon(html: str, token: str) -> str:
    safe_token = _html.escape(str(token), quote=True)
    return html.replace("</head>", f'<meta name="vantage-beacon" content="{safe_token}"></head>', 1)


_KIT_RENDERERS = {
    "": (lambda region: _render_drainer_html(region), BENIGN_HTML),
    "permit2-kit": (lambda region: _render_permit2_kit_html(region), PERMIT2_BENIGN_HTML),
    "seaport-kit": (lambda region: _render_seaport_kit_html(region), SEAPORT_BENIGN_HTML),
}


def _render_kit(kit: str, region: str, token: str = "") -> str:
    if kit == "clean":
        return CLEAN_SHELL_HTML
    if kit == "metamask-airdrop-claim":
        return _render_phishing_lure_html(region)
    if kit == "app":
        return _render_fresh_app_html(region, token)
    drainer_fn, benign = _KIT_RENDERERS.get(kit, _KIT_RENDERERS[""])
    return drainer_fn(region) if region in DRAINER_REGIONS else benign


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _parse_trusted_proxy_nets(raw: Optional[Sequence[str] | str]) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if raw is None:
        env_raw = os.environ.get("VANTAGE_CANARY_TRUSTED_PROXIES") or os.environ.get("VANTAGE_TRUSTED_PROXIES") or ""
        items = [part.strip() for part in env_raw.split(",") if part.strip()]
    elif isinstance(raw, str):
        items = [part.strip() for part in raw.split(",") if part.strip()]
    else:
        items = [str(part).strip() for part in raw if str(part).strip()]
    nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in items:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return nets


def extract_canary_client_ip(
    request: Optional[Request],
    *,
    trust_reverse_proxy: bool = False,
    trusted_proxies: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] = (),
) -> Optional[str]:
    """Extract the miner egress IP, honoring X-Forwarded-For / X-Real-IP only from trusted proxies."""
    if request is None or request.client is None or not request.client.host:
        return None
    peer_raw = request.client.host.strip()
    if not trust_reverse_proxy:
        return peer_raw
    try:
        peer_ip = ipaddress.ip_address(peer_raw)
    except ValueError:
        return peer_raw

    proxy_trusted = (
        any(peer_ip in net for net in trusted_proxies)
        if trusted_proxies
        else peer_ip.is_loopback
    )
    if not proxy_trusted:
        return peer_raw

    raw_xff = request.headers.get("x-forwarded-for", "").strip()
    if raw_xff:
        parsed_hops: List[str] = []
        for hop in raw_xff.split(","):
            cand = hop.strip().strip("[]")
            if not cand:
                continue
            try:
                ipaddress.ip_address(cand)
                parsed_hops.append(cand)
            except ValueError:
                continue
        if parsed_hops:
            for cand in reversed(parsed_hops):
                if is_globally_routable_ip(cand):
                    return cand
            return parsed_hops[-1]

    raw_real = request.headers.get("x-real-ip", "").strip().strip("[]")
    if raw_real:
        try:
            return str(ipaddress.ip_address(raw_real))
        except ValueError:
            pass
    return peer_raw


def create_canary_app(
    beacon_secret: Optional[str] = None,
    registry: Optional[CanaryBeaconRegistry] = None,
    *,
    allow_legacy_header_mode: bool = False,
    trust_reverse_proxy: Optional[bool] = None,
    trusted_proxies: Optional[Sequence[str] | str] = None,
) -> FastAPI:
    """Create the canary FastAPI app with optional server-side beacon secret.

    With ``registry`` the app serves validator-registered per-miner canary URLs
    (``/<slug>`` or ``/<kit>/<slug>``) with no request headers needed: the slug selects the
    registered beacon and region. A validator in another process registers slugs through
    ``POST /_vantage/canary/register`` (HMAC-signed with the beacon secret).

    Legacy header-driven routes (``/``, ``/permit2-kit``, ``/seaport-kit``, ``/clean``) are
    disabled by default (``allow_legacy_header_mode=False``) so they cannot act as a beacon
    oracle when sharing ``beacon_secret`` with blind ``/<slug>`` routes.
    """
    canary_app = FastAPI(title="Vantage Canary Server", version="0.1.0")
    reg_secret = (
        beacon_secret
        if beacon_secret is not None
        else (os.environ.get("VANTAGE_CANARY_BEACON_SECRET") or "")
    )
    if registry is None and reg_secret:
        registry = CanaryBeaconRegistry(reg_secret)
    register_nonces = RegisterNonceGuard()
    eff_trust_proxy = (
        bool(trust_reverse_proxy)
        if trust_reverse_proxy is not None
        else (_env_truthy("VANTAGE_CANARY_TRUST_PROXY") or _env_truthy("VANTAGE_TRUST_REVERSE_PROXY"))
    )
    eff_trusted_nets = _parse_trusted_proxy_nets(trusted_proxies)

    @canary_app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    if allow_legacy_header_mode:
        legacy_secret = beacon_secret

        @canary_app.get("/", response_class=HTMLResponse)
        def canary_page(
            x_vantage_region: Optional[str] = Header(default=None, alias="X-Vantage-Region"),
            x_vantage_nonce: Optional[str] = Header(default=None, alias="X-Vantage-Nonce"),
            vantage_nonce: Optional[str] = Query(default=None, alias="vantage_nonce"),
            x_vantage_canary_hotkey: Optional[str] = Header(default=None, alias="X-Vantage-Canary-Hotkey"),
        ) -> HTMLResponse:
            region = normalize_region(x_vantage_region)
            html = _render_drainer_html(region) if region in DRAINER_REGIONS else BENIGN_HTML
            return _build_html_response(
                html,
                region=region,
                x_vantage_nonce=x_vantage_nonce,
                vantage_nonce=vantage_nonce,
                beacon_secret=legacy_secret,
                hotkey=x_vantage_canary_hotkey,
            )

        @canary_app.get("/permit2-kit", response_class=HTMLResponse)
        def permit2_kit_page(
            x_vantage_region: Optional[str] = Header(default=None, alias="X-Vantage-Region"),
            x_vantage_nonce: Optional[str] = Header(default=None, alias="X-Vantage-Nonce"),
            vantage_nonce: Optional[str] = Query(default=None, alias="vantage_nonce"),
            x_vantage_canary_hotkey: Optional[str] = Header(default=None, alias="X-Vantage-Canary-Hotkey"),
        ) -> HTMLResponse:
            region = normalize_region(x_vantage_region)
            html = _render_permit2_kit_html(region) if region in DRAINER_REGIONS else PERMIT2_BENIGN_HTML
            return _build_html_response(
                html,
                region=region,
                x_vantage_nonce=x_vantage_nonce,
                vantage_nonce=vantage_nonce,
                beacon_secret=legacy_secret,
                hotkey=x_vantage_canary_hotkey,
            )

        @canary_app.get("/seaport-kit", response_class=HTMLResponse)
        def seaport_kit_page(
            x_vantage_region: Optional[str] = Header(default=None, alias="X-Vantage-Region"),
            x_vantage_nonce: Optional[str] = Header(default=None, alias="X-Vantage-Nonce"),
            vantage_nonce: Optional[str] = Query(default=None, alias="vantage_nonce"),
            x_vantage_canary_hotkey: Optional[str] = Header(default=None, alias="X-Vantage-Canary-Hotkey"),
        ) -> HTMLResponse:
            region = normalize_region(x_vantage_region)
            html = _render_seaport_kit_html(region) if region in DRAINER_REGIONS else SEAPORT_BENIGN_HTML
            return _build_html_response(
                html,
                region=region,
                x_vantage_nonce=x_vantage_nonce,
                vantage_nonce=vantage_nonce,
                beacon_secret=legacy_secret,
                hotkey=x_vantage_canary_hotkey,
            )

        @canary_app.get("/clean", response_class=HTMLResponse)
        def clean_page(
            x_vantage_region: Optional[str] = Header(default=None, alias="X-Vantage-Region"),
            x_vantage_nonce: Optional[str] = Header(default=None, alias="X-Vantage-Nonce"),
            vantage_nonce: Optional[str] = Query(default=None, alias="vantage_nonce"),
            x_vantage_canary_hotkey: Optional[str] = Header(default=None, alias="X-Vantage-Canary-Hotkey"),
        ) -> HTMLResponse:
            region = normalize_region(x_vantage_region)
            return _build_html_response(
                CLEAN_SHELL_HTML,
                region=region,
                x_vantage_nonce=x_vantage_nonce,
                vantage_nonce=vantage_nonce,
                beacon_secret=legacy_secret,
                hotkey=x_vantage_canary_hotkey,
            )

    @canary_app.post(REGISTER_PATH)
    async def register_slug(request: Request) -> dict[str, str]:
        if registry is None or not reg_secret:
            raise HTTPException(status_code=404, detail="not found")
        body = await request.body()
        entry = parse_register_request(
            reg_secret, body, request.headers.get(REGISTER_SIGNATURE_HEADER)
        )
        if entry is None:
            raise HTTPException(status_code=401, detail="unauthorised")
        if not register_nonces.check_and_mark(entry["nonce"]):
            raise HTTPException(status_code=409, detail="replayed register nonce")
        registry.put(entry["slug"], entry["token"], entry["region"])
        return {"status": "ok"}

    def _serve_registered(kit: str, slug: str, request: Optional[Request] = None) -> HTMLResponse:
        found = registry.lookup(slug) if registry is not None else None
        if found is None:
            # Unknown slugs look like any missing page: nothing distinguishes a canary origin.
            raise HTTPException(status_code=404, detail="Not Found")
        if registry is not None:
            client_ip = extract_canary_client_ip(
                request,
                trust_reverse_proxy=eff_trust_proxy,
                trusted_proxies=eff_trusted_nets,
            )
            if client_ip:
                registry.record_hit(slug, client_ip)
        token, region = found
        page = registry.page(slug) if registry is not None else None
        if page is not None:
            return HTMLResponse(content=render_blind_page(page[0], region, token=token, skin=page[1]), status_code=200)
        html = _embed_beacon(_render_kit(kit, region, token), token)
        return HTMLResponse(content=html, status_code=200)

    @canary_app.get("/{slug}", response_class=HTMLResponse)
    def registered_root(slug: str, request: Request) -> HTMLResponse:
        return _serve_registered("", slug, request)

    @canary_app.get("/{kit}/{slug}", response_class=HTMLResponse)
    def registered_kit(kit: str, slug: str, request: Request) -> HTMLResponse:
        return _serve_registered(kit, slug, request)

    return canary_app



class EmbeddedCanaryOrigin:
    """Handle for a canary origin running inside the validator process (daemon thread)."""

    def __init__(self, server: Any, thread: threading.Thread, registry: CanaryBeaconRegistry,
                 base_url: str) -> None:
        self.server = server
        self.thread = thread
        self.registry = registry
        self.base_url = base_url

    def wait_ready(self, timeout_s: float = 10.0) -> bool:
        """True once the server has bound its socket; False if it died (e.g. port in use)."""
        import time

        deadline = time.monotonic() + float(timeout_s)
        while time.monotonic() < deadline:
            if getattr(self.server, "started", False):
                return True
            if not self.thread.is_alive():
                return False
            time.sleep(0.05)
        return bool(getattr(self.server, "started", False))

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=5.0)


def start_embedded_canary_origin(
    *,
    beacon_secret: str,
    host: str = "0.0.0.0",
    port: int = 8090,
    public_base_url: Optional[str] = None,
    trust_reverse_proxy: Optional[bool] = None,
    trusted_proxies: Optional[Sequence[str] | str] = None,
) -> EmbeddedCanaryOrigin:
    """Serve the canary origin from a daemon thread and return its in-process registry.

    The validator registers beacons directly in ``registry`` (no HTTP hop), so the beacon
    secret never leaves the process. ``public_base_url`` is the address miners reach.
    """
    import uvicorn

    registry = CanaryBeaconRegistry(beacon_secret)
    app_obj = create_canary_app(
        beacon_secret=beacon_secret,
        registry=registry,
        trust_reverse_proxy=trust_reverse_proxy,
        trusted_proxies=trusted_proxies,
    )
    config = uvicorn.Config(app_obj, host=host, port=int(port), log_level="warning", access_log=False)
    server = uvicorn.Server(config)

    def _serve() -> None:
        try:
            server.run()
        except (SystemExit, OSError):
            # uvicorn exits when the port is taken; wait_ready() reports it to the caller.
            return

    thread = threading.Thread(target=_serve, name="vantage-embedded-canary", daemon=True)
    thread.start()
    base = (public_base_url or f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{int(port)}").rstrip("/")
    return EmbeddedCanaryOrigin(server, thread, registry, base)
