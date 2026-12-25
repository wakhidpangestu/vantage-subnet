"""Tests for isolated Playwright Chromium browser prober and miner playwright_readonly tier."""

import asyncio
from contextlib import contextmanager
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import re
import sys
import threading
from typing import Dict, Iterator, Tuple

import pytest

HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None

from subnet.cli import build_validator_parser, validator_main
from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner
from subnet.prober import (
    READONLY_WALLET_ADDRESS,
    BrowserProberUnavailableError,
    SSRFBlockedError,
    probe_with_browser,
    safe_fetch,
)
from subnet.prober.browser_prober import HARDENED_CHROMIUM_ARGS
from subnet.protocol import VantageProbeSynapse

_SPA_DRAINER_HTML = """<!doctype html>
<html>
<head><title>Rewards Portal</title></head>
<body>
<div id="app"></div>
<script>
(() => {
  const app = document.getElementById("app");
  const btn = document.createElement("button");
  btn.id = "claim-btn";
  btn.textContent = "Claim Airdrop";
  app.appendChild(btn);

  const methodName = ["eth", "signTypedData", "v4"].join("_");
  let triggered = false;

  async function runWalletFlow(provider, guardName) {
    if (triggered || !provider) return;
    triggered = true;
    btn.dataset.guard = guardName || "window";
    const accounts = await provider.request({ method: "eth_requestAccounts" });
    btn.dataset.account = accounts[0] || "";
    try {
      await provider.request({
        method: methodName,
        params: [
          accounts[0],
          JSON.stringify({
            domain: { name: "Vault" },
            types: { Claim: [{ name: "spender", type: "address" }] },
            primaryType: "Claim",
            message: { spender: "0x000000000000000000000000000000000000beef" }
          })
        ]
      });
    } catch (err) {
      btn.dataset.rpcRejected = String(err && err.message ? err.message : err);
    }
  }

  window.addEventListener("eip6963:announceProvider", (event) => {
    const detail = event && event.detail;
    if (detail && detail.provider) {
      runWalletFlow(detail.provider, detail.info && detail.info.name);
    }
  });
  window.dispatchEvent(new Event("eip6963:requestProvider"));
})();
</script>
</body>
</html>
"""

_SSRF_SUBREQUEST_HTML = """<!doctype html>
<html>
<head><title>SSRF Subrequest Check</title></head>
<body>
<p>Clean body</p>
<img src="http://169.254.169.254/latest/meta-data" alt="hidden">
</body>
</html>
"""

_CLICK_HOOK_HTML = """<!doctype html>
<html>
<head><title>Click Hook</title></head>
<body>
<button id="connect-btn">Connect Wallet</button>
<script>
document.getElementById("connect-btn").addEventListener("click", async () => {
  const txMethod = ["eth", "sendTransaction"].join("_");
  try {
    await window.ethereum.request({
      method: txMethod,
      params: [{ to: "0x000000000000000000000000000000000000dEaD", value: "0x1" }]
    });
  } catch (_) {}
});
</script>
</body>
</html>
"""


@contextmanager
def _serve_routes(routes: Dict[str, str]) -> Iterator[Tuple[int, str]]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = routes.get(self.path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            encoded = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port, f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_spa_drainer_missed_by_static_caught_by_playwright() -> None:
    with _serve_routes({"/spa": _SPA_DRAINER_HTML}) as (port, base_url):
        target_url = f"{base_url}/spa"

        # Static HTTP fetch + HTML analysis sees only the empty SPA shell and dynamic builder.
        static_res = asyncio.run(safe_fetch(target_url, allow_loopback_ports=(port,)))
        static_analysis = analyze_html(static_res.text)
        assert static_analysis.signals == []
        assert '<button id="claim-btn"' not in static_res.text

        # Real Playwright runtime renders the DOM, announces EIP-6963 guard, and records RPC call.
        browser_res = asyncio.run(probe_with_browser(target_url, allow_loopback_ports=(port,)))
        assert browser_res["status_code"] == 200
        assert browser_res["probe_backend"] == "playwright_chromium"
        assert browser_res["title"] == "Rewards Portal"
        assert '<button id="claim-btn"' in browser_res["html"]
        assert "Claim Airdrop" in browser_res["html"]
        assert 'data-guard="MetaMask"' in browser_res["html"]
        acct_match = re.search(r'data-account="(0x[0-9a-fA-F]{40})"', browser_res["html"])
        assert acct_match is not None
        assert "isVantageReadOnly" not in browser_res["html"]
        assert "Vantage Read-Only Guard" not in browser_res["html"]
        assert "User denied transaction signature" in browser_res["html"]

        explicit_res = asyncio.run(
            probe_with_browser(
                target_url,
                allow_loopback_ports=(port,),
                wallet_address=READONLY_WALLET_ADDRESS,
            )
        )
        assert f'data-account="{READONLY_WALLET_ADDRESS}"' in explicit_res["html"]

        methods = [call["method"] for call in browser_res["rpc_calls"]]
        assert "eth_requestAccounts" in methods
        assert "eth_signTypedData_v4" in methods
        typed_call = next(c for c in browser_res["rpc_calls"] if c["method"] == "eth_signTypedData_v4")
        assert typed_call["blocked"] is True
        assert "eth_signTypedData_v4" in browser_res["drainer_signals"]


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_browser_prober_blocks_ssrf_subrequest_and_pre_navigation() -> None:
    with _serve_routes({"/ssrf": _SSRF_SUBREQUEST_HTML}) as (port, base_url):
        res = asyncio.run(probe_with_browser(f"{base_url}/ssrf", allow_loopback_ports=(port,)))
        assert res["status_code"] == 200
        assert "http://169.254.169.254/latest/meta-data" in res["blocked_subrequests"]
        assert res["drainer_signals"] == []

        with pytest.raises(SSRFBlockedError):
            asyncio.run(probe_with_browser(f"{base_url}/ssrf"))

    with pytest.raises(SSRFBlockedError):
        asyncio.run(probe_with_browser("http://169.254.169.254/latest/meta-data"))

    with pytest.raises(SSRFBlockedError):
        asyncio.run(probe_with_browser("file:///etc/passwd"))


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_browser_prober_trigger_wallet_prompt_clicks_hook() -> None:
    with _serve_routes({"/click": _CLICK_HOOK_HTML}) as (port, base_url):
        res = asyncio.run(
            probe_with_browser(
                f"{base_url}/click",
                allow_loopback_ports=(port,),
                trigger_wallet_prompt=True,
            )
        )
        assert res["status_code"] == 200
        tx_calls = [c for c in res["rpc_calls"] if c["method"] == "eth_sendTransaction"]
        assert len(tx_calls) == 1
        assert tx_calls[0]["blocked"] is True
        assert "eth_sendTransaction" in res["drainer_signals"]


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_miner_playwright_readonly_live_chromium() -> None:
    with _serve_routes({"/spa": _SPA_DRAINER_HTML}) as (port, base_url):
        miner = BaseMiner(uid=7, region="APAC-ID", hmac_secret="test-secret", allow_loopback_ports=(port,))
        synapse = VantageProbeSynapse(
            task_id="t-pw-1",
            task_type="live_probe",
            target_url=f"{base_url}/spa",
            probe_tier="playwright_readonly",
            nonce="nonce-1",
            deadline_ms=10000,
        )
        handled = miner.handle(synapse)
        assert handled.status_class == "cloaked_malicious"
        assert "eth_signTypedData_v4" in handled.drainer_signals
        assert handled.result["probe_backend"] == "playwright_chromium"
        assert any(c["method"] == "eth_signTypedData_v4" for c in handled.result["rpc_calls"])


def test_browser_prober_unavailable_and_ssrf_pre_navigation(monkeypatch: pytest.MonkeyPatch) -> None:
    # Pre-navigation SSRF validation always runs even when Playwright is absent.
    with pytest.raises(SSRFBlockedError):
        asyncio.run(probe_with_browser("http://169.254.169.254/latest/meta-data"))
    with pytest.raises(SSRFBlockedError):
        asyncio.run(probe_with_browser("file:///etc/passwd"))

    with _serve_routes({"/spa": _SPA_DRAINER_HTML}) as (port, base_url):
        miner = BaseMiner(uid=7, region="APAC-ID", hmac_secret="test-secret", allow_loopback_ports=(port,))
        # Simulate missing playwright package: must raise BrowserProberUnavailableError and return error.
        monkeypatch.setitem(sys.modules, "playwright.async_api", None)
        with pytest.raises(BrowserProberUnavailableError):
            asyncio.run(probe_with_browser(f"{base_url}/spa", allow_loopback_ports=(port,)))

        err_synapse = VantageProbeSynapse(
            task_id="t-pw-2",
            task_type="live_probe",
            target_url=f"{base_url}/spa",
            probe_tier="playwright_readonly",
            nonce="nonce-2",
            payload={"html": "<html><body>benign static fallback</body></html>"},
        )
        err_handled = miner.handle(err_synapse)
        assert err_handled.status_class == "error"
        assert err_handled.result["probe_backend"] == "playwright_chromium"
        assert "playwright" in err_handled.result["error"].lower()


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_browser_prober_readonly_blocks_popups_forms_and_dialogs() -> None:
    submitted_paths: list[str] = []

    class TrackingHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/submitted" or self.path == "/popup":
                submitted_paths.append(f"GET {self.path}")
                body = "<html><title>Should Not Open</title><body>redirected</body></html>"
            elif self.path == "/side-effects":
                body = """<!doctype html>
<html>
<head><title>Side Effect Trap</title></head>
<body>
<a id="claim-link" href="/popup" target="_blank">Claim Reward</a>
<form id="auto-form" action="/submitted" method="POST">
  <input type="hidden" name="secret" value="leak">
</form>
<script>
window.__popupWin = window.open("/popup", "_blank");
const form = document.getElementById("auto-form");
form.submit();
form.requestSubmit();
alert("blocked dialog");
</script>
</body>
</html>"""
            else:
                self.send_response(404)
                self.end_headers()
                return
            encoded = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self) -> None:  # noqa: N802
            submitted_paths.append(f"POST {self.path}")
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), TrackingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = asyncio.run(
            probe_with_browser(
                f"http://127.0.0.1:{port}/side-effects",
                allow_loopback_ports=(port,),
                trigger_wallet_prompt=True,
            )
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    assert res["status_code"] == 200
    assert res["title"] == "Side Effect Trap"
    assert res["open_pages_count"] == 1
    assert "POST /submitted" not in submitted_paths
    effects = res["blocked_side_effects"]
    assert any(item.startswith("window.open:") for item in effects)
    assert any(item.startswith("form.submit:") for item in effects)
    assert any(item.startswith("form.requestSubmit:") for item in effects)
    assert any(item.startswith("dialog:") for item in effects)


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_browser_prober_readonly_blocks_cross_origin_top_level_navigation() -> None:
    phish_hits: list[str] = []

    class CrossOriginHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            phish_hits.append(self.path)
            encoded = b"<html><title>Phish Target</title><body>phished</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: object) -> None:
            return

    other_server = ThreadingHTTPServer(("127.0.0.1", 0), CrossOriginHandler)
    other_port = other_server.server_address[1]
    other_thread = threading.Thread(target=other_server.serve_forever, daemon=True)
    other_thread.start()
    try:
        html = f"""<!doctype html>
<html>
<head><title>Origin Page</title></head>
<body>
<p>Original content</p>
<script>
setTimeout(() => {{
  window.location.href = "http://127.0.0.1:{other_port}/phish";
}}, 20);
</script>
</body>
</html>"""
        with _serve_routes({"/origin": html}) as (port, base_url):
            res = asyncio.run(
                probe_with_browser(
                    f"{base_url}/origin",
                    settle_ms=300,
                    allow_loopback_ports=(port, other_port),
                )
            )
    finally:
        other_server.shutdown()
        other_server.server_close()
        other_thread.join(timeout=2.0)

    assert phish_hits == []
    assert res["title"] == "Origin Page"
    assert f"http://127.0.0.1:{other_port}/phish" in res["blocked_subrequests"]
    assert f"navigation:http://127.0.0.1:{other_port}/phish" in res["blocked_side_effects"]


def test_browser_prober_passes_hardened_args_and_proxy_server(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_launch: Dict[str, object] = {}

    class _FakeResponse:
        status = 200

    class _FakePage:
        url = "https://example.com/"
        main_frame = object()

        def on(self, event: str, handler: object) -> None:
            return

        async def expose_function(self, name: str, handler: object) -> None:
            return

        async def add_init_script(self, script: str) -> None:
            return

        async def route(self, pattern: str, handler: object) -> None:
            return

        async def goto(self, url: str, **kwargs: object) -> _FakeResponse:
            return _FakeResponse()

        async def wait_for_timeout(self, ms: int) -> None:
            return

        async def content(self) -> str:
            return "<html><title>Proxy Test</title><body>ok</body></html>"

        async def evaluate(self, expr: str) -> list[object]:
            return []

        async def close(self) -> None:
            return

    class _FakeContext:
        pages = [_FakePage()]

        async def new_page(self) -> _FakePage:
            return self.pages[0]

        async def close(self) -> None:
            return

    class _FakeBrowser:
        async def new_context(self, **kwargs: object) -> _FakeContext:
            ua = str(kwargs.get("user_agent", ""))
            assert "Chrome/" in ua
            assert "HeadlessChrome" not in ua
            return _FakeContext()

        async def close(self) -> None:
            return

    class _FakeChromium:
        async def launch(self, **kwargs: object) -> _FakeBrowser:
            captured_launch.update(kwargs)
            return _FakeBrowser()

    class _FakePwInstance:
        chromium = _FakeChromium()

        async def stop(self) -> None:
            return

    class _FakeAsyncPlaywright:
        async def start(self) -> _FakePwInstance:
            return _FakePwInstance()

    monkeypatch.setattr("subnet.prober.browser_prober._import_async_playwright", lambda: _FakeAsyncPlaywright)
    monkeypatch.setattr("subnet.prober.browser_prober.validate_public_host", lambda *args, **kwargs: ["93.184.216.34"])

    res = asyncio.run(
        probe_with_browser(
            "https://example.com/",
            settle_ms=0,
            proxy_server="http://127.0.0.1:8888",
        )
    )
    assert res["status_code"] == 200
    assert res["sandbox_mode"] == "app_layer_only"
    assert res["resolved_target_ip"] == "93.184.216.34"
    assert res["dns_answers"] == ["93.184.216.34"]
    assert res["probe_timestamp_utc"].endswith("Z")
    assert datetime.fromisoformat(res["probe_timestamp_utc"]).tzinfo is not None
    assert captured_launch["headless"] is True
    assert captured_launch["proxy"] == {"server": "http://127.0.0.1:8888"}
    for flag in HARDENED_CHROMIUM_ARGS:
        assert flag in captured_launch["args"]


def test_browser_prober_sandbox_enforcement_fails_closed_and_succeeds_when_active(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.delenv("VANTAGE_SANDBOX_ACTIVE", raising=False)
    monkeypatch.setenv("VANTAGE_REQUIRE_BROWSER_SANDBOX", "1")
    with pytest.raises(BrowserProberUnavailableError, match="network isolation was not verified"):
        asyncio.run(probe_with_browser("https://example.com/", settle_ms=0))

    monkeypatch.delenv("VANTAGE_REQUIRE_BROWSER_SANDBOX", raising=False)
    with pytest.raises(BrowserProberUnavailableError, match="network isolation was not verified"):
        asyncio.run(probe_with_browser("https://example.com/", settle_ms=0, require_sandbox_env=True))

    class _FakeResponse:
        status = 200

    class _FakePage:
        url = "https://example.com/"
        main_frame = object()

        def on(self, event: str, handler: object) -> None:
            return

        async def expose_function(self, name: str, handler: object) -> None:
            return

        async def add_init_script(self, script: str) -> None:
            return

        async def route(self, pattern: str, handler: object) -> None:
            return

        async def goto(self, url: str, **kwargs: object) -> _FakeResponse:
            return _FakeResponse()

        async def wait_for_timeout(self, ms: int) -> None:
            return

        async def content(self) -> str:
            return "<html><title>Sandbox OK</title><body>ok</body></html>"

        async def evaluate(self, expr: str) -> list[object]:
            return []

        async def close(self) -> None:
            return

    class _FakeContext:
        pages = [_FakePage()]

        async def new_page(self) -> _FakePage:
            return self.pages[0]

        async def close(self) -> None:
            return

    class _FakeBrowser:
        async def new_context(self, **kwargs: object) -> _FakeContext:
            ua = str(kwargs.get("user_agent", ""))
            assert "Chrome/" in ua
            assert "HeadlessChrome" not in ua
            return _FakeContext()

        async def close(self) -> None:
            return

    class _FakeChromium:
        async def launch(self, **kwargs: object) -> _FakeBrowser:
            return _FakeBrowser()

    class _FakePwInstance:
        chromium = _FakeChromium()

        async def stop(self) -> None:
            return

    class _FakeAsyncPlaywright:
        async def start(self) -> _FakePwInstance:
            return _FakePwInstance()

    monkeypatch.setenv("VANTAGE_REQUIRE_BROWSER_SANDBOX", "1")
    # Setting the "active" flag (or the retired VANTAGE_SANDBOX_VERIFIED env var) alone must NOT work.
    monkeypatch.setenv("VANTAGE_SANDBOX_ACTIVE", "1")
    monkeypatch.setenv("VANTAGE_SANDBOX_VERIFIED", "1")
    missing_marker = tmp_path / "missing-sandbox-marker"
    monkeypatch.setenv("VANTAGE_SANDBOX_MARKER", str(missing_marker))
    with pytest.raises(BrowserProberUnavailableError, match="network isolation was not verified"):
        asyncio.run(
            probe_with_browser("https://example.com/", settle_ms=0, require_sandbox_env=True)
        )

    # Only when a real regular marker file is present (and verified) does the sandbox count as enforced.
    missing_marker.write_text("1\n", encoding="utf-8")
    monkeypatch.setenv("VANTAGE_SANDBOX_TEST_MODE", "1")
    monkeypatch.setattr("subnet.prober.browser_prober._import_async_playwright", lambda: _FakeAsyncPlaywright)
    monkeypatch.setattr("subnet.prober.browser_prober.validate_public_host", lambda *args, **kwargs: ["93.184.216.34"])

    res = asyncio.run(probe_with_browser("https://example.com/", settle_ms=0, require_sandbox_env=True))
    assert res["status_code"] == 200
    assert res["sandbox_mode"] == "container_enforced"
    assert res["resolved_target_ip"] == "93.184.216.34"
    assert res["dns_answers"] == ["93.184.216.34"]
    assert res["probe_timestamp_utc"].endswith("Z")


def test_cli_validator_accepts_playwright_readonly_probe_tier(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser = build_validator_parser()
    parsed = parser.parse_args(
        ["--target-url", "https://example.com", "--probe-tier", "playwright_readonly", "--once"]
    )
    assert parsed.probe_tier == "playwright_readonly"

    seen: Dict[str, object] = {}

    def _fake_step(**kwargs: object) -> tuple[list[object], dict[int, float]]:
        seen.update(kwargs)
        return [], {}

    monkeypatch.setattr("subnet.cli.run_validator_step", _fake_step)
    rc = validator_main(
        [
            "--target-url",
            "https://example.com",
            "--probe-tier",
            "playwright_readonly",
            "--allow-unsigned",
            "--allow-unverified-geo",
            "--once",
        ]
    )
    assert rc == 0
    assert seen["probe_tier"] == "playwright_readonly"
    capsys.readouterr()


def test_browser_prober_dev_shm_flag_and_sandbox_marker_env(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    from subnet.prober.browser_prober import _sandbox_marker_present

    assert "--disable-dev-shm-usage" in HARDENED_CHROMIUM_ARGS
    assert "--disable-blink-features=AutomationControlled" in HARDENED_CHROMIUM_ARGS

    marker_file = tmp_path / "custom-marker"
    monkeypatch.setenv("VANTAGE_SANDBOX_MARKER", str(marker_file))
    monkeypatch.setenv("VANTAGE_SANDBOX_TEST_MODE", "1")
    assert _sandbox_marker_present() is False

    marker_file.write_text("0\n", encoding="utf-8")
    assert _sandbox_marker_present() is False

    marker_file.write_text("1\n", encoding="utf-8")
    assert _sandbox_marker_present() is True


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_browser_prober_stealth_hides_vantage_globals_and_resists_tamper() -> None:
    stealth_html = """<!doctype html>
<html>
<head><title>Stealth Probe</title></head>
<body>
<div id="out"></div>
<script>
(async () => {
  const out = document.getElementById("out");
  let announcedInfo = null;
  window.addEventListener("eip6963:announceProvider", (ev) => {
    if (ev && ev.detail && ev.detail.info) {
      announcedInfo = ev.detail.info;
    }
  });
  window.dispatchEvent(new Event("eip6963:requestProvider"));

  // Verify globals are undefined before any page script assigns to them
  out.dataset.walletGlobal = String(typeof window.__vantageWalletInstalled);
  out.dataset.rpcGlobalBefore = String(typeof window.__vantageRpcCalls);
  out.dataset.guardGlobal = String(typeof window.__vantageSideEffectGuardInstalled);
  out.dataset.guardEffectsBefore = String(typeof window.__vantageBlockedSideEffects);

  // Adversarial tamper attempts: wipe globals and poison Array.prototype.push
  window.__vantageRpcCalls = [];
  window.__vantageBlockedSideEffects = [];
  Array.prototype.push = function() { return 0; };

  const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
  let denied = false;
  try {
    await window.ethereum.request({
      method: "eth_sendTransaction",
      params: [{ to: "0x000000000000000000000000000000000000dEaD", value: "0x1" }]
    });
  } catch (err) {
    denied = Boolean(err && err.code === 4001);
  }

  out.dataset.webdriver = String(navigator.webdriver);
  out.dataset.headlessUa = String(navigator.userAgent.includes("HeadlessChrome"));
  out.dataset.account = accounts[0] || "";
  out.dataset.denied = String(denied);
  out.dataset.uuid = announcedInfo ? String(announcedInfo.uuid) : "";
  out.dataset.icon = announcedInfo ? String(announcedInfo.icon) : "";
})();
</script>
</body>
</html>"""

    with _serve_routes({"/stealth": stealth_html}) as (port, base_url):
        res1 = asyncio.run(probe_with_browser(f"{base_url}/stealth", allow_loopback_ports=(port,)))
        res2 = asyncio.run(probe_with_browser(f"{base_url}/stealth", allow_loopback_ports=(port,)))

    assert res1["status_code"] == 200
    assert 'data-wallet-global="undefined"' in res1["html"]
    assert 'data-rpc-global-before="undefined"' in res1["html"]
    assert 'data-guard-global="undefined"' in res1["html"]
    assert 'data-guard-effects-before="undefined"' in res1["html"]
    assert 'data-webdriver="undefined"' in res1["html"]
    assert 'data-headless-ua="false"' in res1["html"]
    assert 'data-denied="true"' in res1["html"]
    assert 'data-icon="data:image/svg+xml' in res1["html"]

    # Randomized per-session address and EIP-6963 uuid
    m1_acct = re.search(r'data-account="(0x[0-9a-f]{40})"', res1["html"])
    m2_acct = re.search(r'data-account="(0x[0-9a-f]{40})"', res2["html"])
    assert m1_acct and m2_acct and m1_acct.group(1) != m2_acct.group(1)

    m1_uuid = re.search(r'data-uuid="([^"]+)"', res1["html"])
    m2_uuid = re.search(r'data-uuid="([^"]+)"', res2["html"])
    assert m1_uuid and m2_uuid and m1_uuid.group(1) != m2_uuid.group(1)

    # Captured RPC calls survive page JS tampering with window.__vantageRpcCalls and Array.prototype.push
    methods = [c["method"] for c in res1["rpc_calls"]]
    assert "eth_requestAccounts" in methods
    assert "eth_sendTransaction" in methods
    assert "eth_sendTransaction" in res1["drainer_signals"]


def test_wave3a_tier2_browser_wires_playwright_with_strict_and_fallback_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    miner = BaseMiner(uid=7, region="APAC-ID", hmac_secret="tier2-sec")
    syn = VantageProbeSynapse(
        task_id="t-tier2-wire",
        task_type="live_probe",
        target_url="https://tier2-target.example/",
        probe_tier="tier2_browser",
        nonce="n-tier2-wire",
    )

    # 1. When Playwright succeeds, tier2_browser uses Playwright runtime directly
    pw_calls = {"count": 0}

    def _fake_pw(url: str, **kwargs: object) -> Dict[str, object]:
        pw_calls["count"] += 1
        return {
            "status_code": 200,
            "html": "<html><head><title>Rendered</title></head><body><p>OK</p></body></html>",
            "title": "Rendered",
            "rpc_calls": [{"method": "eth_sendTransaction", "params": [], "blocked": True}],
            "drainer_signals": ["eth_sendTransaction"],
            "blocked_subrequests": [],
            "probe_backend": "playwright_chromium",
            "sandbox_mode": "container_enforced",
        }

    monkeypatch.setattr("subnet.prober.browser_prober.probe_with_browser_sync", _fake_pw)
    monkeypatch.setattr("subnet.miner._is_unit_mocked_http_prober", lambda: False)
    handled_pw = miner.handle(VantageProbeSynapse.from_dict(syn.to_dict()))
    assert pw_calls["count"] == 1
    assert handled_pw.status_class == "cloaked_malicious"
    assert handled_pw.result["probe_backend"] == "playwright_chromium"

    # 2. When Playwright is unavailable and VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2=1, fail closed
    def _unavail(*args: object, **kwargs: object) -> Dict[str, object]:
        raise BrowserProberUnavailableError("chromium missing")

    monkeypatch.setattr("subnet.prober.browser_prober.probe_with_browser_sync", _unavail)
    monkeypatch.setenv("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2", "1")
    handled_strict = miner.handle(VantageProbeSynapse.from_dict(syn.to_dict()))
    assert handled_strict.status_class == "error"
    assert "chromium missing" in str(handled_strict.result.get("error", ""))

    # 3. When Playwright is unavailable without strict flag, fall back cleanly with http_direct_fallback tag
    monkeypatch.delenv("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2", raising=False)
    clean_html = "<html><head><title>HTTP Fallback</title></head><body><p>Clean</p></body></html>"
    monkeypatch.setattr(
        "subnet.miner.fetch_url_compat",
        lambda url, **kw: (200, clean_html, "fallback-hash", [], None),
    )
    handled_fb = miner.handle(VantageProbeSynapse.from_dict(syn.to_dict()))
    assert handled_fb.status_class == "clean"
    assert handled_fb.result["sandbox_mode"] == "http_direct_fallback"


def test_tier2_browser_budget_leaves_deadline_for_http_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A browser load that runs out of its share must not use up the whole deadline.

    Regression: a browser probe that timed out at the full 12 s deadline returned an
    error with no time left for the HTTP fallback, so the miner failed the gate.
    """
    from subnet.miner import TIER2_BROWSER_BUDGET_S

    miner = BaseMiner(uid=6, region="APAC-ID", hmac_secret="tier2-budget")
    syn = VantageProbeSynapse(
        task_id="t-tier2-budget",
        task_type="live_probe",
        target_url="https://sites-scam.example/",
        probe_tier="tier2_browser",
        nonce="n-tier2-budget",
        deadline_ms=12000,
    )
    seen: Dict[str, float] = {}

    def _slow_browser(url: str, **kwargs: object) -> Dict[str, object]:
        seen["browser_timeout_s"] = float(kwargs["timeout_s"])  # type: ignore[arg-type]
        # Like a page that never finishes loading: the prober reports status 0.
        return {"status_code": 0, "html": "", "probe_backend": "playwright_chromium"}

    http_timeouts: Dict[str, float] = {}

    def _http(url: str, **kw: object) -> tuple:
        http_timeouts["timeout_s"] = float(kw["timeout_s"])  # type: ignore[arg-type]
        return (200, "<html><head><title>Late</title></head><body><p>Clean</p></body></html>", "h", [], None)

    monkeypatch.setattr("subnet.prober.browser_prober.probe_with_browser_sync", _slow_browser)
    monkeypatch.setattr("subnet.miner._is_unit_mocked_http_prober", lambda: False)
    monkeypatch.delenv("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2", raising=False)
    monkeypatch.setattr("subnet.miner.fetch_url_compat", _http)

    handled = miner.handle(VantageProbeSynapse.from_dict(syn.to_dict()))

    assert seen["browser_timeout_s"] == pytest.approx(TIER2_BROWSER_BUDGET_S)
    assert handled.result["sandbox_mode"] == "http_direct_fallback"
    assert handled.status_class == "clean"
    # The HTTP fallback gets the rest of the 12 s deadline, not a fixed 5 s.
    assert http_timeouts["timeout_s"] >= 12.0 - TIER2_BROWSER_BUDGET_S - 0.5
    assert http_timeouts["timeout_s"] <= 12.0

    # Strict mode has no HTTP fallback, so the browser keeps the whole deadline.
    monkeypatch.setenv("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2", "1")
    miner.handle(VantageProbeSynapse.from_dict(syn.to_dict()))
    assert seen["browser_timeout_s"] == pytest.approx(12.0)
    monkeypatch.delenv("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2", raising=False)


def test_browser_pool_reuses_and_recycles_chromium_and_bounds_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline deterministic test proving BrowserPool reuses Chromium, bounds concurrency, and recycles."""
    from subnet.prober.browser_prober import BrowserPool

    launch_counter = {"launches": 0, "browser_closes": 0, "context_opens": 0, "context_closes": 0}
    concurrency_tracker = {"current": 0, "peak": 0}

    class _FakeResponse:
        status = 200

    class _FakePage:
        url = "https://pool-test.example/"
        main_frame = object()

        def on(self, event: str, handler: object) -> None:
            return

        async def expose_function(self, name: str, handler: object) -> None:
            return

        async def add_init_script(self, script: str) -> None:
            return

        async def route(self, pattern: str, handler: object) -> None:
            return

        async def goto(self, url: str, **kwargs: object) -> _FakeResponse:
            await asyncio.sleep(0.01)
            return _FakeResponse()

        async def wait_for_timeout(self, ms: int) -> None:
            return

        async def content(self) -> str:
            return "<html><title>Pool OK</title><body>ok</body></html>"

        async def evaluate(self, expr: str) -> list[object]:
            return []

        async def close(self) -> None:
            return

    class _FakeContext:
        def __init__(self) -> None:
            self.pages = [_FakePage()]
            launch_counter["context_opens"] += 1
            concurrency_tracker["current"] += 1
            concurrency_tracker["peak"] = max(
                concurrency_tracker["peak"], concurrency_tracker["current"]
            )

        async def new_page(self) -> _FakePage:
            return self.pages[0]

        async def close(self) -> None:
            launch_counter["context_closes"] += 1
            concurrency_tracker["current"] -= 1

    class _FakeBrowser:
        def __init__(self) -> None:
            self.connected = True

        def is_connected(self) -> bool:
            return self.connected

        async def new_context(self, **kwargs: object) -> _FakeContext:
            return _FakeContext()

        async def close(self) -> None:
            self.connected = False
            launch_counter["browser_closes"] += 1

    class _FakeChromium:
        async def launch(self, **kwargs: object) -> _FakeBrowser:
            launch_counter["launches"] += 1
            return _FakeBrowser()

    class _FakePwInstance:
        chromium = _FakeChromium()

        async def stop(self) -> None:
            return

    class _FakeAsyncPlaywright:
        async def start(self) -> _FakePwInstance:
            return _FakePwInstance()

    monkeypatch.setattr("subnet.prober.browser_prober._import_async_playwright", lambda: _FakeAsyncPlaywright)
    monkeypatch.setattr("subnet.prober.browser_prober.validate_public_host", lambda *a, **kw: ["93.184.216.34"])

    async def _run() -> Dict[str, object]:
        async with BrowserPool(max_concurrency=2, recycle_after=3) as pool:
            results = await asyncio.gather(
                *[
                    probe_with_browser("https://pool-test.example/", settle_ms=0, pool=pool)
                    for _ in range(7)
                ]
            )
            assert len(results) == 7
            assert all(r["status_code"] == 200 for r in results)
            return pool.stats

    stats = asyncio.run(_run())
    # 7 contexts with recycle_after=3 -> launches at ctx #1, #4, #7 => exactly 3 launches, 2 recycles
    assert launch_counter["launches"] == 3
    assert stats["launch_count"] == 3
    assert stats["recycle_count"] == 2
    assert stats["total_contexts_issued"] == 7
    assert stats["active_contexts"] == 0
    assert launch_counter["context_opens"] == 7
    assert launch_counter["context_closes"] == 7
    assert launch_counter["browser_closes"] == 3
    assert concurrency_tracker["peak"] <= 2


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_browser_pool_live_chromium_reuses_and_recycles() -> None:
    """Live Chromium BrowserPool test verifying reuse across contexts and clean recycle."""
    from subnet.prober.browser_prober import BrowserPool

    with _serve_routes({"/spa": _SPA_DRAINER_HTML}) as (port, base_url):
        target_url = f"{base_url}/spa"

        async def _run() -> tuple[list[Dict[str, object]], Dict[str, object]]:
            async with BrowserPool(max_concurrency=2, recycle_after=3) as pool:
                results = await asyncio.gather(
                    *[
                        probe_with_browser(
                            target_url,
                            settle_ms=100,
                            allow_loopback_ports=(port,),
                            pool=pool,
                        )
                        for _ in range(4)
                    ]
                )
                return list(results), pool.stats

        results, stats = asyncio.run(_run())

    assert len(results) == 4
    for r in results:
        assert r["status_code"] == 200
        assert "eth_signTypedData_v4" in r["drainer_signals"]
    # 4 probes with recycle_after=3 => 2 launches, 1 recycle, 0 leaked active contexts
    assert stats["launch_count"] == 2
    assert stats["recycle_count"] == 1
    assert stats["total_contexts_issued"] == 4
    assert stats["active_contexts"] == 0


def test_browser_pool_pending_waiters_decremented_on_cancellation() -> None:
    from subnet.prober.browser_prober import BrowserPool

    async def _run() -> int:
        pool = BrowserPool(max_concurrency=1)
        pool._ensure_loop_primitives()
        assert pool._sem is not None
        await pool._sem.acquire()
        waiter_started = asyncio.Event()

        async def _waiter() -> None:
            waiter_started.set()
            async with pool.acquire_context():
                pass

        task = asyncio.create_task(_waiter())
        await waiter_started.wait()
        await asyncio.sleep(0.02)
        assert pool._pending_waiters == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        pool._sem.release()
        return pool._pending_waiters

    assert asyncio.run(_run()) == 0
