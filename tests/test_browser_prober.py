"""Tests for isolated Playwright Chromium browser prober and miner playwright_readonly tier."""

import asyncio
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import sys
import threading
from typing import Dict, Iterator, Tuple

import pytest

HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None

from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner
from subnet.prober import (
    READONLY_WALLET_ADDRESS,
    BrowserProberUnavailableError,
    SSRFBlockedError,
    probe_with_browser,
    safe_fetch,
)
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
        assert 'data-guard="Vantage Read-Only Guard"' in browser_res["html"]
        assert f'data-account="{READONLY_WALLET_ADDRESS}"' in browser_res["html"]
        assert "read-only" in browser_res["html"].lower()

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
