"""Live Chromium E2E test for the Vantage Guard Chrome MV3 extension.

Loads the real unpacked `clients/extension/` MV3 bundle into headless Chromium
(`channel="chromium"`, `--load-extension`), points `chrome.storage.local` at a
live local Vantage gateway (`/v1/check`, `/v1/rpc`), injects a mock EIP-1193
`window.ethereum` wallet provider, and verifies end-to-end:
  1. Drainer `eth_sign`, `Permit2` unlimited signature, and `ERC20.transfer`
     to an attacker EOA are intercepted and rejected by
     `inpage.js -> content.js -> background.js -> /v1/rpc` (code 4001 / -32000)
     and NEVER reach the underlying mock wallet provider, while rendering the
     Vantage warning banner in the page DOM.
  2. Legitimate `eth_chainId` and clean router swap transaction
     (`SAFE_SWAP_CALLDATA`, `0x12aa3caf...`) pass cleanly through the extension
     to the mock wallet provider.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
from pathlib import Path
import socket
import threading
import time
from typing import Any, Dict, Iterator, Tuple

import pytest
import uvicorn

from api.server import create_app

HAS_PLAYWRIGHT = importlib.util.find_spec("playwright") is not None
ROOT = Path(__file__).resolve().parents[2]
EXTENSION_DIR = ROOT / "clients" / "extension"

USDC_ADDR = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
PERMIT2_ADDR = "0x000000000022d473030f116ddee9f6b43ac78ba3"
ATTACKER_EOA = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
ATTACKER_PAD = ATTACKER_EOA.removeprefix("0x").rjust(64, "0")
ROUTER_ADDR = "0x111111125421cA6dc452d289314280a0f8842A65"
SAFE_SWAP_CALLDATA = "0x12aa3caf00000001"
UINT160_MAX_DEC = str(2**160 - 1)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def _run_gateway_server(db_path: Path) -> Iterator[Tuple[int, str]]:
    port = _free_port()
    app = create_app(db_path=db_path)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 8.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        raise RuntimeError("Local test gateway failed to start")
    try:
        yield port, f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


@contextmanager
def _serve_single_page(path: str, html: str) -> Iterator[Tuple[int, str]]:
    encoded = html.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            req_path = self.path.split("?", 1)[0]
            if req_path != path:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port, f"http://127.0.0.1:{port}{path}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _mock_wallet_page_html(title: str) -> str:
    return f"""<!doctype html>
<html>
<head><title>{title}</title></head>
<body>
<h1>{title}</h1>
<script>
(() => {{
  window.__walletReceivedCalls = [];
  const rawProvider = {{
    isMetaMask: true,
    chainId: "0x1",
    request: async (payload) => {{
      window.__walletReceivedCalls.push({{
        method: payload && payload.method ? String(payload.method) : "",
        params: payload && payload.params !== undefined ? payload.params : []
      }});
      if (payload && payload.method === "eth_chainId") {{
        return "0x1";
      }}
      if (payload && payload.method === "eth_sendTransaction") {{
        return "0xlegit_tx_hash_0001";
      }}
      return "0xsigned_by_mock_wallet";
    }}
  }};
  // Assigning window.ethereum triggers Vantage inpage.js property setter wrapper immediately.
  rawProvider.providers = [Object.freeze({{
    isMetaMask: true,
    request: rawProvider.request
  }})];
  window.ethereum = rawProvider;
  window.solana = Object.freeze({{
    isPhantom: true,
    signTransaction: async (tx) => {{
      window.__walletReceivedCalls.push({{ method: "solana_signTransaction", params: [tx] }});
      return "mock_solana_sig";
    }}
  }});
}})();
</script>
</body>
</html>
"""


@pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright Chromium runtime not installed")
def test_chrome_mv3_extension_blocks_drainers_and_allows_safe_defi_e2e(tmp_path: Path) -> None:
    """End-to-end live Chromium test of Vantage Guard Chrome MV3 extension."""
    from playwright.async_api import async_playwright

    assert (EXTENSION_DIR / "manifest.json").is_file()
    drainer_html = _mock_wallet_page_html("Cloaked Airdrop Drainer")
    legit_html = _mock_wallet_page_html("Legitimate DeFi Swap")

    erc20_transfer_data = f"0xa9059cbb{ATTACKER_PAD}{'0' * 56}3b9aca00"

    async def _run_e2e(
        gateway_url: str,
        drainer_url: str,
        legit_url: str,
    ) -> Dict[str, Any]:
        user_data_dir = tmp_path / "chrome_mv3_profile"
        user_data_dir.mkdir(parents=True, exist_ok=True)
        async with async_playwright() as pw:
            context = await pw.chromium.launch_persistent_context(
                str(user_data_dir),
                channel="chromium",
                headless=True,
                args=[
                    f"--disable-extensions-except={EXTENSION_DIR}",
                    f"--load-extension={EXTENSION_DIR}",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                ],
            )
            try:
                sw = (
                    context.service_workers[0]
                    if context.service_workers
                    else await context.wait_for_event("serviceworker", timeout=15_000)
                )
                await sw.evaluate(
                    """async (baseUrl) => {
                      await chrome.storage.local.set({
                        apiBaseUrl: baseUrl,
                        region: "APAC-ID",
                        apiKey: ""
                      });
                    }""",
                    gateway_url,
                )

                # 1. Visit drainer page and test eth_sign, ERC20.transfer, and Permit2 drain rejection
                drainer_page = await context.new_page()
                await drainer_page.goto(drainer_url, wait_until="domcontentloaded", timeout=15_000)
                await drainer_page.wait_for_timeout(300)

                eth_sign_res = await drainer_page.evaluate(
                    """async () => {
                      try {
                        const out = await window.ethereum.request({
                          method: "eth_sign",
                          params: [
                            "0x1111111111111111111111111111111111111111",
                            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                          ]
                        });
                        return { rejected: false, result: out };
                      } catch (err) {
                        return {
                          rejected: true,
                          code: err && err.code,
                          message: err && err.message,
                          vantageBlocked: Boolean(err && err.data && err.data.vantageBlocked),
                          reasons: (err && err.data && err.data.reasons) || []
                        };
                      }
                    }"""
                )

                erc20_transfer_res = await drainer_page.evaluate(
                    """async ([usdcAddr, transferData]) => {
                      try {
                        const out = await window.ethereum.request({
                          method: "eth_sendTransaction",
                          params: [{ to: usdcAddr, data: transferData }]
                        });
                        return { rejected: false, result: out };
                      } catch (err) {
                        return {
                          rejected: true,
                          code: err && err.code,
                          message: err && err.message,
                          vantageBlocked: Boolean(err && err.data && err.data.vantageBlocked),
                          reasons: (err && err.data && err.data.reasons) || []
                        };
                      }
                    }""",
                    [USDC_ADDR, erc20_transfer_data],
                )

                permit2_res = await drainer_page.evaluate(
                    """async ([permit2Addr, usdcAddr, attacker, maxU160]) => {
                      try {
                        const out = await window.ethereum.request({
                          method: "eth_signTypedData_v4",
                          params: [
                            "0x1111111111111111111111111111111111111111",
                            JSON.stringify({
                              primaryType: "PermitSingle",
                              domain: { name: "Permit2", verifyingContract: permit2Addr },
                              message: {
                                details: { token: usdcAddr, amount: maxU160, expiration: "1800000000", nonce: "0" },
                                spender: attacker,
                                sigDeadline: "1800000000"
                              }
                            })
                          ]
                        });
                        return { rejected: false, result: out };
                      } catch (err) {
                        return {
                          rejected: true,
                          code: err && err.code,
                          message: err && err.message,
                          vantageBlocked: Boolean(err && err.data && err.data.vantageBlocked),
                          reasons: (err && err.data && err.data.reasons) || []
                        };
                      }
                    }""",
                    [PERMIT2_ADDR, USDC_ADDR, ATTACKER_EOA, UINT160_MAX_DEC],
                )

                drainer_banner_text = await drainer_page.evaluate(
                    """() => {
                      const el = document.getElementById("vantage-guard-warning-banner");
                      return el ? el.textContent : "";
                    }"""
                )

                provider_list_sign_res = await drainer_page.evaluate(
                    """async () => {
                      try {
                        const out = await window.ethereum.providers[0].request({
                          method: "eth_sign",
                          params: [
                            "0x1111111111111111111111111111111111111111",
                            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                          ]
                        });
                        return { rejected: false, result: out };
                      } catch (err) {
                        return {
                          rejected: true,
                          code: err && err.code,
                          message: err && err.message,
                          vantageBlocked: Boolean(err && err.data && err.data.vantageBlocked),
                          reasons: (err && err.data && err.data.reasons) || []
                        };
                      }
                    }"""
                )

                drainer_wallet_calls = await drainer_page.evaluate("() => window.__walletReceivedCalls")

                # 2. Visit legitimate DeFi page and verify eth_chainId + clean swap pass through
                legit_page = await context.new_page()
                await legit_page.goto(legit_url, wait_until="domcontentloaded", timeout=15_000)
                await legit_page.wait_for_timeout(300)

                chain_id_res = await legit_page.evaluate(
                    """async () => {
                      const out = await window.ethereum.request({ method: "eth_chainId", params: [] });
                      return { ok: true, result: out };
                    }"""
                )
                safe_swap_res = await legit_page.evaluate(
                    """async ([routerAddr, swapData]) => {
                      const out = await window.ethereum.request({
                        method: "eth_sendTransaction",
                        params: [{ to: routerAddr, data: swapData }]
                      });
                      return { ok: true, result: out };
                    }""",
                    [ROUTER_ADDR, SAFE_SWAP_CALLDATA],
                )
                solana_sign_res = await legit_page.evaluate(
                    """async () => {
                      const out = await window.solana.signTransaction({ feePayer: "11111111111111111111111111111111" });
                      return { ok: true, result: out };
                    }"""
                )
                perms_res = await legit_page.evaluate(
                    """async () => {
                      const out = await window.ethereum.request({
                        method: "wallet_requestPermissions",
                        params: [{ eth_accounts: {} }]
                      });
                      return { ok: true, result: out };
                    }"""
                )
                legit_wallet_calls = await legit_page.evaluate("() => window.__walletReceivedCalls")
                legit_banner_present = await legit_page.evaluate(
                    '() => Boolean(document.getElementById("vantage-guard-warning-banner"))'
                )

                return {
                    "eth_sign": eth_sign_res,
                    "erc20_transfer": erc20_transfer_res,
                    "permit2": permit2_res,
                    "provider_list_sign": provider_list_sign_res,
                    "drainer_wallet_calls": drainer_wallet_calls,
                    "drainer_banner_text": drainer_banner_text,
                    "chain_id": chain_id_res,
                    "safe_swap": safe_swap_res,
                    "solana_sign": solana_sign_res,
                    "perms": perms_res,
                    "legit_wallet_calls": legit_wallet_calls,
                    "legit_banner_present": legit_banner_present,
                }
            finally:
                await context.close()

    with (
        _run_gateway_server(tmp_path / "ext_e2e.db") as (_gw_port, gateway_url),
        _serve_single_page("/drainer", drainer_html) as (_dp, drainer_url),
        _serve_single_page("/legit", legit_html) as (_lp, legit_url),
    ):
        outcome = asyncio.run(_run_e2e(gateway_url, drainer_url, legit_url))

    # Assertions: all 4 drainer signing requests blocked before ever reaching mock wallet
    for key in ("eth_sign", "erc20_transfer", "permit2", "provider_list_sign"):
        res = outcome[key]
        assert res["rejected"] is True, f"Expected {key} to be rejected: {res}"
        assert res["code"] in (-32000, 4001), f"Unexpected error code for {key}: {res}"
        assert res["vantageBlocked"] is True, f"Expected vantageBlocked=True for {key}: {res}"
        assert len(res["reasons"]) >= 1, f"Expected non-empty block reasons for {key}: {res}"

    assert outcome["drainer_wallet_calls"] == [], (
        f"Mock wallet must NEVER receive blocked drainer calls: {outcome['drainer_wallet_calls']}"
    )
    assert "Vantage Pre-Sign RPC Guard Blocked Request" in outcome["drainer_banner_text"]
    assert "Method: eth_signTypedData_v4" in outcome["drainer_banner_text"]
    assert "PermitSingle (Permit2)" in outcome["drainer_banner_text"]

    # Assertions: legitimate eth_chainId, clean swap tx, Solana signTransaction, and wallet_requestPermissions pass
    assert outcome["chain_id"] == {"ok": True, "result": "0x1"}
    assert outcome["safe_swap"] == {"ok": True, "result": "0xlegit_tx_hash_0001"}
    assert outcome["solana_sign"] == {"ok": True, "result": "mock_solana_sig"}
    assert outcome["perms"] == {"ok": True, "result": "0xsigned_by_mock_wallet"}
    assert [c["method"] for c in outcome["legit_wallet_calls"]] == [
        "eth_chainId",
        "eth_sendTransaction",
        "solana_signTransaction",
        "wallet_requestPermissions",
    ]
    assert outcome["legit_banner_present"] is False
