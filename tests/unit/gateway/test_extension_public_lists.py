"""The extension keeps blocking listed phishing sites while the subnet gateway is off."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess

import pytest

BACKGROUND_JS = Path(__file__).resolve().parents[3] / "clients" / "extension" / "background.js"

HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const code = fs.readFileSync(process.argv[1], "utf8");
const TX = { method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }] };
const LISTED = {
  ok: true, blocked: true, verdict: "BLOCKED_PUBLIC_BLOCKLIST", status_class: "phishing_risk",
  reason: "Listed as phishing by MetaMask.", listed_by: [{ list: "metamask", entry: "listed.example" }],
  execution_mode: "public_lists"
};
const UNLISTED = {
  ok: true, blocked: false, verdict: "UNKNOWN_UNSCANNED", status_class: "unknown",
  reason: "Not on either public list.", listed_by: [], execution_mode: "public_lists"
};
const json = (body) => ({ ok: true, status: 200, async json() { return body; } });

function extension({ gateway, publicCheck }) {
  const listeners = [];
  const asked = [];
  vm.runInNewContext(code, {
    URL, Date, AbortController, setTimeout, clearTimeout,
    fetch: async (url) => {
      if (!String(url).startsWith("https://vantage-subnet.vercel.app/api/check?url=")) return gateway(String(url));
      const target = decodeURIComponent(String(url).split("?url=")[1]);
      asked.push(target);
      return publicCheck(target);
    },
    chrome: {
      storage: { local: { async get() { return {}; }, async set() {} } },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
      tabs: { onRemoved: { addListener() {} } },
      runtime: { onMessage: { addListener(fn) { listeners.push(fn); } } }
    }
  });
  const send = (msg) => new Promise((resolve) => listeners[0](msg, { tab: { id: 1 } }, resolve));
  return { send, asked };
}
const down = async () => { throw new Error("ECONNREFUSED"); };
const byHost = async (url) => json(url.includes("listed.example") ? LISTED : UNLISTED);

(async () => {
  const off = extension({ gateway: down, publicCheck: byHost });
  const page = await off.send({ type: "VANTAGE_CHECK_URL", url: "https://listed.example/claim?wallet=0xabc" });
  assert.strictEqual(page.data.verdict, "BLOCKED_PUBLIC_BLOCKLIST");
  assert.deepStrictEqual(off.asked, ["https://listed.example/claim"], "query strings stay in the browser");
  const tx = await off.send({ type: "VANTAGE_RPC_GUARD", payload: { ...TX, origin: "https://listed.example" } });
  assert.strictEqual(tx.data.blocked, true);
  assert.strictEqual(tx.data.tier_executed, "public_lists");

  const unknown = await off.send({ type: "VANTAGE_CHECK_URL", url: "https://quiet-notes.example/" });
  assert.strictEqual(unknown.data.verdict, "UNKNOWN_UNSCANNED");
  assert.strictEqual(unknown.data.blocked, false);

  const calm = async () => json({ blocked: false, allowed: true, verdict: "SAFE_PASS", reasons: [] });
  const on = extension({ gateway: calm, publicCheck: byHost });
  assert.strictEqual((await on.send({ type: "VANTAGE_CHECK_URL", url: "https://listed.example/" })).data.blocked, true);
  const signed = await on.send({ type: "VANTAGE_RPC_GUARD", payload: { ...TX, origin: "https://listed.example" } });
  assert.strictEqual(signed.data.blocked, true);
  assert.strictEqual(signed.data.allowed, false);
  const fine = await on.send({ type: "VANTAGE_CHECK_URL", url: "https://quiet-notes.example/" });
  assert.strictEqual(fine.data.verdict, "UNKNOWN_UNSCANNED", "no miner opened it");
  const answer = (mode) => async () => json({ blocked: false, cached: true, verdict: "SAFE_PASS", execution_mode: mode });
  for (const [mode, verdict] of [["single_host_canary", "UNKNOWN_UNSCANNED"], ["validator_consensus", "SAFE_PASS"]]) {
    const seen = extension({ gateway: answer(mode), publicCheck: byHost });
    assert.strictEqual((await seen.send({ type: "VANTAGE_CHECK_URL", url: "https://quiet-notes.example/" })).data.verdict, verdict);
  }

  const dark = extension({ gateway: down, publicCheck: down });
  assert.strictEqual((await dark.send({ type: "VANTAGE_CHECK_URL", url: "https://listed.example/" })).ok, false);
  const local = extension({ gateway: calm, publicCheck: byHost });
  await local.send({ type: "VANTAGE_CHECK_URL", url: "http://localhost:3000/" });
  assert.deepStrictEqual(local.asked, []);
})().then(() => process.exit(0), (err) => { console.error(err); process.exit(1); });
"""


def _milliseconds(path: Path, name: str) -> int:
    found = re.search(rf"const {name} = ([\d_]+);", path.read_text(encoding="utf-8"))
    assert found, f"{name} not found in {path.name}"
    return int(found.group(1).replace("_", ""))


@pytest.mark.skipif(shutil.which("node") is None, reason="needs Node.js")
def test_public_lists_block_with_the_gateway_on_or_off() -> None:
    done = subprocess.run(["node", "-e", HARNESS, str(BACKGROUND_JS)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr

    # A cold portal downloads the lists first; giving up sooner would let a listed site through.
    root = BACKGROUND_JS.parents[2]
    download = _milliseconds(root / "web" / "src" / "lib" / "public-check.mjs", "LIST_TIMEOUT_MS")
    client = _milliseconds(BACKGROUND_JS, "PUBLIC_CHECK_TIMEOUT_MS")
    page = _milliseconds(BACKGROUND_JS.with_name("inpage.js"), "RPC_TIMEOUT_MS")
    assert download < client < page
