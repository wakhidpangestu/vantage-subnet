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
  const fromPopup = (msg) => new Promise((resolve) => listeners[0](msg, {}, resolve));
  return { send, fromPopup, asked };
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

  // A gateway that refuses to open the page (HTTP 422) must not hide what the lists know.
  const refuses = async () => ({ ok: false, status: 422, async json() { return { detail: "DNS failed" }; } });
  const refused = extension({ gateway: refuses, publicCheck: byHost });
  const stillListed = await refused.send({ type: "VANTAGE_CHECK_URL", url: "https://listed.example/" });
  assert.strictEqual(stillListed.data.verdict, "BLOCKED_PUBLIC_BLOCKLIST");

  // A quiet live scan must not clear a listed site.
  const scans = async () => json({ is_cloaked: false, status_class: "clean", execution_mode: "validator_consensus" });
  const rescanned = extension({ gateway: scans, publicCheck: byHost });
  await rescanned.fromPopup({ type: "VANTAGE_TRIGGER_SCAN", tabId: 1, url: "https://listed.example/" });
  const after = await rescanned.fromPopup({ type: "VANTAGE_POPUP_STATUS", tabId: 1, url: "https://listed.example/" });
  assert.strictEqual(after.state.check.blocked, true);

  // Pages on this computer or home network are never sent to the gateway.
  const calls = [];
  const watched = extension({ gateway: async (url) => { calls.push(url); return json({}); }, publicCheck: byHost });
  for (const url of ["http://192.168.1.1/admin", "http://printer.local/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:192.168.1.5]/"]) {
    const res = await watched.send({ type: "VANTAGE_CHECK_URL", url });
    assert.strictEqual(res.data.verdict, "LOCAL_SITE");
  }
  assert.deepStrictEqual(calls, []);

  // Real sites whose names merely contain a brand or a crypto word stay open.
  for (const host of ["tezos.com", "openstax.org", "moonpig.com", "forms.monday.com"]) {
    const res = await off.send({ type: "VANTAGE_CHECK_URL", url: "https://" + host + "/" });
    assert.strictEqual(res.data.blocked, false, host);
  }

  // The gateway matches brand names loosely. For a real site it has to wait for the list, slow or down.
  const loose = async () => json({ blocked: true, verdict: "BLOCKED_PHISHING_RISK", drainer_signals: ["typosquat:jupiter"] });
  const KNOWN = { ...UNLISTED, known_site: true };
  const lateList = () => new Promise((r) => setTimeout(r, 1500, json(KNOWN)));
  for (const publicCheck of [lateList, down]) {
    const real = extension({ gateway: loose, publicCheck });
    const res = await real.send({ type: "VANTAGE_CHECK_URL", url: "https://jupyter.org/" });
    assert.strictEqual(res.data.blocked, false);
    assert.strictEqual(res.data.verdict, "CAUTION_LOOKALIKE_DOMAIN");
  }

  // A real site the list does not know, with the scores the live name model gives.
  const scored = (score, extra) => async () => json({ ...UNLISTED, domain_model: { score }, ...extra });
  const verdictFor = async (gateway, publicCheck, host) =>
    (await extension({ gateway, publicCheck }).send({ type: "VANTAGE_CHECK_URL", url: "https://" + host + "/" })).data;
  assert.strictEqual((await verdictFor(loose, scored(0.9973), "jupyter.org")).verdict, "CAUTION_LOOKALIKE_DOMAIN");
  assert.strictEqual((await verdictFor(loose, scored(0.9999), "jupitor-swap.example")).blocked, true);
  assert.strictEqual((await verdictFor(loose, scored(0.9), "exodue.com")).blocked, true, "the built-in check agrees");

  // A bot check on a known site is not a drainer. Anywhere else, or with a drainer sign, it still blocks.
  const cloaks = (signals) => async () =>
    json({ blocked: true, is_cloaked: true, verdict: "BLOCKED_CLOAKED_DRAINER", risk_score: 0.46, drainer_signals: signals });
  const isKnown = scored(0.6, { known_site: true });
  const pypi = await verdictFor(cloaks(["cloaking:webdriver"]), isKnown, "pypi.org");
  assert.strictEqual(pypi.verdict, "CAUTION_BOT_CHECK");
  assert.strictEqual(pypi.blocked || pypi.is_cloaked, false);
  assert.strictEqual((await verdictFor(cloaks(["cloaking:webdriver"]), scored(0.6), "quiet-notes.example")).blocked, true);
  for (const signals of [["cloaking:webdriver", "permit2"], ["cloaking:geo"], []]) {
    assert.strictEqual((await verdictFor(cloaks(signals), isKnown, "pypi.org")).blocked, true, signals.join());
  }

  // A look-alike is reported without waiting for a slow list.
  const slow = extension({ gateway: calm, publicCheck: () => new Promise((r) => setTimeout(r, 5000, json(UNLISTED))) });
  const began = Date.now();
  const lure = await slow.send({ type: "VANTAGE_CHECK_URL", url: "https://metamask-claim-airdrop.example/" });
  assert.strictEqual(lure.data.blocked, true);
  assert.ok(Date.now() - began < 3000, "the warning waited for the list");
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
