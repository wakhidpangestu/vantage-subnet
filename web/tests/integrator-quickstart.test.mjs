import test from "node:test";
import assert from "node:assert/strict";
import {
  IS_DOMAIN_FLAGGED_SELECTOR,
  VantageClient,
  decodeIsDomainFlagged,
  domainHash,
  encodeIsDomainFlagged,
  keccak256,
  wrapProvider,
} from "../../examples/integrator_quickstart.mjs";
import { keccak256Hex } from "../src/lib/threat-merkle.mjs";

// Expected values come from api/registry_bridge.py (compute_domain_hash, IS_DOMAIN_FLAGGED_SELECTOR).
const DRAINER_HASH = "0x02f3474a9a718c56b0fefb829c353f7fecd617d7fb0acaa71989d7ac6faa6454";
const UNISWAP_HASH = "0xf7b94888d605b9a7510200488f497728ab1ed92fb499667de35ee76ec2c12ae4";

const jsonResponse = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });

test("quickstart keccak and isDomainFlagged encoding match the registry mirrors", () => {
  for (const s of ["", "abc", "isDomainFlagged(bytes32)", "x".repeat(300)]) assert.equal(keccak256(s), keccak256Hex(s));
  assert.equal(IS_DOMAIN_FLAGGED_SELECTOR, "0x91b644e7");
  assert.equal(domainHash("https://Drainer.Example./claim?x=1"), DRAINER_HASH);
  assert.equal(domainHash("app.uniswap.org"), UNISWAP_HASH);
  assert.equal(encodeIsDomainFlagged(DRAINER_HASH), `0x91b644e7${DRAINER_HASH.slice(2)}`);
  const word = (n) => n.toString(16).padStart(64, "0");
  const decoded = decodeIsDomainFlagged(`0x${word(1)}${"ab".repeat(32)}${word(8950)}${word(1765000000)}`);
  assert.deepEqual(decoded, {
    flagged: true,
    latestReportId: `0x${"ab".repeat(32)}`,
    cloakingDeltaBps: 8950,
    timestamp: 1765000000,
  });
  assert.throws(() => decodeIsDomainFlagged(`0x${word(2)}${"00".repeat(96)}`));
});

test("pre-click actions cover cloaked drainers and non-cloaked phishing_risk", async () => {
  const seen = [];
  const client = new VantageClient({
    gateway: "http://gateway.test/",
    fetchImpl: async (url) => {
      seen.push(url);
      return jsonResponse({ blocked: true, verdict: "BLOCKED_PHISHING_RISK", status_class: "phishing_risk" });
    },
  });
  const verdict = await client.check("https://metamask-airdrop.example/claim", "APAC-ID");
  assert.equal(VantageClient.preclickAction(verdict), "warn:phishing_risk");
  assert.match(seen[0], /^http:\/\/gateway\.test\/v1\/check\?url=https%3A%2F%2Fmetamask-airdrop\.example%2Fclaim&region=APAC-ID$/);
  assert.equal(VantageClient.preclickAction({ blocked: true, verdict: "BLOCKED_CLOAKED_DRAINER" }), "block:cloaked_drainer");
  assert.equal(VantageClient.preclickAction({ blocked: false, verdict: "UNKNOWN_UNSCANNED" }), "allow:unscanned");
});

test("wrapped EIP-1193 provider rejects blocked signing requests with -32000 before the wallet", async () => {
  let walletCalls = 0;
  const wallet = { isMetaMask: true, request: async () => { walletCalls += 1; return "0xsig"; } };
  const bodies = [];
  const client = new VantageClient({
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      bodies.push(body);
      return body.method === "eth_signTypedData_v4"
        ? jsonResponse({ blocked: true, error: { code: -32000, message: "Vantage Pre-Click Guard: unlimited Permit2" }, reasons: ["permit2"] })
        : jsonResponse({ blocked: false, allowed: true, verdict: "SAFE_PASS" });
    },
  });
  const guarded = wrapProvider(wallet, client, { origin: "https://airdrop-claim.example" });
  await assert.rejects(guarded.request({ method: "eth_signTypedData_v4", params: [] }), (err) => {
    assert.equal(err.code, -32000);
    assert.deepEqual(err.data.reasons, ["permit2"]);
    return true;
  });
  assert.equal(walletCalls, 0);
  assert.equal(bodies[0].origin, "https://airdrop-claim.example");
  assert.equal(await guarded.request({ method: "personal_sign", params: [] }), "0xsig");
  assert.equal(await guarded.request({ method: "eth_chainId" }), "0xsig");
  assert.equal(bodies.length, 2);
  assert.equal(guarded.isMetaMask, true);
});

test("isDomainFlagged builds a chain 945 eth_call to the v3 registry", async () => {
  const word = (n) => n.toString(16).padStart(64, "0");
  let call;
  const client = new VantageClient({
    fetchImpl: async (url, init) => {
      call = { url, body: JSON.parse(init.body) };
      return jsonResponse({ jsonrpc: "2.0", id: 1, result: `0x${word(1)}${"cd".repeat(32)}${word(9000)}${word(1766000000)}` });
    },
  });
  const out = await client.isDomainFlagged("https://drainer.example/claim");
  assert.equal(out.flagged, true);
  assert.equal(out.domainHash, DRAINER_HASH);
  assert.equal(call.url, "https://test.chain.opentensor.ai");
  assert.equal(call.body.method, "eth_call");
  assert.equal(call.body.params[0].to, "0x29ddea8952fc0d5426dc68ed738139c0d7e3944f");
  assert.equal(call.body.params[0].data, `0x91b644e7${DRAINER_HASH.slice(2)}`);
});
