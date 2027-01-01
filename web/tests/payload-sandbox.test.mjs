import test from "node:test";
import assert from "node:assert/strict";
import { buildSandboxVerdictPayload } from "../src/lib/payload-sandbox.mjs";
import { parseWorkbenchTabParam } from "../src/lib/workbench-tabs.mjs";

test("parseWorkbenchTabParam resolves sandbox tab aliases", () => {
  assert.equal(parseWorkbenchTabParam("sandbox"), "sandbox");
  assert.equal(parseWorkbenchTabParam("jsbox"), "sandbox");
  assert.equal(parseWorkbenchTabParam("payload-sandbox"), "sandbox");
});

test("buildSandboxVerdictPayload catches obfuscated Base64 Permit2 JS and produces SplitViewJudgeCard verdict", () => {
  const encoded = Buffer.from(
    'window.ethereum.request({ method: "eth_signTypedData_v4", permit2: true })',
    "utf8",
  ).toString("base64");
  const res = buildSandboxVerdictPayload({
    url: "https://arb-airdrop-claim.xyz/permit2",
    targetRegion: "LATAM-BR",
    htmlOrJs: `const x = atob("${encoded}"); eval(x);`,
    claimedIntent: "Claim ARB Airdrop",
  });
  assert.equal(res.ok, true);
  assert.equal(res.jsbox.malicious, true);
  assert.ok(res.jsbox.signals.includes("base64_atob_obfuscation"));
  assert.ok(res.jsbox.signals.includes("Permit2.PermitSingle"));
  assert.equal(res.deterministic_simulation.blocked, true);
  assert.equal(res.deterministic_simulation.verdict, "BLOCK");
  assert.equal(res.scanVerdict.verdict, "CLOAKED_DRAINER");
  assert.equal(res.scanVerdict.deterministicSim?.blocked, true);
  assert.match(res.scanVerdict.deterministicSim?.badgeLabel || "", /revm EVM State-Diff:/);
});

test("buildSandboxVerdictPayload detects Solana SetAuthority drain via LiteSVM path", () => {
  const res = buildSandboxVerdictPayload({
    url: "https://sol-rewards.example/claim",
    targetRegion: "APAC-SG",
    method: "solana_signAllTransactions",
    params: {
      transactions: [{ program: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", instruction: "SetAuthority" }],
    },
    claimedIntent: "Claim JUP Airdrop",
  });
  assert.equal(res.deterministic_simulation.chain, "Solana");
  assert.equal(res.deterministic_simulation.blocked, true);
  assert.equal(res.scanVerdict.verdict, "CLOAKED_DRAINER");
  assert.match(res.scanVerdict.deterministicSim?.badgeLabel || "", /LiteSVM State-Diff:/);
});

test("buildSandboxVerdictPayload allows clean Uniswap v4 bounded swap", () => {
  const res = buildSandboxVerdictPayload({
    url: "https://app.uniswap.org/swap",
    targetRegion: "APAC-ID",
    htmlOrJs: 'window.ethereum.request({ method: "eth_sendTransaction" });',
    method: "eth_sendTransaction",
    params: [
      {
        to: "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
        data: "0x3593564c0000000000000000000000000000000000000000000000000000000000000060",
      },
    ],
    claimedIntent: "Swap USDC to ETH",
  });
  assert.equal(res.deterministic_simulation.blocked, false);
  assert.equal(res.deterministic_simulation.verdict, "ALLOW");
  assert.equal(res.scanVerdict.verdict, "CLEAN_CONSISTENT");
});
