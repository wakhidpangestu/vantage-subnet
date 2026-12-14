import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  MERKLE_INPUT_VALIDATION_MESSAGE,
  URL_INPUT_VALIDATION_MESSAGE,
  isValidDomainHostname,
  normalizeDomainInput,
  parseMerkleLookupInput,
  validateUrlOrDomainInput,
} from "../src/lib/input-validation.mjs";

const WEB_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SRC_DIR = path.join(WEB_DIR, "src");

test("parseMerkleLookupInput accepts Copy Evidence JSON, 0x hashes, full URLs, and plain hostnames", () => {
  const sampleDomainHash =
    "0x4e7a2190c3b85f12a4068d91e37c5b28f0a419d6c2e78b3019f54a82d6c31e09";
  const sampleEvidenceHash =
    "0x9d19a7d04b2c8e517a6309f8d22e4a11c7b83f0592a14d6c88e01f3a72f59e01";

  // 1. Multi-line Copy Evidence JSON with whitespace/newlines
  const copyEvidenceJson = JSON.stringify(
    {
      target_url: "https://arb-airdrop-claim.example/claim?ref=tg%20campaign",
      verdict: "CLOAKED_DRAINER",
      evidence_hash: sampleEvidenceHash,
      registry_commitment: {
        domain_hash: sampleDomainHash,
      },
    },
    null,
    2,
  );
  const jsonParsed = parseMerkleLookupInput(copyEvidenceJson);
  assert.equal(jsonParsed.ok, true);
  assert.equal(jsonParsed.domain, "arb-airdrop-claim.example");
  assert.equal(jsonParsed.domainHash, sampleDomainHash);
  assert.equal(jsonParsed.evidenceHash, sampleEvidenceHash.slice(2));
  assert.equal(jsonParsed.error, null);

  // 2. 0x-prefixed 32-byte hex hash
  const hexParsed = parseMerkleLookupInput(sampleDomainHash.toUpperCase());
  assert.equal(hexParsed.ok, true);
  assert.equal(hexParsed.domain, "");
  assert.equal(hexParsed.domainHash, sampleDomainHash);
  assert.equal(hexParsed.evidenceHash, sampleDomainHash.slice(2));

  // 3. Bare 64-hex hash without 0x
  const bareHexParsed = parseMerkleLookupInput(sampleEvidenceHash.slice(2));
  assert.equal(bareHexParsed.ok, true);
  assert.equal(bareHexParsed.domainHash, sampleEvidenceHash);
  assert.equal(bareHexParsed.evidenceHash, sampleEvidenceHash.slice(2));

  // 4. Full URL with percent-encoded query
  const urlParsed = parseMerkleLookupInput("https://exodue.com/wallet/connect?q=hello%20world");
  assert.equal(urlParsed.ok, true);
  assert.equal(urlParsed.domain, "exodue.com");
  assert.equal(urlParsed.error, null);

  // 5. Plain hostname
  const hostParsed = parseMerkleLookupInput("  Exodue.COM/path?x=1  ");
  assert.equal(hostParsed.ok, true);
  assert.equal(hostParsed.domain, "exodue.com");
  assert.equal(hostParsed.error, null);
});

test("parseMerkleLookupInput rejects prose with spaces instead of encoding %20 garbage", () => {
  const invalidSamples = [
    "",
    "   ",
    "versi saya yang panjang sekali untuk test merkle registry",
    "check this site exodue.com please",
    "http://bad host with spaces.com/claim",
    "not-a-domain",
    "{broken json with spaces}",
    JSON.stringify({ unrelated: "value" }),
  ];

  for (const sample of invalidSamples) {
    const res = parseMerkleLookupInput(sample);
    assert.equal(res.ok, false, `Expected invalid input to be rejected: ${sample}`);
    assert.equal(res.domain, "");
    assert.equal(res.domainHash, null);
    assert.equal(res.evidenceHash, null);
    assert.equal(res.error, MERKLE_INPUT_VALIDATION_MESSAGE);
    assert.equal(res.displayInput.includes("%20"), false);
  }
});

test("validateUrlOrDomainInput and normalizeDomainInput validate domains and reject space prose", () => {
  assert.equal(isValidDomainHostname("exodue.com"), true);
  assert.equal(isValidDomainHostname("app.uniswap.org"), true);
  assert.equal(isValidDomainHostname("versi%20saya"), false);
  assert.equal(isValidDomainHostname("singleword"), false);

  assert.equal(normalizeDomainInput("https://app.uniswap.org/swap"), "app.uniswap.org");
  assert.equal(normalizeDomainInput("versi saya coba paste"), "");

  const valid = validateUrlOrDomainInput("exodue.com/claim?id=1");
  assert.equal(valid.ok, true);
  assert.equal(valid.hostname, "exodue.com");
  assert.equal(valid.normalizedUrl, "https://exodue.com/claim?id=1");

  const validWithQuery = validateUrlOrDomainInput("https://app.uniswap.org/swap?q=eth%20usdc");
  assert.equal(validWithQuery.ok, true);
  assert.equal(validWithQuery.hostname, "app.uniswap.org");

  const rejectedProse = validateUrlOrDomainInput("versi saya yang bukan url");
  assert.equal(rejectedProse.ok, false);
  assert.equal(rejectedProse.error, URL_INPUT_VALIDATION_MESSAGE);

  const rejectedBadHost = validateUrlOrDomainInput("https://bad host.example/test");
  assert.equal(rejectedBadHost.ok, false);
  assert.equal(rejectedBadHost.error, URL_INPUT_VALIDATION_MESSAGE);
});

test("UI components enforce wrapping Quick Samples, overflow guards, and spacious paste fields", () => {
  const merkleSrc = fs.readFileSync(
    path.join(SRC_DIR, "components", "MerkleRegistryExplorer.tsx"),
    "utf8",
  );
  assert.ok(merkleSrc.includes("<textarea"), "MerkleRegistryExplorer should use a spacious textarea");
  assert.ok(
    merkleSrc.includes("[overflow-wrap:anywhere]"),
    "MerkleRegistryExplorer should wrap unbroken error tokens inside card borders",
  );
  assert.ok(
    merkleSrc.includes('data-testid="merkle-quick-samples"') &&
      !merkleSrc.includes("overflow-x-auto px-1 pb-1 sm:mx-0"),
    "MerkleRegistryExplorer Quick Samples should wrap cleanly instead of clipping horizontally",
  );

  for (const rel of [
    "components/CloakingInspector.tsx",
    "components/PreClickGuardShowcase.tsx",
    "components/TelemetryBoard.tsx",
    "components/motion/SignalMap.tsx",
  ]) {
    const src = fs.readFileSync(path.join(SRC_DIR, rel), "utf8");
    assert.equal(
      src.includes("Swipe presets"),
      false,
      `${rel} should not rely on clipped horizontal swipe presets`,
    );
    assert.equal(
      src.includes("overflow-x-auto px-1 pb-1 sm:mx-0"),
      false,
      `${rel} should wrap chip rows cleanly instead of clipping horizontally`,
    );
  }
});
