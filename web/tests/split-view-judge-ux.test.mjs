import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const SRC = new URL("../src/", import.meta.url);

test("5 attack/clean scenarios carry plain-English split-view UX and deterministic sim ground truth", () => {
  const realCases = readFileSync(new URL("lib/real-cases.ts", SRC), "utf8");
  for (const id of [
    "permit2-geo",
    "seaport-blind",
    "erc20-approval",
    "solana-drain",
    "clean-swap-demo",
  ]) {
    assert.ok(realCases.includes(`id: "${id}"`), `Missing scenario ${id}`);
  }
  assert.match(realCases, /BLOCKED: Drainer steals USDC via Permit2/);
  assert.match(realCases, /BLOCKED: Drainer steals BAYC NFT via Seaport/);
  assert.match(realCases, /BLOCKED: Unlimited USDC transfer & approval/);
  assert.match(realCases, /BLOCKED: Solana batch drains SPL token authority/);
  assert.match(realCases, /SAFE: Normal swap UI on both datacenter and user wallets/);
  assert.match(realCases, /revm EVM State-Diff:/);
  assert.match(realCases, /LiteSVM State-Diff:/);
});

test("SplitViewJudgeCard renders side-by-side split view, deterministic badge, and collapsed Technical Proof drawer", () => {
  const card = readFileSync(new URL("components/SplitViewJudgeCard.tsx", SRC), "utf8");
  assert.match(card, /What Datacenter \/ Clean Bots See/);
  assert.match(card, /What Real User Wallet Sees/);
  assert.match(card, /Technical Proof for Bittensor &amp; Security Judges/);
  assert.match(card, /data-testid="judge-verdict-card"/);
  assert.match(card, /data-testid="deterministic-sim-badge"/);
  assert.match(card, /data-testid="judge-split-view"/);
  assert.match(card, /data-testid="technical-proof-drawer"/);
  assert.match(card, /useState\(false\)/);

  const hero = readFileSync(new URL("components/VantageHero.tsx", SRC), "utf8");
  assert.match(hero, /SplitViewJudgeCard/);

  const inspector = readFileSync(new URL("components/CloakingInspector.tsx", SRC), "utf8");
  assert.match(inspector, /SplitViewJudgeCard/);
});

test("zero em-dashes exist in web/src", () => {
  const files = readdirSync(SRC, { recursive: true })
    .map((n) => String(n).replaceAll("\\", "/"))
    .filter((n) => /\.(tsx?|mjs|css)$/.test(n));
  for (const rel of files) {
    const text = readFileSync(new URL(rel, SRC), "utf8");
    assert.equal(text.includes("\u2014"), false, `${rel} contains an em-dash`);
  }
});
