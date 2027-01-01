import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { GATE_EXCERPTS } from "../src/lib/gate-excerpts.mjs";
import { hasRpcGuardDecision } from "../src/lib/vantage-contracts.mjs";
import { GATEWAY_OFF_NOTE, offlineGuardAnswer } from "../src/lib/offline-guard.mjs";

const REPO = new URL("../../", import.meta.url);
const SRC = new URL("../src/", import.meta.url);

function webSources() {
  return readdirSync(SRC, { recursive: true })
    .map((name) => String(name).replaceAll("\\", "/"))
    .filter((name) => /\.(tsx?|mjs|css)$/.test(name))
    .map((name) => ({ name, text: readFileSync(new URL(name, SRC), "utf8") }));
}

test("code excerpts on the landing page are the real lines of the named files", () => {
  for (const [id, excerpt] of Object.entries(GATE_EXCERPTS)) {
    const file = readFileSync(fileURLToPath(new URL(excerpt.file, REPO)), "utf8").split(/\r?\n/);
    for (const { n, t } of excerpt.lines) {
      assert.equal(t.trim(), (file[n - 1] ?? "").trim(), `${id}: ${excerpt.file}:${n}`);
    }
    assert.ok(
      excerpt.lines.some(({ n }) => n === excerpt.line),
      `${id}: the highlighted line is shown`,
    );
  }
});

test("while the gateway is off the guard blocks listed sites and never calls anything safe", () => {
  const listed = offlineGuardAnswer({ verdict: "BLOCKED_PUBLIC_BLOCKLIST", reason: "Listed." }, true);
  assert.equal(listed.verdict, "BLOCKED");
  assert.equal(listed.blocked, true);

  const readOnly = offlineGuardAnswer({ verdict: "BLOCKED_PUBLIC_BLOCKLIST", reason: "Listed." }, false);
  assert.equal(readOnly.blocked, false);
  assert.equal(readOnly.flagged, true);

  for (const verdict of ["REVIEW_DISPUTED_LISTING", "CAUTION_LOOKALIKE_DOMAIN"]) {
    assert.equal(offlineGuardAnswer({ verdict, reason: "Look." }, true).verdict, "REVIEW");
  }

  for (const check of [null, {}, { verdict: "NOT_LISTED" }, { verdict: 7 }]) {
    const answer = offlineGuardAnswer(check, true);
    assert.equal(answer.verdict, "NOT_CHECKED");
    assert.equal(answer.blocked, false);
    assert.ok(answer.reason.includes(GATEWAY_OFF_NOTE));
    assert.doesNotMatch(answer.reason, /\bsafe\b|not on/i);
  }

  const partial = "Not on the Scam Sniffer list. Could not load: metamask.";
  const answer = offlineGuardAnswer({ verdict: "UNKNOWN_UNSCANNED", reason: partial }, true);
  assert.equal(answer.verdict, "NOT_CHECKED");
  assert.ok(answer.reason.startsWith(partial));

  for (const body of [{}, { jsonrpc: "2.0", id: 1 }, { error: null }, { blocked: "no" }]) {
    assert.equal(hasRpcGuardDecision(body), false);
  }
  for (const body of [{ blocked: false }, { allowed: true }, { error: { code: -32000 } }]) {
    assert.equal(hasRpcGuardDecision(body), true);
  }
});

test("portal text carries no unsourced speedups and no home IP address", () => {
  for (const { name, text } of webSources()) {
    assert.doesNotMatch(text, /\b(553|13\.3|6\.6)x\b/, name);
    assert.doesNotMatch(text, /\b103\.26\.188\.\d+\b/, name);
  }
});

test("the clean demo case uses a reserved example domain, not a real product", () => {
  const cases = readFileSync(new URL("lib/real-cases.ts", SRC), "utf8");
  assert.match(cases, /https:\/\/clean-swap\.example/);
  assert.doesNotMatch(cases, /app\.uniswap\.org/);
});

test("header has a single Try trigger and landing hero avoids crate-version clutter", () => {
  const nav = readFileSync(new URL("components/VantageNav.tsx", SRC), "utf8");
  assert.equal((nav.match(/data-testid="nav-try-trigger/g) ?? []).length, 1);
  assert.equal(nav.includes("nav-try-trigger-mobile"), false);

  const hero = readFileSync(new URL("components/VantageHero.tsx", SRC), "utf8");
  assert.match(hero, /89\.6%/);
  assert.match(hero, /27\.3%/);
  assert.match(hero, /466,487/);
  assert.equal(hero.includes("built-with-row"), false);

  for (const rel of [
    "components/VantageHero.tsx",
    "components/brand/BrandStackIcons.tsx",
    "components/landing/FourLayersSection.tsx",
  ]) {
    const src = readFileSync(new URL(rel, SRC), "utf8");
    assert.doesNotMatch(src, /\b(43\.0\.3|0\.18\.4|0\.15|0\.23|0\.1\.0-beta\.1)\b/, rel);
  }
});
