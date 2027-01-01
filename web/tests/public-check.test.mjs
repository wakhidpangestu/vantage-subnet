import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { normalizeHost, phishingProbability } from "../src/lib/origin-model.mjs";
import { createListStore, parseList, PUBLIC_LISTS, publicCheck, LIST_TTL_MS } from "../src/lib/public-check.mjs";

const filler = Array.from({ length: 10_000 }, (_, i) => `filler${i}.example`);
const METAMASK = JSON.stringify({
  whitelist: ["ok.example"],
  blacklist: [...filler, "mm-only.example", "sites.google.com/view/fake-wallet", "sites.google.com"],
});
const SCAMSNIFFER = JSON.stringify([...filler, "www.bing.com", "ss-only.example", "mm-only.example", "thief.itch.io"]);

function listFetch(overrides = {}) {
  const calls = [];
  const impl = async (url) => {
    const { name } = PUBLIC_LISTS.find((l) => l.url === url);
    calls.push(name);
    if (overrides[name]) return overrides[name]();
    return new Response(name === "metamask" ? METAMASK : SCAMSNIFFER, { status: 200 });
  };
  return { impl, calls };
}

const check = (url, overrides) => publicCheck(url, { load: createListStore({ fetchImpl: listFetch(overrides).impl }) });

test("origin model matches the Rust and Python runtimes", () => {
  const cases = JSON.parse(
    readFileSync(new URL("../../rust/crates/vantage-ml/tests/parity.json", import.meta.url), "utf8"),
  );
  assert.ok(cases.length > 40);
  for (const { input, normalized, p } of cases) {
    assert.equal(normalizeHost(input), normalized);
    assert.ok(Math.abs(phishingProbability(input) - p) < 1e-5, input);
  }
});

test("a site on either list is blocked, on the host, a subdomain, or one listed page", async () => {
  const both = await check("https://login.mm-only.example/claim?x=1");
  assert.equal(both.verdict, "BLOCKED_PUBLIC_BLOCKLIST");
  assert.deepEqual(both.listed_by.map((h) => h.list), ["metamask", "scamsniffer"]);
  assert.equal((await check("ss-only.example")).blocked, true);
  assert.equal((await check("https://sites.google.com/view/fake-wallet/home")).blocked, true);
  assert.equal((await check("https://sites.google.com/view/my-class")).blocked, false);
});

test("a popular real site named only by Scam Sniffer is shown for review, not blocked", async () => {
  const bing = await check("https://www.bing.com/search?q=wallet");
  assert.equal(bing.verdict, "REVIEW_DISPUTED_LISTING");
  assert.equal(bing.blocked, false);
  // The guard covers the known site itself, not a stranger's subdomain on it.
  assert.equal((await check("https://thief.itch.io/")).blocked, true);
});

test("an unlisted site is never called safe", async () => {
  const lure = await check("https://metamask-wallet-restore.app/");
  assert.equal(lure.verdict, "CAUTION_LOOKALIKE_DOMAIN");
  assert.equal(lure.blocked, false);
  for (const url of ["https://app.uniswap.org/", "https://quiet-garden-notes.example/"]) {
    const res = await check(url);
    assert.equal(res.verdict, "UNKNOWN_UNSCANNED");
    assert.match(res.reason, /not confirmed safe/);
  }
});

test("a list that fails to load is reported and does not hide the other list", async () => {
  const down = { metamask: async () => new Response("", { status: 503 }) };
  const hit = await check("https://ss-only.example/", down);
  assert.equal(hit.blocked, true);
  const miss = await check("https://quiet-garden-notes.example/", down);
  assert.match(miss.reason, /^Not on the Scam Sniffer list\..*Could not load: metamask/);
  const none = await check("https://quiet-garden-notes.example/", {
    ...down,
    scamsniffer: async () => new Response("", { status: 503 }),
  });
  assert.match(none.reason, /^No public list was checked\./);
  assert.equal(miss.lists.find((l) => l.name === "metamask").entries, 0);
});

test("lists are fetched once, refreshed after the TTL, and a bad refresh keeps the last good copy", async () => {
  let clock = 1_000;
  let short = false;
  const { impl, calls } = listFetch({
    scamsniffer: async () => new Response(short ? "[]" : SCAMSNIFFER, { status: 200 }),
  });
  const load = createListStore({ fetchImpl: impl, now: () => clock });
  await Promise.all([publicCheck("https://a.example/", { load }), publicCheck("https://b.example/", { load })]);
  assert.equal(calls.length, 2);
  short = true;
  clock += LIST_TTL_MS + 1;
  await load();
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(calls.length, 4);
  assert.equal((await publicCheck("https://ss-only.example/", { load })).blocked, true);
});

test("junk input is refused", async () => {
  for (const url of ["", "javascript:alert(1)", "https://localhost/", "not a url"]) {
    assert.equal((await check(url)).ok, false, url);
  }
  assert.throws(() => parseList('{"version": 2}'));
});

test("publicCheck supports opt-in residential relay comparison without breaking default check", async () => {
  const res = await publicCheck("https://cloaked-test.example/claim", {
    load: createListStore({ fetchImpl: listFetch().impl }),
    residential: true,
    region: "APAC-ID",
    compareResidentialImpl: async (targetUrl, reg) => ({
      requested: true,
      executed: true,
      region: reg,
      gateway_reachable: true,
      execution_mode: "validator_consensus",
      is_cloaked: true,
      cloaking_delta: 0.91,
      opened_from_home_network: true,
      consensus_slash24_count: 2,
      status: "compared_residential_vs_datacenter",
      detail: `Cloaked drainer divergence detected for ${targetUrl} (delta 91.0%).`,
    }),
  });
  assert.equal(res.ok, true);
  assert.equal(res.blocked, true);
  assert.equal(res.verdict, "BLOCKED_CLOAKED_DRAINER");
  assert.equal(res.compared_from_home_network, true);
  assert.equal(res.execution_mode, "residential_relay_comparison");
  assert.equal(res.residential_comparison.region, "APAC-ID");
});
