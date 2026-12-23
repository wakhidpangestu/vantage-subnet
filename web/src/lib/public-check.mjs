/**
 * Site check that works without the subnet: both public wallet-phishing blocklists, a guard for
 * popular real sites, and the domain-name model. It never answers "safe", because no miner opened
 * the page. Measured numbers: docs/real-world-evidence.md.
 */
import KNOWN from "../../data/known-sites.json" with { type: "json" };
import { HIGH_RISK_THRESHOLD, normalizeHost, phishingProbability } from "./origin-model.mjs";

export const PUBLIC_LISTS = [
  {
    name: "metamask",
    url: "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json",
    minEntries: 10_000,
  },
  {
    name: "scamsniffer",
    url: "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json",
    minEntries: 10_000,
  },
];
export const LIST_TTL_MS = 30 * 60 * 1000;
const RETRY_AFTER_FAILURE_MS = 60 * 1000;
const LIST_TIMEOUT_MS = 8_000;

/** Hosts where every subdomain or page belongs to a different customer. Mirrors discovery_baseline.py. */
export const SHARED_HOSTS = new Set([
  "sites.google.com",
  "gitbook.io",
  "webflow.io",
  "wixsite.com",
  "blogspot.com",
  "pages.dev",
  "netlify.app",
  "vercel.app",
  "cloudflare-ipfs.com",
  "github.io",
  "ipfs.io",
  "r2.dev",
  "web.app",
  "workers.dev",
]);

const KNOWN_SITES = new Set(KNOWN.hosts.split(" "));

function parentDomains(host) {
  const labels = host.split(".");
  return labels.slice(0, -1).map((_, i) => labels.slice(i).join("."));
}

/** True for a known real site or its subdomain. Customers of a shared host never qualify. */
export function isKnownSite(host) {
  for (const name of parentDomains(host)) {
    if (SHARED_HOSTS.has(name)) return false;
    if (KNOWN_SITES.has(name)) return true;
  }
  return false;
}

/** One list entry as `host` or `host/path`; "" for junk and for a bare shared host. */
export function normalizeEntry(raw) {
  if (typeof raw !== "string") return "";
  const text = raw.trim();
  const rest = text.includes("://") ? text.slice(text.indexOf("://") + 3) : text;
  const host = normalizeHost(text);
  if (!host.includes(".") || /\s/.test(host)) return "";
  const slash = rest.indexOf("/");
  const path = slash === -1 ? "" : rest.slice(slash).split(/[?#]/, 1)[0].replace(/^\/+|\/+$/g, "");
  if (path) return `${host}/${path}`;
  return SHARED_HOSTS.has(host) ? "" : host;
}

export function parseList(body) {
  const data = JSON.parse(body);
  const items = Array.isArray(data) ? data : data.blacklist || data.domains;
  if (!Array.isArray(items)) throw new Error("blocklist holds no list");
  const out = new Set(items.map(normalizeEntry));
  out.delete("");
  return out;
}

/** The list entry that covers a URL: its host, a parent domain, or the page. Null when none does. */
export function matchList(entries, url) {
  const host = normalizeHost(url.hostname);
  for (const name of parentDomains(host)) {
    if (entries.has(name)) return name;
  }
  const parts = url.pathname.split("/").filter(Boolean);
  for (let n = 1; n <= parts.length; n += 1) {
    const page = [host, ...parts.slice(0, n)].join("/");
    if (entries.has(page)) return page;
  }
  return null;
}

/** Keeps each list in memory, refreshes it every 30 minutes and serves the last good copy on failure. */
export function createListStore({ fetchImpl = fetch, now = Date.now } = {}) {
  const slots = new Map();

  async function refresh(list, slot) {
    try {
      const res = await fetchImpl(list.url, { cache: "no-store", signal: AbortSignal.timeout(LIST_TIMEOUT_MS) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const entries = parseList(await res.text());
      if (entries.size < list.minEntries) throw new Error("list is suspiciously short");
      slot.entries = entries;
      slot.fetchedAt = now();
      slot.nextTry = now() + LIST_TTL_MS;
    } catch {
      slot.nextTry = now() + RETRY_AFTER_FAILURE_MS;
    } finally {
      slot.pending = null;
    }
  }

  return async function load() {
    return Promise.all(
      PUBLIC_LISTS.map(async (list) => {
        let slot = slots.get(list.name);
        if (!slot) {
          slot = { entries: null, fetchedAt: null, nextTry: 0, pending: null };
          slots.set(list.name, slot);
        }
        if (now() >= slot.nextTry && !slot.pending) slot.pending = refresh(list, slot);
        // A stale copy answers at once while the refresh runs.
        if (!slot.entries && slot.pending) await slot.pending;
        return { name: list.name, entries: slot.entries, fetchedAt: slot.fetchedAt };
      }),
    );
  };
}

const loadDefault = createListStore();
const LIST_LABELS = { metamask: "MetaMask", scamsniffer: "Scam Sniffer" };

/**
 * @param {string} rawUrl
 * @param {{ load?: ReturnType<typeof createListStore> }} [options]
 */
export async function publicCheck(rawUrl, options = {}) {
  let url;
  try {
    const text = String(rawUrl || "").trim();
    url = new URL(text.includes("://") ? text : `https://${text}`);
  } catch {
    return { ok: false, detail: "Send a full http or https URL" };
  }
  const host = normalizeHost(url.hostname);
  if ((url.protocol !== "http:" && url.protocol !== "https:") || !host.includes(".")) {
    return { ok: false, detail: "Send a full http or https URL" };
  }

  const lists = await (options.load || loadDefault)();
  const listedBy = lists
    .map((list) => ({ list: list.name, entry: list.entries ? matchList(list.entries, url) : null }))
    .filter((hit) => hit.entry);
  const known = isKnownSite(host);
  const score = phishingProbability(host);
  const highRisk = !known && score >= HIGH_RISK_THRESHOLD;
  // Scam Sniffer's public copy names some popular real sites (bing.com). Only an entry for the known
  // site itself is disputed: a listed page or customer subdomain on it still blocks.
  const disputed = listedBy.length > 0 && listedBy.every((hit) => hit.list !== "metamask" && KNOWN_SITES.has(hit.entry));
  const blocked = listedBy.length > 0 && !disputed;

  let verdict = "UNKNOWN_UNSCANNED";
  const loaded = lists.filter((list) => list.entries).map((list) => LIST_LABELS[list.name]);
  const looked =
    loaded.length === lists.length
      ? "Not on either public list."
      : loaded.length
        ? `Not on the ${loaded.join(" or ")} list.`
        : "No public list was checked.";
  let reason = `${looked} No miner on a home or mobile network has opened this page, so it is not confirmed safe.`;
  if (blocked) {
    verdict = "BLOCKED_PUBLIC_BLOCKLIST";
    reason = `Listed as phishing by ${listedBy.map((hit) => LIST_LABELS[hit.list]).join(" and ")}.`;
  } else if (disputed) {
    verdict = "REVIEW_DISPUTED_LISTING";
    reason = "On the Scam Sniffer list, but this is a popular real site. The listing may be a mistake.";
  } else if (highRisk) {
    verdict = "CAUTION_LOOKALIKE_DOMAIN";
    reason = "Not listed yet, but the name closely resembles listed phishing domains.";
  }

  const missing = lists.filter((list) => !list.entries).map((list) => list.name);
  if (missing.length && !blocked) reason += ` Could not load: ${missing.join(", ")}.`;
  return {
    ok: true,
    host,
    verdict,
    blocked,
    status_class: blocked ? "phishing_risk" : "unknown",
    reason,
    listed_by: listedBy,
    known_site: known,
    domain_model: { score: Number(score.toFixed(6)), high_risk: highRisk, threshold: HIGH_RISK_THRESHOLD },
    lists: lists.map((list) => ({
      name: list.name,
      entries: list.entries ? list.entries.size : 0,
      fetched_at: list.fetchedAt ? new Date(list.fetchedAt).toISOString() : null,
    })),
    execution_mode: "public_lists",
    compared_from_home_network: false,
  };
}
