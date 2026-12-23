/**
 * Phishing-origin score for a host name. Same features and weights as rust/crates/vantage-ml,
 * pinned by rust/crates/vantage-ml/tests/parity.json. A high score is a caution, never a block.
 */
import MODEL from "../../data/origin-model.json" with { type: "json" };

const { buckets, ngrams, intercept, threshold_high_risk: HIGH_RISK_THRESHOLD } = MODEL;
const bytes = Uint8Array.from(atob(MODEL.weights_f32le_base64), (c) => c.charCodeAt(0));
const WEIGHTS = new Float32Array(bytes.buffer);

export { HIGH_RISK_THRESHOLD };

/** Same rules as `normalize` in the trainer. */
export function normalizeHost(raw) {
  let h = String(raw || "").trim().toLowerCase();
  if (h.includes("://")) h = h.slice(h.indexOf("://") + 3);
  h = h.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0];
  if (h.includes("@")) h = h.slice(h.lastIndexOf("@") + 1);
  if (!h.startsWith("[") && h.split(":").length === 2) h = h.split(":", 1)[0];
  h = h.replace(/\.+$/, "");
  return h.startsWith("www.") ? h.slice(4) : h;
}

function fnv1a(data, start, end) {
  let h = 0x811c9dc5;
  for (let i = start; i < end; i += 1) {
    h = Math.imul(h ^ data[i], 0x01000193);
  }
  return h >>> 0;
}

/** Probability, by the model, that a host belongs on a wallet-phishing blocklist. */
export function phishingProbability(rawHost) {
  const host = normalizeHost(rawHost);
  const data = new TextEncoder().encode(`^${host}$`);
  const counts = new Map();
  for (const n of ngrams) {
    for (let i = 0; i + n <= data.length; i += 1) {
      const bucket = fnv1a(data, i, i + n) % buckets;
      counts.set(bucket, (counts.get(bucket) || 0) + 1);
    }
  }
  let norm = 0;
  for (const c of counts.values()) norm += c * c;
  norm = Math.sqrt(norm) || 1;
  let z = intercept;
  for (const [bucket, c] of counts) z += WEIGHTS[bucket] * (c / norm);

  const chars = [...host];
  const freq = new Map();
  for (const c of chars) freq.set(c, (freq.get(c) || 0) + 1);
  let entropy = 0;
  for (const v of freq.values()) entropy -= (v / chars.length) * Math.log2(v / chars.length);
  const count = (needle) => Math.min(host.split(needle).length - 1, 5) / 5;
  const numeric = [
    Math.min(chars.length, 64) / 64,
    chars.length ? chars.filter((c) => c >= "0" && c <= "9").length / chars.length : 0,
    count("-"),
    count("."),
    host.includes("xn--") ? 1 : 0,
    Math.min(entropy / 5, 1),
  ];
  numeric.forEach((v, j) => {
    z += WEIGHTS[buckets + j] * v;
  });
  return 1 / (1 + Math.exp(-z));
}
