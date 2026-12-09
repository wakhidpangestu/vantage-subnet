import { getGatewayUrl } from "./vantage-data";

export interface LiveSimulation {
  engine: string | null;
  /** uid to normalised weight (sums to about 1). */
  weights: Record<number, number>;
  /** uid to subtensor u16 weight, when the gateway returns one. */
  u16: Record<number, number>;
  /** uid to live sybil_factor from /v1/simulate. */
  sybilFactors: Record<number, number>;
  /** uid to live hard_gate_passed from /v1/simulate. */
  hardGatePassed: Record<number, boolean>;
  u16Sum: number | null;
}

const WEIGHT_KEYS = ["normalized_weight", "normalizedWeight", "weight", "yuma_weight", "yumaWeight"] as const;

function finite(value: unknown): number | null {
  const n = typeof value === "string" && value.trim() === "" ? NaN : Number(value);
  return Number.isFinite(n) ? n : null;
}

function readItemWeight(item: Record<string, unknown>): number | null {
  for (const key of WEIGHT_KEYS) {
    const n = finite(item[key]);
    if (n !== null) return n;
  }
  return null;
}

/** Reads uid -> weight from a record ({"5": 0.2}), an array of numbers (ordered by `orderedUids`) or an array of objects. */
function ingestWeights(source: unknown, orderedUids: number[]): Record<number, number> {
  const out: Record<number, number> = {};
  if (Array.isArray(source)) {
    source.forEach((item, idx) => {
      if (item && typeof item === "object") {
        const rec = item as Record<string, unknown>;
        const uid = finite(rec.uid);
        const w = readItemWeight(rec);
        if (uid !== null && w !== null) out[uid] = w;
      } else {
        const w = finite(item);
        const uid = orderedUids[idx];
        if (w !== null && uid !== undefined) out[uid] = w;
      }
    });
  } else if (source && typeof source === "object") {
    for (const [key, value] of Object.entries(source as Record<string, unknown>)) {
      const uid = finite(key);
      const w =
        value && typeof value === "object" ? readItemWeight(value as Record<string, unknown>) : finite(value);
      if (uid !== null && w !== null) out[uid] = w;
    }
  }
  return out;
}

/**
 * Parses a /v1/simulate response from either gateway.
 * Both the Rust (vantage-rs) and Python gateways answer with `normalized_weights` (record) plus
 * `miners[].normalized_weight`; older builds used `weights` / `weight` / `yuma_weight`. All are accepted so a
 * live 200 response is never silently discarded (audit F-03).
 */
export function parseSimulateResponse(data: unknown, orderedUids: number[]): LiveSimulation | null {
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;

  let weights: Record<number, number> = {};
  for (const source of [rec.normalized_weights, rec.miners, rec.weights]) {
    weights = ingestWeights(source, orderedUids);
    if (Object.keys(weights).length > 0) break;
  }
  if (Object.keys(weights).length === 0) return null;

  const u16: Record<number, number> = {};
  if (rec.u16_weights && typeof rec.u16_weights === "object") {
    for (const [key, value] of Object.entries(rec.u16_weights as Record<string, unknown>)) {
      const uid = finite(key);
      const n = finite(value);
      if (uid !== null && n !== null) u16[uid] = n;
    }
  }
  const sybilFactors: Record<number, number> = {};
  if (rec.sybil_factors && typeof rec.sybil_factors === "object") {
    for (const [key, value] of Object.entries(rec.sybil_factors as Record<string, unknown>)) {
      const uid = finite(key);
      const n = finite(value);
      if (uid !== null && n !== null) sybilFactors[uid] = n;
    }
  }
  const hardGatePassed: Record<number, boolean> = {};
  if (Array.isArray(rec.miners)) {
    for (const item of rec.miners) {
      if (item && typeof item === "object") {
        const m = item as Record<string, unknown>;
        const uid = finite(m.uid);
        const n = finite(m.u16_weight ?? m.u16Weight);
        if (uid !== null && n !== null && u16[uid] === undefined) u16[uid] = n;
        const sf = finite(m.sybil_factor ?? m.sybilFactor);
        if (uid !== null && sf !== null && sybilFactors[uid] === undefined) sybilFactors[uid] = sf;
        const hg = m.hard_gate_passed ?? m.hardGatePassed;
        if (uid !== null && typeof hg === "boolean") hardGatePassed[uid] = hg;
      }
    }
  }

  const engine = typeof rec.engine === "string" && rec.engine.trim() ? rec.engine.trim() : null;
  return { engine, weights, u16, sybilFactors, hardGatePassed, u16Sum: finite(rec.u16_sum) };
}

export async function postSimulate(
  body: Record<string, unknown>,
  orderedUids: number[],
  signal: AbortSignal,
): Promise<LiveSimulation | null> {
  const res = await fetch(getGatewayUrl("/v1/simulate"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok) return null;
  const raw = (await res.json()) as Record<string, unknown>;
  if (raw?.gateway_reachable === false || raw?.execution_mode === "offline_replay") {
    return null;
  }
  return parseSimulateResponse(raw, orderedUids);
}
