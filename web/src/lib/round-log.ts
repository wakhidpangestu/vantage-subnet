/**
 * Recompute a validator's weights from one public round log, in the reader's own browser.
 * Mirrors settle_round and recompute_weights in subnet/round_log.py and apply_pool in
 * subnet/early_warning.py. tests/fixtures/public_round_logs.json holds logs written by the Python
 * validator that both sides must reproduce exactly.
 */

import {
  UNPROVEN_SKILL,
  WEIGHT_UNITS,
  applyReserveBurn,
  computeCollusionFactors,
  computeConsensusScores,
  computeSybilFactors,
  passesHardGate,
  scoreResponse,
  type SimMinerInput,
} from "./yuma-mirror.ts";

const SCHEMA_V1 = "vantage-round-log/1";
const SUPPORTED_SCHEMAS = [SCHEMA_V1, "vantage-round-log/2", "vantage-round-log/3"];
// Mirrors POOL_UNITS and FULL_POOL_HITS * HIT_UNITS.
const POOL_UNITS = 300_000n;
const FULL_POOL_CREDIT = 100n * 3_000_000n;

type UidMap = Record<string, number>;

export interface PublicRoundLog {
  schema: string;
  epoch: number;
  params: { ema_alpha: number; reserve_burn_uid: number | null; quality_emission_target: number };
  active_uids: number[] | null;
  previous_ema: UidMap;
  raw_overrides: UidMap;
  skill?: UidMap | null;
  observations: Record<string, unknown>[];
  weights: UidMap;
  early_warning: { credit: UidMap } | null;
  submission: { status?: string; extrinsic?: string | null } | null;
}

function clamp01(value: number): number {
  return Number.isFinite(value) ? Math.max(0, Math.min(1, value)) : 0;
}

function toObservation(row: Record<string, unknown>): SimMinerInput {
  const text = (key: string) => (typeof row[key] === "string" ? (row[key] as string) : "");
  return {
    uid: Number(row.uid),
    label: `UID ${row.uid}`,
    region: text("region"),
    asnTier: text("asn_tier") as SimMinerInput["asnTier"],
    asnVerified: row.asn_verified === true,
    ipPrefixHash: text("ip_prefix_hash"),
    domHash: text("dom_hash"),
    structuralDomHash: text("structural_dom_hash"),
    baselineDomHash: text("baseline_dom_hash"),
    witnessDigest: text("witness_digest"),
    volatileMarkup: row.volatile_markup === true,
    correctness: Number(row.correctness),
    geoScore: Number(row.geo_score),
    discoveryNovelty: Number(row.discovery_novelty),
    evidenceQuality: Number(row.evidence_quality),
    latencyMs: Number(row.latency_ms),
    maxLatencyMs: Number(row.max_latency_ms),
    evidenceValid: row.evidence_valid === true,
    canaryPassed: row.canary_passed === true,
    falsePositive: row.false_positive === true,
    statusClass: text("status_class") as SimMinerInput["statusClass"],
  };
}

function applyPool(units: UidMap, credit: UidMap, burnUid: number | null): UidMap {
  const out = { ...units };
  const miners = Object.keys(units).filter((uid) => Number(uid) !== burnUid && units[uid] > 0);
  const payable = miners.filter((uid) => (credit[uid] ?? 0) > 0).sort((a, b) => Number(a) - Number(b));
  const earned = payable.reduce((sum, uid) => sum + BigInt(credit[uid]), 0n);
  if (earned <= 0n) return out;
  const paidShare = earned < FULL_POOL_CREDIT ? earned : FULL_POOL_CREDIT;
  let pool = 0n;
  for (const uid of miners) {
    const held = (BigInt(units[uid]) * POOL_UNITS * paidShare) / (FULL_POOL_CREDIT * BigInt(WEIGHT_UNITS));
    out[uid] -= Number(held);
    pool += held;
  }
  let paid = 0n;
  let largest = payable[0];
  for (const uid of payable) {
    const share = (pool * BigInt(credit[uid])) / earned;
    out[uid] += Number(share);
    paid += share;
    if (credit[uid] > credit[largest]) largest = uid;
  }
  out[largest] += Number(pool - paid);
  return out;
}

/** The rule behind version 1 logs: always take the full pool, burn the part nobody earned. */
function applyPoolV1(units: UidMap, credit: UidMap, burnUid: number): UidMap {
  const out = { ...units };
  const miners = Object.keys(units).filter((uid) => Number(uid) !== burnUid && units[uid] > 0);
  let pool = 0n;
  for (const uid of miners) {
    const held = (BigInt(units[uid]) * POOL_UNITS) / BigInt(WEIGHT_UNITS);
    out[uid] -= Number(held);
    pool += held;
  }
  const payable = miners.filter((uid) => (credit[uid] ?? 0) > 0);
  const earned = payable.reduce((sum, uid) => sum + BigInt(credit[uid]), 0n);
  const scale = earned > FULL_POOL_CREDIT ? earned : FULL_POOL_CREDIT;
  let paid = 0n;
  for (const uid of payable) {
    const share = (pool * BigInt(credit[uid])) / scale;
    out[uid] += Number(share);
    paid += share;
  }
  out[burnUid] += Number(pool - paid);
  return out;
}

/** Weights that follow from the observations in the log. */
export function recomputeWeights(log: PublicRoundLog): UidMap {
  if (!SUPPORTED_SCHEMAS.includes(log.schema)) throw new Error(`Unsupported round log: ${log.schema}`);
  const observations = log.observations.map(toObservation);
  const alpha = log.params.ema_alpha;
  const burnUid = log.params.reserve_burn_uid;
  const previous = log.previous_ema;
  const started = Object.keys(previous).length > 0;
  const blend = (uid: number, raw: number) => {
    const prior = uid in previous ? clamp01(previous[uid]) : started ? 0 : raw;
    return clamp01(alpha * raw + (1.0 - alpha) * prior);
  };

  const sybil = computeSybilFactors(observations);
  const collusion = computeCollusionFactors(observations);
  const consensus = computeConsensusScores(observations);
  const scores: Record<number, number> = {};
  for (const obs of observations) {
    if (!obs.canaryPassed) {
      scores[obs.uid] = 0;
      continue;
    }
    const override = log.raw_overrides[obs.uid];
    const raw =
      override === undefined
        ? scoreResponse(obs, consensus[obs.uid], sybil[obs.uid] * (collusion[obs.uid] ?? 1.0))
        : clamp01(override);
    scores[obs.uid] = blend(obs.uid, raw);
  }

  const eligible: Record<number, number> = {};
  for (const obs of observations) if (obs.uid >= 0) eligible[obs.uid] = scores[obs.uid];
  // A miner that did not answer earns nothing this round.
  for (const uid of log.active_uids ?? []) eligible[uid] ??= 0;
  if (log.skill) {
    for (const uid of Object.keys(eligible)) eligible[Number(uid)] *= log.skill[uid] ?? UNPROVEN_SKILL;
  }

  const burn = applyReserveBurn(eligible, {
    burnUid,
    target: log.params.quality_emission_target,
    anyHardGatePass: observations.some((o) => o.uid >= 0 && o.uid !== burnUid && passesHardGate(o)),
  });
  let units: UidMap = burn.units;
  if (log.early_warning) {
    const { credit } = log.early_warning;
    units =
      log.schema === SCHEMA_V1 && burn.burnUid !== null
        ? applyPoolV1(units, credit, burn.burnUid)
        : applyPool(units, credit, burn.burnUid);
  }
  return Object.fromEntries(Object.entries(units).map(([uid, n]) => [uid, n / WEIGHT_UNITS]));
}

/** True when every published weight is exactly the recomputed one. */
export function weightsMatch(published: UidMap, recomputed: UidMap): boolean {
  const uids = new Set([...Object.keys(published), ...Object.keys(recomputed)]);
  return [...uids].every((uid) => published[uid] === recomputed[uid]);
}
