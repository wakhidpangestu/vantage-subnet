/**
 * Local mirror of subnet/reward.py (hard gates, /24 Sybil decay, cross-prefix collusion decay,
 * false-positive trust penalty, tier caps, ^2 WEIGHTS_POWER sharpening, fixed-point units,
 * quality-floored reserve burn to UID 0, u16 normalisation).
 * Used only as an offline fallback and for CRv3 copier comparison; live weights come from POST /v1/simulate.
 */

export type SimAsnTier = "residential" | "mobile" | "datacenter";
export type SimStatusClass = "ok" | "waf_blocked";

export interface SimMinerInput {
  uid: number;
  label: string;
  region: string;
  asnTier: SimAsnTier;
  ipPrefixHash: string;
  domHash: string;
  correctness: number;
  geoScore: number;
  discoveryNovelty: number;
  evidenceQuality: number;
  latencyMs: number;
  maxLatencyMs: number;
  evidenceValid: boolean;
  canaryPassed: boolean;
  statusClass: SimStatusClass;
  isSubject?: boolean;
  /** Miner flagged a verified benign or decoy target as malicious. */
  falsePositive?: boolean;
  /** SHA-256 of the validator's own baseline fetch for this target. */
  baselineDomHash?: string;
  /** Returned HTML carries per-request tokens (nonce, Ray-ID, CSRF, ts/nonce/cb query). */
  volatileMarkup?: boolean;
  /** Digest of the miner's unique witness artifact. */
  witnessDigest?: string;
  /** False caps a home or mobile claim at UNVERIFIED_CLAIM_MULTIPLIER. */
  asnVerified?: boolean;
  /** Page hash without per-request markup. Consensus compares it before domHash. */
  structuralDomHash?: string;
}

export interface SimMinerComputed extends SimMinerInput {
  hardGatePassed: boolean;
  hardGateReason: string;
  tierMultiplier: number;
  sybilFactor: number;
  collusionFactor: number;
  consensusScore: number;
  speedScore: number;
  rawScore: number;
  sharpenedScore: number;
  weightUnits: number;
  yumaWeight: number;
  u16Weight: number;
}

export interface SimulatorPreset {
  id: string;
  label: string;
  tag: string;
  summary: string;
  sybilClones: number;
  subjectTier: SimAsnTier;
  subjectCanaryPassed: boolean;
  subjectWafBlocked: boolean;
  subjectLatencyMs: number;
  subjectGeoScore: number;
  compareCopier: boolean;
}

export const TIER_MULTIPLIERS: Record<SimAsnTier, number> = {
  residential: 1.0,
  mobile: 1.0,
  datacenter: 0.25,
};

export const LATENCY_FLOOR_MS = 800.0;
export const DEFAULT_MAX_LATENCY_MS = 12000.0;
export const GEO_GATE_THRESHOLD = 0.7;
const WAF_PARTIAL_SCORE = 0.3;
const UNVERIFIED_CLAIM_MULTIPLIER = 0.5;
const UNCORROBORATED_MINORITY_CONSENSUS = 0.5;
export const WEIGHT_UNITS = 1_000_000;
export const U16_SCALE = 65535;
// Mirrors subnet/reward.py WEIGHTS_POWER and vantage_core::reward::WEIGHTS_POWER.
export const SHARPEN_POWER = 2.0;
// Mirrors QUALITY_EMISSION_TARGET / RESERVE_BURN_UID / FALSE_POSITIVE_TRUST_PENALTY in
// subnet/reward.py and vantage_core::reward.
export const QUALITY_EMISSION_TARGET = 0.6;
export const RESERVE_BURN_UID = 0;
export const FALSE_POSITIVE_TRUST_PENALTY = 0.5;
// Mirrors SKILL_MIN_THREATS / SKILL_MIN_CLEAN / UNPROVEN_SKILL.
export const SKILL_MIN_THREATS = 3;
export const SKILL_MIN_CLEAN = 1;
export const UNPROVEN_SKILL = 0.5;

/** Pay multiplier from graded blind canaries: recall plus specificity minus one, never below zero. */
export function detectionSkill(
  threatsCaught: number,
  threats: number,
  cleanPassed: number,
  clean: number,
): number {
  const recall = threats > 0 ? clamp01(threatsCaught / threats) : 1.0;
  const specificity = clean > 0 ? clamp01(cleanPassed / clean) : 1.0;
  const skill = clamp01(recall + specificity - 1.0);
  return threats < SKILL_MIN_THREATS || clean < SKILL_MIN_CLEAN ? Math.min(UNPROVEN_SKILL, skill) : skill;
}

export const SIMULATOR_PRESETS: SimulatorPreset[] = [
  {
    id: "balanced",
    label: "Balanced Residential Cohort",
    tag: "Baseline",
    summary:
      "Honest residential & mobile miners across APAC-ID, APAC-SG, and LATAM-BR earn >95% of emissions despite 1400ms RTT because the 800ms floor neutralizes datacenter speed.",
    sybilClones: 1,
    subjectTier: "residential",
    subjectCanaryPassed: true,
    subjectWafBlocked: false,
    subjectLatencyMs: 1380,
    subjectGeoScore: 0.96,
    compareCopier: false,
  },
  {
    id: "sybil_slash24",
    label: "/24 Sybil Clone Attack",
    tag: "1/k Decay",
    summary:
      "An operator deploys 4 UIDs behind a single residential /24 subnet. Each clone is multiplied by 1/4 (0.25x), and ^2 sharpening compresses their combined share to 1/4 of one honest node.",
    sybilClones: 4,
    subjectTier: "residential",
    subjectCanaryPassed: true,
    subjectWafBlocked: false,
    subjectLatencyMs: 1220,
    subjectGeoScore: 0.95,
    compareCopier: false,
  },
  {
    id: "canary_slash",
    label: "Canary Trap Spoofer",
    tag: "0.000000 Slash",
    summary:
      "A proxy spoofer claims APAC-SG residential status with 98% correctness, but misses the validator's rotating canary beacon token. Hard Gate slashes score, EMA, and u16 to exact 0.",
    sybilClones: 1,
    subjectTier: "residential",
    subjectCanaryPassed: false,
    subjectWafBlocked: false,
    subjectLatencyMs: 920,
    subjectGeoScore: 0.95,
    compareCopier: true,
  },
  {
    id: "datacenter_cap",
    label: "Datacenter VPS Cap",
    tag: "0.25x Tier",
    summary:
      "Switching the test miner to a 210ms cloud VPS triggers the 0.25x datacenter tier cap. After ^2 sharpening (0.25^2 = 0.0625), residential miners earn ~16x higher per-node weight.",
    sybilClones: 1,
    subjectTier: "datacenter",
    subjectCanaryPassed: true,
    subjectWafBlocked: false,
    subjectLatencyMs: 210,
    subjectGeoScore: 0.9,
    compareCopier: false,
  },
];

function clamp01(val: number): number {
  if (!Number.isFinite(val)) return 0.0;
  return Math.max(0.0, Math.min(1.0, val));
}

export function passesHardGate(obs: SimMinerInput): boolean {
  if (!obs.evidenceValid || !obs.canaryPassed) return false;
  if (obs.statusClass !== "ok" && obs.statusClass !== "waf_blocked") return false;
  if (!Number.isFinite(obs.geoScore) || obs.geoScore < GEO_GATE_THRESHOLD) return false;
  if (
    !Number.isFinite(obs.latencyMs) ||
    !Number.isFinite(obs.maxLatencyMs) ||
    obs.maxLatencyMs <= 0 ||
    obs.latencyMs < 0 ||
    obs.latencyMs > obs.maxLatencyMs
  ) {
    return false;
  }
  return true;
}

function describeHardGate(obs: SimMinerInput, sybilFactor: number, tierMult: number): string {
  if (!obs.evidenceValid) return "Invalid signature / digest";
  if (!obs.canaryPassed) return "Failed rotating canary";
  if (obs.geoScore < GEO_GATE_THRESHOLD) return `geo_score < ${GEO_GATE_THRESHOLD.toFixed(2)}`;
  if (obs.latencyMs > obs.maxLatencyMs || obs.latencyMs < 0) return "Exceeded deadline_ms";
  if (obs.statusClass === "waf_blocked") return "WAF partial (0.30x)";
  if (obs.falsePositive === true) return `False positive (${(1 - FALSE_POSITIVE_TRUST_PENALTY).toFixed(2)}x trust)`;
  if (sybilFactor < 1.0) return `Shared /24 (${sybilFactor.toFixed(2)}x)`;
  if (tierMult < 1.0) return `${tierMult.toFixed(2)}x datacenter cap`;
  return "All 4 gates passed";
}

function computeSpeedScore(
  latencyMs: number,
  floorMs = LATENCY_FLOOR_MS,
  maxLatencyMs = DEFAULT_MAX_LATENCY_MS
): number {
  if (
    !Number.isFinite(latencyMs) ||
    !Number.isFinite(floorMs) ||
    !Number.isFinite(maxLatencyMs) ||
    latencyMs < 0 ||
    floorMs < 0 ||
    maxLatencyMs <= 0
  ) {
    return 0.0;
  }
  if (latencyMs <= floorMs) return 1.0;
  const span = Math.max(1.0, maxLatencyMs - floorMs);
  return clamp01(1.0 - (latencyMs - floorMs) / span);
}

/** Bucket for observations with no verified ip prefix (mirrors subnet/reward.py and vantage-core). */
export const UNVERIFIED_PREFIX_BUCKET = "__unverified_prefix__";

/**
 * 1/k Sybil decay per ip-prefix cluster. A missing or blank ipPrefixHash is never a free pass:
 * every such observation shares the "__unverified_prefix__" bucket and decays by 1/k together,
 * exactly like compute_sybil_factors in subnet/reward.py and the Rust reward module.
 */
export function computeSybilFactors(observations: SimMinerInput[]): Record<number, number> {
  const counts: Record<string, number> = {};
  const prefixByUid: Record<number, string> = {};

  for (const obs of observations) {
    const raw = typeof obs.ipPrefixHash === "string" ? obs.ipPrefixHash.trim() : "";
    const bucket = raw || UNVERIFIED_PREFIX_BUCKET;
    prefixByUid[obs.uid] = bucket;
    counts[bucket] = (counts[bucket] ?? 0) + 1;
  }

  const out: Record<number, number> = {};
  for (const obs of observations) {
    out[obs.uid] = 1.0 / counts[prefixByUid[obs.uid]];
  }
  return out;
}

function nonEmpty(value: string | undefined): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function prefixBucket(obs: SimMinerInput): string {
  const raw = typeof obs.ipPrefixHash === "string" ? obs.ipPrefixHash.trim() : "";
  return raw || UNVERIFIED_PREFIX_BUCKET;
}

/**
 * Cross-prefix mirror / proxy-relay clusters (size >= 2). Same rules and order as
 * compute_collusion_clusters in subnet/reward.py and the Rust reward module.
 */
export function computeCollusionClusters(observations: SimMinerInput[]): number[][] {
  const ordered = observations
    .filter((o) => Number.isInteger(o.uid) && o.uid >= 0 && o.evidenceValid)
    .sort((a, b) => a.uid - b.uid);
  const parent = new Map<number, number>();
  for (const o of ordered) parent.set(o.uid, o.uid);
  const find = (uid: number): number => {
    let cur = uid;
    while (parent.get(cur) !== cur) {
      const p = parent.get(cur) as number;
      const gp = parent.get(p) as number;
      parent.set(cur, gp);
      cur = gp;
    }
    return cur;
  };
  for (let i = 0; i < ordered.length; i += 1) {
    for (let j = i + 1; j < ordered.length; j += 1) {
      const left = ordered[i];
      const right = ordered[j];
      if (left.uid === right.uid || prefixBucket(left) === prefixBucket(right)) continue;
      const lWit = nonEmpty(left.witnessDigest);
      let linked = lWit !== null && lWit === nonEmpty(right.witnessDigest);
      if (!linked && left.statusClass === "ok" && right.statusClass === "ok") {
        const lDom = nonEmpty(left.domHash);
        const rDom = nonEmpty(right.domHash);
        const lBase = nonEmpty(left.baselineDomHash);
        const rBase = nonEmpty(right.baselineDomHash);
        linked =
          lDom !== null &&
          lDom === rDom &&
          left.volatileMarkup === true &&
          right.volatileMarkup === true &&
          lBase !== null &&
          rBase !== null &&
          lBase !== lDom &&
          rBase !== rDom;
      }
      if (linked) {
        const ra = find(left.uid);
        const rb = find(right.uid);
        if (ra !== rb) parent.set(Math.max(ra, rb), Math.min(ra, rb));
      }
    }
  }
  const groups = new Map<number, number[]>();
  for (const o of ordered) {
    const root = find(o.uid);
    const members = groups.get(root) ?? [];
    if (!members.includes(o.uid)) members.push(o.uid);
    groups.set(root, members);
  }
  return Array.from(groups.values())
    .filter((m) => m.length >= 2)
    .map((m) => [...m].sort((a, b) => a - b))
    .sort((a, b) => a[0] - b[0]);
}

/** collusion_factor = 1 / cluster_size (1.0 outside any cluster), applied before ^2 sharpening. */
export function computeCollusionFactors(observations: SimMinerInput[]): Record<number, number> {
  const out: Record<number, number> = {};
  for (const o of observations) out[o.uid] = 1.0;
  for (const members of computeCollusionClusters(observations)) {
    for (const uid of members) out[uid] = 1.0 / members.length;
  }
  return out;
}

/** v * v is the exact rounding Python and Rust give for v ** 2; Math.pow may be one bit off. */
function sharpen(value: number, power = SHARPEN_POWER): number {
  return power === 2 ? value * value : Math.pow(value, power);
}

/** Fixed-point core of normalize_weights (Python normalize_weight_units, Rust parity). */
export function normalizeWeightUnits(
  scores: Record<number, number>,
  sharpenPower = SHARPEN_POWER
): Record<number, number> {
  const uids = Object.keys(scores)
    .map(Number)
    .sort((a, b) => a - b);
  const sharpened: Record<number, number> = {};
  for (const uid of uids) {
    const v = scores[uid];
    const out = Number.isFinite(v) && v > 0 ? sharpen(v, sharpenPower) : 0.0;
    sharpened[uid] = Number.isFinite(out) ? out : 0.0;
  }
  let total = 0;
  for (const uid of uids) total += sharpened[uid];
  const units: Record<number, number> = {};
  if (total <= 0.0 || !Number.isFinite(total)) {
    for (const uid of uids) units[uid] = 0;
    return units;
  }
  let sum = 0;
  for (const uid of uids) {
    units[uid] = Math.trunc((sharpened[uid] / total) * WEIGHT_UNITS);
    sum += units[uid];
  }
  const remainder = WEIGHT_UNITS - sum;
  if (remainder !== 0) {
    const maxVal = Math.max(...uids.map((u) => sharpened[u]));
    const top = uids.filter((u) => sharpened[u] === maxVal);
    const step = remainder > 0 ? 1 : -1;
    for (let idx = 0; idx < Math.abs(remainder); idx += 1) {
      units[top[idx % top.length]] += step;
    }
  }
  return units;
}

/** Miner-pool share in fixed-point units (Python miner_share_units). */
export function minerShareUnits(
  topScore: number,
  target = QUALITY_EMISSION_TARGET,
  anyHardGatePass = true
): number {
  if (!Number.isFinite(target) || target <= 0) throw new Error("target must be finite and > 0.0");
  if (!anyHardGatePass) return 0;
  const top = clamp01(topScore);
  if (top >= target) return WEIGHT_UNITS;
  return Math.max(0, Math.min(WEIGHT_UNITS, Math.trunc((top / target) * WEIGHT_UNITS)));
}

export interface ReserveBurnOutcome {
  units: Record<number, number>;
  weights: Record<number, number>;
  reserveBurnShare: number;
  minerShare: number;
  topMinerScore: number;
  burnUid: number | null;
  triggered: boolean;
}

/** Quality-floored reserve burn (Python apply_reserve_burn, Rust apply_reserve_burn). */
export function applyReserveBurn(
  emaScores: Record<number, number>,
  opts: { burnUid?: number | null; target?: number; anyHardGatePass?: boolean } = {}
): ReserveBurnOutcome {
  const burnUid = opts.burnUid === undefined ? RESERVE_BURN_UID : opts.burnUid;
  const target = opts.target ?? QUALITY_EMISSION_TARGET;
  const anyPass = opts.anyHardGatePass ?? true;
  const toWeights = (units: Record<number, number>) => {
    const w: Record<number, number> = {};
    for (const [k, v] of Object.entries(units)) w[Number(k)] = v / WEIGHT_UNITS;
    return w;
  };
  const topOf = (m: Record<number, number>) =>
    Object.values(m).reduce((acc, v) => Math.max(acc, clamp01(v)), 0.0);
  if (burnUid === null || !(burnUid in emaScores)) {
    const units = normalizeWeightUnits(emaScores);
    return {
      units,
      weights: toWeights(units),
      reserveBurnShare: 0.0,
      minerShare: Object.values(units).some((c) => c > 0) ? 1.0 : 0.0,
      topMinerScore: topOf(emaScores),
      burnUid: null,
      triggered: false,
    };
  }
  const minerScores: Record<number, number> = {};
  for (const [k, v] of Object.entries(emaScores)) {
    if (Number(k) !== burnUid) minerScores[Number(k)] = v;
  }
  const top = topOf(minerScores);
  const base = normalizeWeightUnits(minerScores);
  const share = Object.values(base).some((c) => c > 0) ? minerShareUnits(top, target, anyPass) : 0;
  const units: Record<number, number> = {};
  let sum = 0;
  for (const [k, c] of Object.entries(base)) {
    units[Number(k)] = Math.floor((c * share) / WEIGHT_UNITS);
    sum += units[Number(k)];
  }
  const order = Object.keys(base)
    .map(Number)
    .filter((u) => base[u] > 0)
    .sort((a, b) => base[b] - base[a] || a - b);
  for (let idx = 0; idx < share - sum; idx += 1) units[order[idx % order.length]] += 1;
  const burnUnits = WEIGHT_UNITS - share;
  units[burnUid] = burnUnits;
  return {
    units,
    weights: toWeights(units),
    reserveBurnShare: burnUnits / WEIGHT_UNITS,
    minerShare: share / WEIGHT_UNITS,
    topMinerScore: Number(top.toFixed(6)),
    burnUid,
    triggered: burnUnits > 0,
  };
}

function consensusDom(obs: SimMinerInput): string {
  return obs.structuralDomHash || obs.domHash;
}

export function computeConsensusScores(observations: SimMinerInput[]): Record<number, number> {
  const prefixDoms = new Map<string, Set<string>>();
  for (const obs of observations) {
    if (!passesHardGate(obs) || obs.statusClass !== "ok" || !consensusDom(obs)) continue;
    const regKey = obs.region.trim() || "__global__";
    const prefKey = obs.ipPrefixHash || "__unverified__";
    const composite = `${regKey}::${prefKey}`;
    const set = prefixDoms.get(composite) ?? new Set<string>();
    set.add(consensusDom(obs));
    prefixDoms.set(composite, set);
  }

  const regionPrefixes = new Map<string, Set<string>>();
  const domPrefixes = new Map<string, Set<string>>();
  const conflicted = new Set<string>();

  for (const [composite, domSet] of prefixDoms.entries()) {
    const [regKey, prefKey] = composite.split("::");
    if (domSet.size > 1) {
      conflicted.add(composite);
      continue;
    }
    const [onlyDom] = Array.from(domSet);
    const rSet = regionPrefixes.get(regKey) ?? new Set<string>();
    rSet.add(prefKey);
    regionPrefixes.set(regKey, rSet);

    const dKey = `${regKey}::${onlyDom}`;
    const dSet = domPrefixes.get(dKey) ?? new Set<string>();
    dSet.add(prefKey);
    domPrefixes.set(dKey, dSet);
  }

  const scores: Record<number, number> = {};
  for (const obs of observations) {
    if (!passesHardGate(obs)) {
      scores[obs.uid] = 0.0;
      continue;
    }
    if (obs.statusClass === "waf_blocked" || !consensusDom(obs)) {
      scores[obs.uid] = 1.0;
      continue;
    }
    const regKey = obs.region.trim() || "__global__";
    const prefKey = obs.ipPrefixHash || "__unverified__";
    if (conflicted.has(`${regKey}::${prefKey}`)) {
      scores[obs.uid] = 0.0;
      continue;
    }
    const totalPrefixes = regionPrefixes.get(regKey)?.size ?? 0;
    if (totalPrefixes === 0) {
      scores[obs.uid] = 0.0;
    } else if (totalPrefixes === 1) {
      scores[obs.uid] = UNCORROBORATED_MINORITY_CONSENSUS;
    } else {
      const agreed = domPrefixes.get(`${regKey}::${consensusDom(obs)}`)?.size ?? 0;
      scores[obs.uid] = clamp01(agreed / totalPrefixes);
    }
  }
  return scores;
}

export function normaliseU16Vector(weights: number[], scale = U16_SCALE): number[] {
  const cleaned = weights.map((w) => Math.max(0.0, Number.isFinite(w) ? w : 0.0));
  const total = cleaned.reduce((acc, w) => acc + w, 0);
  if (total <= 0.0) {
    return cleaned.map(() => 0);
  }
  const raw = cleaned.map((w) => (w / total) * scale);
  let eligible = raw
    .map((val, idx) => ({ val, idx }))
    .filter((item) => item.val >= 0.5)
    .map((item) => item.idx);

  if (eligible.length === 0) {
    let maxIdx = 0;
    for (let i = 1; i < raw.length; i += 1) {
      if (raw[i] > raw[maxIdx]) maxIdx = i;
    }
    eligible = [maxIdx];
  }

  const eligibleSet = new Set(eligible);
  const eff = cleaned.map((w, i) => (eligibleSet.has(i) ? w : 0.0));
  const effTotal = eff.reduce((acc, w) => acc + w, 0);
  if (effTotal <= 0.0) {
    return cleaned.map(() => 0);
  }

  const effRaw = eff.map((w) => (w / effTotal) * scale);
  const floors = effRaw.map((val, i) => (eligibleSet.has(i) ? Math.trunc(val) : 0));
  const remainder = scale - floors.reduce((acc, v) => acc + v, 0);

  const order = [...eligible].sort((a, b) => {
    const fracDiff = effRaw[b] - floors[b] - (effRaw[a] - floors[a]);
    if (fracDiff !== 0) return fracDiff;
    return effRaw[b] - effRaw[a];
  });

  for (let k = 0; k < Math.max(0, remainder); k += 1) {
    const targetIdx = order[k % order.length];
    floors[targetIdx] += 1;
  }

  return floors.map((v) => Math.min(scale, Math.max(0, v)));
}

/** Network multiplier (Python effective_tier_multiplier). */
export function tierMultiplier(obs: SimMinerInput): number {
  const base = TIER_MULTIPLIERS[obs.asnTier] ?? 0.0;
  return obs.asnVerified === false ? Math.min(base, UNVERIFIED_CLAIM_MULTIPLIER) : base;
}

/** Round score of one answer (Python score_response). */
export function scoreResponse(obs: SimMinerInput, consensus: number, sybilFactor: number): number {
  const tierMult = tierMultiplier(obs);
  if (!passesHardGate(obs) || tierMult <= 0.0) return 0.0;
  const sf = clamp01(sybilFactor);
  if (obs.statusClass === "waf_blocked") {
    return Number(clamp01(WAF_PARTIAL_SCORE * tierMult * sf).toFixed(6));
  }
  const cDetect = obs.falsePositive === true ? 0.0 : clamp01(obs.correctness);
  const nComp = clamp01(0.6 * clamp01(consensus) + 0.4 * clamp01(obs.discoveryNovelty));
  const speed = computeSpeedScore(obs.latencyMs, LATENCY_FLOOR_MS, obs.maxLatencyMs);
  const weighted =
    0.35 * cDetect +
    0.25 * clamp01(obs.geoScore) +
    0.2 * nComp +
    0.1 * clamp01(obs.evidenceQuality) +
    0.1 * speed;
  const fpFactor = obs.falsePositive === true ? 1.0 - FALSE_POSITIVE_TRUST_PENALTY : 1.0;
  return Number(clamp01(weighted * tierMult * sf * fpFactor).toFixed(6));
}

export function computeCohortMirror(cohort: SimMinerInput[]): SimMinerComputed[] {
  const sybilFactors = computeSybilFactors(cohort);
  const collusionFactors = computeCollusionFactors(cohort);
  const consensusScores = computeConsensusScores(cohort);

  const rawByUid: Record<number, number> = {};
  const sharpenedByUid: Record<number, number> = {};
  const speedByUid: Record<number, number> = {};

  for (const m of cohort) {
    speedByUid[m.uid] = computeSpeedScore(m.latencyMs, LATENCY_FLOOR_MS, m.maxLatencyMs);
    const raw = scoreResponse(
      m,
      consensusScores[m.uid] ?? 0.5,
      (sybilFactors[m.uid] ?? 1.0) * (collusionFactors[m.uid] ?? 1.0)
    );
    rawByUid[m.uid] = raw;
    sharpenedByUid[m.uid] = sharpen(raw);
  }

  const totalSharpened = Object.values(sharpenedByUid).reduce((acc, v) => acc + v, 0);
  const unitsByUid: Record<number, number> = {};

  if (totalSharpened <= 0.0 || !Number.isFinite(totalSharpened)) {
    for (const m of cohort) {
      unitsByUid[m.uid] = 0;
    }
  } else {
    let sumUnits = 0;
    for (const m of cohort) {
      const u = Math.trunc((sharpenedByUid[m.uid] / totalSharpened) * WEIGHT_UNITS);
      unitsByUid[m.uid] = u;
      sumUnits += u;
    }
    const remainder = WEIGHT_UNITS - sumUnits;
    if (remainder !== 0) {
      const maxVal = Math.max(...Object.values(sharpenedByUid));
      const topUids = cohort
        .map((m) => m.uid)
        .filter((uid) => sharpenedByUid[uid] === maxVal)
        .sort((a, b) => a - b);
      const step = remainder > 0 ? 1 : -1;
      for (let idx = 0; idx < Math.abs(remainder); idx += 1) {
        const targetUid = topUids[idx % topUids.length];
        unitsByUid[targetUid] += step;
      }
    }
  }

  const weightsOrdered = cohort.map((m) => (unitsByUid[m.uid] ?? 0) / WEIGHT_UNITS);
  const u16Ordered = normaliseU16Vector(weightsOrdered, U16_SCALE);

  return cohort.map((m, idx) => {
    const tm = TIER_MULTIPLIERS[m.asnTier] ?? 0.0;
    const sf = sybilFactors[m.uid] ?? 1.0;
    return {
      ...m,
      hardGatePassed: passesHardGate(m),
      hardGateReason: describeHardGate(m, sf, tm),
      tierMultiplier: tm,
      sybilFactor: sf,
      collusionFactor: collusionFactors[m.uid] ?? 1.0,
      consensusScore: consensusScores[m.uid] ?? 0.0,
      speedScore: speedByUid[m.uid] ?? 0.0,
      rawScore: rawByUid[m.uid] ?? 0.0,
      sharpenedScore: sharpenedByUid[m.uid] ?? 0.0,
      weightUnits: unitsByUid[m.uid] ?? 0,
      yumaWeight: weightsOrdered[idx] ?? 0.0,
      u16Weight: u16Ordered[idx] ?? 0,
    };
  });
}

export function buildScenarioCohort(params: {
  sybilClones: number;
  subjectTier: SimAsnTier;
  subjectCanaryPassed: boolean;
  subjectWafBlocked: boolean;
  subjectLatencyMs: number;
  subjectGeoScore: number;
}): SimMinerInput[] {
  const baseMiners: SimMinerInput[] = [
    {
      uid: 1,
      label: "apac_id_telkom_res",
      region: "APAC-ID",
      asnTier: "residential",
      ipPrefixHash: "pref_apac_id_1",
      domHash: "dom_cloaked_id",
      correctness: 0.96,
      geoScore: 0.96,
      discoveryNovelty: 0.85,
      evidenceQuality: 1.0,
      latencyMs: 1340,
      maxLatencyMs: DEFAULT_MAX_LATENCY_MS,
      evidenceValid: true,
      canaryPassed: true,
      statusClass: "ok",
    },
    {
      uid: 2,
      label: "apac_id_indosat_mob",
      region: "APAC-ID",
      asnTier: "mobile",
      ipPrefixHash: "pref_apac_id_2",
      domHash: "dom_cloaked_id",
      correctness: 0.95,
      geoScore: 0.94,
      discoveryNovelty: 0.8,
      evidenceQuality: 1.0,
      latencyMs: 1520,
      maxLatencyMs: DEFAULT_MAX_LATENCY_MS,
      evidenceValid: true,
      canaryPassed: true,
      statusClass: "ok",
    },
    {
      uid: 3,
      label: "latam_br_claro_res",
      region: "LATAM-BR",
      asnTier: "residential",
      ipPrefixHash: "pref_latam_br_3",
      domHash: "dom_cloaked_br",
      correctness: 0.95,
      geoScore: 0.93,
      discoveryNovelty: 0.78,
      evidenceQuality: 1.0,
      latencyMs: 1610,
      maxLatencyMs: DEFAULT_MAX_LATENCY_MS,
      evidenceValid: true,
      canaryPassed: true,
      statusClass: "ok",
    },
    {
      uid: 4,
      label: "eu_de_hetzner_dc",
      region: "EU-DE",
      asnTier: "datacenter",
      ipPrefixHash: "pref_eu_hetzner_4",
      domHash: "dom_decoy_eu",
      correctness: 0.94,
      geoScore: 0.85,
      discoveryNovelty: 0.55,
      evidenceQuality: 1.0,
      latencyMs: 220,
      maxLatencyMs: DEFAULT_MAX_LATENCY_MS,
      evidenceValid: true,
      canaryPassed: true,
      statusClass: "ok",
    },
  ];

  const cloneCount = Math.max(1, Math.min(5, Math.round(params.sybilClones)));
  for (let idx = 0; idx < cloneCount; idx += 1) {
    const uid = 5 + idx;
    baseMiners.push({
      uid,
      label:
        cloneCount === 1
          ? "test_subject_sg"
          : `sybil_sg_clone_${idx + 1}`,
      region: "APAC-SG",
      asnTier: params.subjectTier,
      ipPrefixHash: "pref_sybil_sg_shared",
      domHash: "dom_cloaked_sg",
      correctness: 0.97,
      geoScore: params.subjectGeoScore,
      discoveryNovelty: 0.82,
      evidenceQuality: 1.0,
      latencyMs: params.subjectLatencyMs + idx * 12,
      maxLatencyMs: DEFAULT_MAX_LATENCY_MS,
      evidenceValid: true,
      canaryPassed: params.subjectCanaryPassed,
      statusClass: params.subjectWafBlocked ? "waf_blocked" : "ok",
      isSubject: true,
    });
  }

  return baseMiners;
}

