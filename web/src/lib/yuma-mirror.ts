/**
 * Local mirror of subnet/reward.py (hard gates, /24 Sybil decay, tier caps, ^1.5 sharpening, u16 normalisation).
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
}

export interface SimMinerComputed extends SimMinerInput {
  hardGatePassed: boolean;
  hardGateReason: string;
  tierMultiplier: number;
  sybilFactor: number;
  consensusScore: number;
  speedScore: number;
  rawScore: number;
  sharpenedScore: number;
  weightUnits: number;
  yumaWeight: number;
  u16Weight: number;
  copierStaleWeight: number;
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
const UNCORROBORATED_MINORITY_CONSENSUS = 0.5;
export const WEIGHT_UNITS = 1_000_000;
export const U16_SCALE = 65535;
export const SHARPEN_POWER = 1.5;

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
      "An operator deploys 4 UIDs behind a single residential /24 subnet. Each clone is multiplied by 1/4 (0.25x), and ^1.5 sharpening compresses their combined share below one honest node.",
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
      "Switching the test miner to a 210ms cloud VPS triggers the 0.25x datacenter tier cap. After ^1.5 sharpening (0.25^1.5 = 0.125), residential miners earn ~8x higher per-node weight.",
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

function passesHardGate(obs: SimMinerInput): boolean {
  if (!obs.evidenceValid || !obs.canaryPassed) return false;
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

function computeSybilFactors(observations: SimMinerInput[]): Record<number, number> {
  const counts: Record<string, number> = {};
  const prefixByUid: Record<number, string | null> = {};

  for (const obs of observations) {
    if (obs.ipPrefixHash && obs.domHash) {
      prefixByUid[obs.uid] = obs.ipPrefixHash;
      counts[obs.ipPrefixHash] = (counts[obs.ipPrefixHash] ?? 0) + 1;
    } else {
      prefixByUid[obs.uid] = null;
    }
  }

  const out: Record<number, number> = {};
  for (const obs of observations) {
    const pref = prefixByUid[obs.uid];
    out[obs.uid] = pref ? 1.0 / counts[pref] : 1.0;
  }
  return out;
}

function computeConsensusScores(observations: SimMinerInput[]): Record<number, number> {
  const prefixDoms = new Map<string, Set<string>>();
  for (const obs of observations) {
    if (!passesHardGate(obs) || obs.statusClass !== "ok" || !obs.domHash) continue;
    const regKey = obs.region.trim() || "__global__";
    const prefKey = obs.ipPrefixHash || `uid:${obs.uid}`;
    const composite = `${regKey}::${prefKey}`;
    const set = prefixDoms.get(composite) ?? new Set<string>();
    set.add(obs.domHash);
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
    if (obs.statusClass === "waf_blocked" || !obs.domHash) {
      scores[obs.uid] = 1.0;
      continue;
    }
    const regKey = obs.region.trim() || "__global__";
    const prefKey = obs.ipPrefixHash || `uid:${obs.uid}`;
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
      const agreed = domPrefixes.get(`${regKey}::${obs.domHash}`)?.size ?? 0;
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

export function computeCohortMirror(cohort: SimMinerInput[]): SimMinerComputed[] {
  const sybilFactors = computeSybilFactors(cohort);
  const consensusScores = computeConsensusScores(cohort);

  const rawByUid: Record<number, number> = {};
  const sharpenedByUid: Record<number, number> = {};
  const speedByUid: Record<number, number> = {};

  for (const m of cohort) {
    const sf = clamp01(sybilFactors[m.uid] ?? 1.0);
    const tierMult = TIER_MULTIPLIERS[m.asnTier] ?? 0.0;
    const speed = computeSpeedScore(m.latencyMs, LATENCY_FLOOR_MS, m.maxLatencyMs);
    speedByUid[m.uid] = speed;

    if (!passesHardGate(m) || tierMult <= 0.0) {
      rawByUid[m.uid] = 0.0;
      sharpenedByUid[m.uid] = 0.0;
      continue;
    }

    if (m.statusClass === "waf_blocked") {
      const wafScore = Number(clamp01(WAF_PARTIAL_SCORE * tierMult * sf).toFixed(6));
      rawByUid[m.uid] = wafScore;
      sharpenedByUid[m.uid] = wafScore > 0 ? Math.pow(wafScore, SHARPEN_POWER) : 0.0;
      continue;
    }

    const cDetect = clamp01(m.correctness);
    const sGeo = clamp01(m.geoScore);
    const cCons = clamp01(consensusScores[m.uid] ?? 0.5);
    const nComp = clamp01(0.6 * cCons + 0.4 * clamp01(m.discoveryNovelty));
    const qEvid = clamp01(m.evidenceQuality);

    const weighted =
      0.35 * cDetect + 0.25 * sGeo + 0.2 * nComp + 0.1 * qEvid + 0.1 * speed;
    const raw = Number(clamp01(weighted * tierMult * sf).toFixed(6));
    rawByUid[m.uid] = raw;
    sharpenedByUid[m.uid] = raw > 0 ? Math.pow(raw, SHARPEN_POWER) : 0.0;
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

  // Stale epoch t-1 weight copier vector (assumes subject passed canary & no WAF block in t-1)
  const staleCohort = cohort.map((m) =>
    m.isSubject
      ? {
          ...m,
          canaryPassed: true,
          statusClass: "ok" as SimStatusClass,
          geoScore: Math.max(0.92, m.geoScore),
          latencyMs: Math.min(1400, m.latencyMs),
        }
      : m
  );
  const staleSybil = computeSybilFactors(staleCohort);
  const staleRaw = staleCohort.map((m) => {
    const tm = TIER_MULTIPLIERS[m.asnTier] ?? 0;
    const sf = staleSybil[m.uid] ?? 1;
    const sp = computeSpeedScore(m.latencyMs, LATENCY_FLOOR_MS, m.maxLatencyMs);
    const val = (0.35 * m.correctness + 0.25 * m.geoScore + 0.2 * 0.72 + 0.1 + 0.1 * sp) * tm * sf;
    return val > 0 ? Math.pow(val, SHARPEN_POWER) : 0;
  });
  const staleSum = staleRaw.reduce((a, b) => a + b, 0);
  const staleWeights = staleRaw.map((v) => (staleSum > 0 ? v / staleSum : 0));

  return cohort.map((m, idx) => {
    const tm = TIER_MULTIPLIERS[m.asnTier] ?? 0.0;
    const sf = sybilFactors[m.uid] ?? 1.0;
    return {
      ...m,
      hardGatePassed: passesHardGate(m),
      hardGateReason: describeHardGate(m, sf, tm),
      tierMultiplier: tm,
      sybilFactor: sf,
      consensusScore: consensusScores[m.uid] ?? 0.0,
      speedScore: speedByUid[m.uid] ?? 0.0,
      rawScore: rawByUid[m.uid] ?? 0.0,
      sharpenedScore: sharpenedByUid[m.uid] ?? 0.0,
      weightUnits: unitsByUid[m.uid] ?? 0,
      yumaWeight: weightsOrdered[idx] ?? 0.0,
      u16Weight: u16Ordered[idx] ?? 0,
      copierStaleWeight: staleWeights[idx] ?? 0.0,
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

