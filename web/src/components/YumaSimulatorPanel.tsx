"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  Calculator,
  CheckCircle2,
  Cpu,
  RotateCcw,
  Scale,
  ShieldAlert,
  ShieldOff,
  Sliders,
} from "lucide-react";
import { API_BASE_URL } from "@/lib/vantage-data";

type SimAsnTier = "residential" | "mobile" | "datacenter";
type SimStatusClass = "ok" | "waf_blocked";

interface SimMinerInput {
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

interface SimMinerComputed extends SimMinerInput {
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

interface SimulatorPreset {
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

const TIER_MULTIPLIERS: Record<SimAsnTier, number> = {
  residential: 1.0,
  mobile: 1.0,
  datacenter: 0.25,
};

const LATENCY_FLOOR_MS = 800.0;
const DEFAULT_MAX_LATENCY_MS = 12000.0;
const GEO_GATE_THRESHOLD = 0.7;
const WAF_PARTIAL_SCORE = 0.3;
const UNCORROBORATED_MINORITY_CONSENSUS = 0.5;
const WEIGHT_UNITS = 1_000_000;
const U16_SCALE = 65535;
const SHARPEN_POWER = 1.5;

const SIMULATOR_PRESETS: SimulatorPreset[] = [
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
  {
    id: "waf_crv3",
    label: "WAF 403 Credit & CRv3",
    tag: "0.30x + CRv3",
    summary:
      "When an honest residential IP hits a regional 403 WAF challenge, Vantage awards bounded 0.30x survival credit instead of zeroing, while Commit-Reveal v3 blocks stale weight copying.",
    sybilClones: 1,
    subjectTier: "residential",
    subjectCanaryPassed: true,
    subjectWafBlocked: true,
    subjectLatencyMs: 1650,
    subjectGeoScore: 0.94,
    compareCopier: true,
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

function normaliseU16Vector(weights: number[], scale = U16_SCALE): number[] {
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

function computeCohortMirror(cohort: SimMinerInput[]): SimMinerComputed[] {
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

function buildScenarioCohort(params: {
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

export function YumaSimulatorPanel() {
  const [activePresetId, setActivePresetId] = useState<string>(SIMULATOR_PRESETS[0].id);
  const [sybilClones, setSybilClones] = useState<number>(SIMULATOR_PRESETS[0].sybilClones);
  const [subjectTier, setSubjectTier] = useState<SimAsnTier>(SIMULATOR_PRESETS[0].subjectTier);
  const [subjectCanaryPassed, setSubjectCanaryPassed] = useState<boolean>(
    SIMULATOR_PRESETS[0].subjectCanaryPassed
  );
  const [subjectWafBlocked, setSubjectWafBlocked] = useState<boolean>(
    SIMULATOR_PRESETS[0].subjectWafBlocked
  );
  const [subjectLatencyMs, setSubjectLatencyMs] = useState<number>(
    SIMULATOR_PRESETS[0].subjectLatencyMs
  );
  const [subjectGeoScore, setSubjectGeoScore] = useState<number>(
    SIMULATOR_PRESETS[0].subjectGeoScore
  );
  const [compareCopier, setCompareCopier] = useState<boolean>(SIMULATOR_PRESETS[0].compareCopier);

  const [engineSource, setEngineSource] = useState<"python_api" | "local_mirror">("local_mirror");
  const [liveWeightsOverride, setLiveWeightsOverride] = useState<Record<number, number> | null>(
    null
  );
  const [liveU16Override, setLiveU16Override] = useState<Record<number, number> | null>(null);
  const reqSeqRef = useRef<number>(0);

  const cohortInput = buildScenarioCohort({
    sybilClones,
    subjectTier,
    subjectCanaryPassed,
    subjectWafBlocked,
    subjectLatencyMs,
    subjectGeoScore,
  });

  useEffect(() => {
    const seq = ++reqSeqRef.current;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);

    async function syncLiveRewardEngine() {
      try {
        const res = await fetch(`${API_BASE_URL}/v1/simulate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            sharpen_power: SHARPEN_POWER,
            alpha: 0.2,
            miners: cohortInput.map((m) => ({
              uid: m.uid,
              label: m.label,
              region: m.region,
              asn_tier: m.asnTier,
              ip_prefix_hash: m.ipPrefixHash,
              dom_hash: m.domHash,
              correctness: m.correctness,
              geo_score: m.geoScore,
              consensus_score: 1.0,
              discovery_novelty: m.discoveryNovelty,
              evidence_quality: m.evidenceQuality,
              latency_ms: m.latencyMs,
              max_latency_ms: m.maxLatencyMs,
              evidence_valid: m.evidenceValid,
              canary_passed: m.canaryPassed,
              status_class: m.statusClass,
            })),
          }),
          signal: controller.signal,
        });
        clearTimeout(timer);
        if (!res.ok) {
          if (seq === reqSeqRef.current) {
            setEngineSource("local_mirror");
            setLiveWeightsOverride(null);
            setLiveU16Override(null);
          }
          return;
        }
        const data = (await res.json()) as Record<string, unknown>;
        if (seq !== reqSeqRef.current) return;

        const parsedWeights: Record<number, number> = {};
        const parsedU16: Record<number, number> = {};
        let hasValidWeights = false;

        if (data.weights && typeof data.weights === "object") {
          for (const [k, v] of Object.entries(data.weights as Record<string, unknown>)) {
            const num = Number(v);
            if (Number.isFinite(num)) {
              parsedWeights[Number(k)] = num;
              hasValidWeights = true;
            }
          }
        } else if (Array.isArray(data.miners)) {
          for (const item of data.miners) {
            if (item && typeof item === "object") {
              const rec = item as Record<string, unknown>;
              const u = Number(rec.uid);
              const w = Number(rec.weight ?? rec.yuma_weight ?? rec.yumaWeight);
              if (Number.isFinite(u) && Number.isFinite(w)) {
                parsedWeights[u] = w;
                hasValidWeights = true;
              }
              const u16 = Number(rec.u16_weight ?? rec.u16Weight);
              if (Number.isFinite(u) && Number.isFinite(u16)) {
                parsedU16[u] = u16;
              }
            }
          }
        }

        if (data.u16_weights && typeof data.u16_weights === "object") {
          for (const [k, v] of Object.entries(data.u16_weights as Record<string, unknown>)) {
            const num = Number(v);
            if (Number.isFinite(num)) {
              parsedU16[Number(k)] = num;
            }
          }
        }

        if (hasValidWeights) {
          setLiveWeightsOverride(parsedWeights);
          setLiveU16Override(Object.keys(parsedU16).length > 0 ? parsedU16 : null);
          setEngineSource("python_api");
        } else {
          setEngineSource("local_mirror");
          setLiveWeightsOverride(null);
          setLiveU16Override(null);
        }
      } catch {
        clearTimeout(timer);
        if (seq === reqSeqRef.current) {
          setEngineSource("local_mirror");
          setLiveWeightsOverride(null);
          setLiveU16Override(null);
        }
      }
    }

    void syncLiveRewardEngine();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    sybilClones,
    subjectTier,
    subjectCanaryPassed,
    subjectWafBlocked,
    subjectLatencyMs,
    subjectGeoScore,
  ]);

  function applyPreset(preset: SimulatorPreset) {
    setActivePresetId(preset.id);
    setSybilClones(preset.sybilClones);
    setSubjectTier(preset.subjectTier);
    setSubjectCanaryPassed(preset.subjectCanaryPassed);
    setSubjectWafBlocked(preset.subjectWafBlocked);
    setSubjectLatencyMs(preset.subjectLatencyMs);
    setSubjectGeoScore(preset.subjectGeoScore);
    setCompareCopier(preset.compareCopier);
  }

  const mirrorRows = computeCohortMirror(cohortInput);
  const computedRows = mirrorRows.map((row) => {
    const liveW = liveWeightsOverride?.[row.uid];
    const liveU16 = liveU16Override?.[row.uid];
    if (liveW !== undefined) {
      return {
        ...row,
        yumaWeight: liveW,
        weightUnits: Math.round(liveW * WEIGHT_UNITS),
        u16Weight: liveU16 ?? row.u16Weight,
      };
    }
    return row;
  });

  if (liveWeightsOverride && !liveU16Override) {
    const recomputedU16 = normaliseU16Vector(
      computedRows.map((r) => r.yumaWeight),
      U16_SCALE
    );
    computedRows.forEach((r, idx) => {
      r.u16Weight = recomputedU16[idx] ?? 0;
    });
  }

  const residentialShare = computedRows
    .filter((r) => r.asnTier === "residential" || r.asnTier === "mobile")
    .reduce((acc, r) => acc + r.yumaWeight, 0);
  const datacenterShare = computedRows
    .filter((r) => r.asnTier === "datacenter")
    .reduce((acc, r) => acc + r.yumaWeight, 0);
  const subjectCombinedShare = computedRows
    .filter((r) => r.isSubject)
    .reduce((acc, r) => acc + r.yumaWeight, 0);
  const l1Divergence = computedRows.reduce(
    (acc, r) => acc + Math.abs(r.yumaWeight - r.copierStaleWeight),
    0
  );
  const activePreset = SIMULATOR_PRESETS.find((p) => p.id === activePresetId);

  return (
    <section id="simulator" className="scroll-mt-24 py-8 sm:py-10">
      <div className="rounded-3xl border border-[#111113]/12 bg-white/85 p-5 shadow-[0_12px_40px_rgba(17,17,19,0.04)] sm:p-8">
        {/* Header */}
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <span className="font-mono text-[11px] font-semibold tracking-widest text-[#F97316] uppercase">
              Interactive Incentive Mechanism Sandbox
            </span>
            <h2 className="mt-1 font-serif text-3xl tracking-tight text-[#111113] sm:text-4xl">
              Stress-Test Hard Gates, /24 Sybil Decay &amp; Yuma Sharpening
            </h2>
          </div>

          <div
            className={`inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 font-mono text-[11.5px] font-semibold ${
              engineSource === "python_api"
                ? "border-emerald-700/25 bg-emerald-50 text-emerald-950"
                : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113]"
            }`}
          >
            {engineSource === "python_api" ? (
              <>
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700" />
                <span>Live Python Reward Engine (/v1/simulate)</span>
              </>
            ) : (
              <>
                <Cpu className="h-3.5 w-3.5 text-[#F97316]" />
                <span>Local Math Mirror (subnet/reward.py)</span>
              </>
            )}
          </div>
        </div>

        {/* 5 Instant Scenario Presets */}
        <div className="mt-5 flex flex-wrap items-center gap-2">
          <span className="mr-1 text-[12px] font-semibold text-[#111113]/60">
            Attack &amp; Payout Scenarios:
          </span>
          {SIMULATOR_PRESETS.map((preset) => {
            const active = activePresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => applyPreset(preset)}
                className={`inline-flex cursor-pointer items-center gap-2 rounded-full border px-3 py-1.5 text-[12px] font-medium transition-all ${
                  active
                    ? "border-[#111113] bg-[#111113] text-[#FAF7F2]"
                    : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113] hover:border-[#F97316]"
                }`}
              >
                <span>{preset.label}</span>
                <span
                  className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                    active ? "bg-[#FF8A3D] text-[#111113]" : "bg-[#111113]/8 text-[#111113]/75"
                  }`}
                >
                  {preset.tag}
                </span>
              </button>
            );
          })}
        </div>

        {activePreset && (
          <p className="mt-3 rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] px-4 py-3 text-[13.5px] leading-relaxed text-[#111113]/80">
            {activePreset.summary}
          </p>
        )}

        {/* Interactive Parameter Controls */}
        <div className="mt-5 rounded-2xl border border-[#111113]/10 bg-[#F7F4EE] p-4 sm:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
            <div className="flex items-center gap-2">
              <Sliders className="h-4 w-4 text-[#F97316]" />
              <span className="text-[13px] font-bold text-[#111113]">
                Test Subject Controls (UID 5{sybilClones > 1 ? `..${4 + sybilClones}` : ""} in APAC-SG)
              </span>
            </div>
            <button
              type="button"
              onClick={() => applyPreset(SIMULATOR_PRESETS[0])}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#111113]/18 bg-white px-3 py-1 text-[11.5px] font-semibold text-[#111113] transition-colors hover:border-[#F97316]"
            >
              <RotateCcw className="h-3 w-3" />
              <span>Reset Baseline</span>
            </button>
          </div>

          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {/* /24 Sybil Clones */}
            <div className="rounded-xl border border-[#111113]/10 bg-white p-3.5">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-semibold text-[#111113]">Shared /24 Clones (k)</span>
                <span className="font-mono font-bold text-[#C2410C]">
                  k={sybilClones} ({(1 / sybilClones).toFixed(2)}x each)
                </span>
              </div>
              <div className="mt-2.5 flex items-center gap-1.5">
                {[1, 2, 3, 4, 5].map((count) => (
                  <button
                    key={count}
                    type="button"
                    onClick={() => {
                      setActivePresetId("custom");
                      setSybilClones(count);
                    }}
                    className={`flex-1 cursor-pointer rounded-lg border py-1.5 font-mono text-[12px] font-semibold transition-colors ${
                      sybilClones === count
                        ? "border-[#111113] bg-[#111113] text-[#FAF7F2]"
                        : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113] hover:border-[#F97316]"
                    }`}
                  >
                    {count}x
                  </button>
                ))}
              </div>
            </div>

            {/* ASN Tier Switch */}
            <div className="rounded-xl border border-[#111113]/10 bg-white p-3.5">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-semibold text-[#111113]">ASN Egress Tier</span>
                <span className="font-mono font-bold text-[#111113]">
                  {TIER_MULTIPLIERS[subjectTier].toFixed(2)}x multiplier
                </span>
              </div>
              <div className="mt-2.5 grid grid-cols-3 gap-1.5">
                {(["residential", "mobile", "datacenter"] as const).map((tier) => (
                  <button
                    key={tier}
                    type="button"
                    onClick={() => {
                      setActivePresetId("custom");
                      setSubjectTier(tier);
                    }}
                    className={`cursor-pointer rounded-lg border px-2 py-1.5 font-mono text-[11px] font-semibold transition-colors ${
                      subjectTier === tier
                        ? "border-[#111113] bg-[#111113] text-[#FAF7F2]"
                        : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113] hover:border-[#F97316]"
                    }`}
                  >
                    {tier}
                  </button>
                ))}
              </div>
            </div>

            {/* Canary + WAF Toggles */}
            <div className="rounded-xl border border-[#111113]/10 bg-white p-3.5">
              <div className="text-[12px] font-semibold text-[#111113]">
                Rotating Canary &amp; WAF State
              </div>
              <div className="mt-2.5 grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setActivePresetId("custom");
                    setSubjectCanaryPassed((v) => !v);
                  }}
                  className={`cursor-pointer rounded-lg border px-2.5 py-1.5 font-mono text-[11px] font-semibold transition-colors ${
                    subjectCanaryPassed
                      ? "border-emerald-700/30 bg-emerald-50 text-emerald-900"
                      : "border-red-700/40 bg-[#111113] text-[#FF8A3D]"
                  }`}
                >
                  {subjectCanaryPassed ? "Canary: PASS" : "Canary: SLASH"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setActivePresetId("custom");
                    setSubjectWafBlocked((v) => !v);
                  }}
                  className={`cursor-pointer rounded-lg border px-2.5 py-1.5 font-mono text-[11px] font-semibold transition-colors ${
                    subjectWafBlocked
                      ? "border-[#F97316] bg-[#FFF8F1] text-[#C2410C]"
                      : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113]"
                  }`}
                >
                  {subjectWafBlocked ? "HTTP 403 WAF" : "HTTP 200 OK"}
                </button>
              </div>
            </div>

            {/* Latency Floor Slider */}
            <div className="rounded-xl border border-[#111113]/10 bg-white p-3.5">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-semibold text-[#111113]">Probe RTT (800ms Floor)</span>
                <span
                  className={`font-mono font-bold ${
                    subjectLatencyMs > DEFAULT_MAX_LATENCY_MS ? "text-red-700" : "text-[#111113]"
                  }`}
                >
                  {subjectLatencyMs}ms
                </span>
              </div>
              <input
                type="range"
                min={150}
                max={13000}
                step={50}
                value={subjectLatencyMs}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setSubjectLatencyMs(Number(e.target.value));
                }}
                aria-label="Test miner probe latency in milliseconds"
                className="mt-2.5 w-full accent-[#F97316]"
              />
              <div className="mt-1 flex justify-between font-mono text-[10px] text-[#111113]/55">
                <span>150ms (DC)</span>
                <span>800ms Floor (1.00)</span>
                <span>12000ms Gate</span>
              </div>
            </div>

            {/* Geo Score Slider */}
            <div className="rounded-xl border border-[#111113]/10 bg-white p-3.5">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-semibold text-[#111113]">Geo Witness Score (0.70 Gate)</span>
                <span
                  className={`font-mono font-bold ${
                    subjectGeoScore < GEO_GATE_THRESHOLD ? "text-red-700" : "text-[#111113]"
                  }`}
                >
                  {subjectGeoScore.toFixed(2)}
                </span>
              </div>
              <input
                type="range"
                min={0.5}
                max={1.0}
                step={0.02}
                value={subjectGeoScore}
                onChange={(e) => {
                  setActivePresetId("custom");
                  setSubjectGeoScore(Number(e.target.value));
                }}
                aria-label="Test miner geo verification score"
                className="mt-2.5 w-full accent-[#F97316]"
              />
              <div className="mt-1 flex justify-between font-mono text-[10px] text-[#111113]/55">
                <span>0.50 (Fail)</span>
                <span>0.70 Hard Gate</span>
                <span>1.00 Verified</span>
              </div>
            </div>

            {/* Commit-Reveal v3 vs Weight-Copier Toggle */}
            <div className="rounded-xl border border-[#111113]/10 bg-white p-3.5">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-semibold text-[#111113]">Validator Anti-Copying</span>
                <span className="font-mono text-[11px] font-semibold text-[#F97316]">
                  Commit-Reveal v3
                </span>
              </div>
              <button
                type="button"
                onClick={() => setCompareCopier((v) => !v)}
                className={`mt-2.5 w-full cursor-pointer rounded-lg border px-3 py-1.5 font-mono text-[11.5px] font-semibold transition-colors ${
                  compareCopier
                    ? "border-[#111113] bg-[#111113] text-[#FF8A3D]"
                    : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113] hover:border-[#F97316]"
                }`}
              >
                {compareCopier
                  ? "Showing CRv3 vs Stale Copier"
                  : "Compare CRv3 vs Weight-Copier"}
              </button>
            </div>
          </div>
        </div>

        {/* Summary KPI Strip */}
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4">
            <div className="text-[11.5px] font-semibold text-[#111113]/60">
              1.0x Residential + Mobile Share
            </div>
            <div className="mt-1 font-mono text-xl font-bold text-[#111113]">
              {(residentialShare * 100).toFixed(2)}%
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-[#111113]/60">
              Units: {Math.round(residentialShare * WEIGHT_UNITS).toLocaleString()} / 1,000,000
            </div>
          </div>

          <div className="rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4">
            <div className="text-[11.5px] font-semibold text-[#111113]/60">
              0.25x Datacenter VPS Share
            </div>
            <div className="mt-1 font-mono text-xl font-bold text-[#111113]">
              {(datacenterShare * 100).toFixed(2)}%
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-[#111113]/60">
              Capped via 0.25x tier + ^1.5 sharpening
            </div>
          </div>

          <div className="rounded-2xl border border-[#F97316]/35 bg-[#FFF8F1] p-4">
            <div className="text-[11.5px] font-semibold text-[#C2410C]">
              Test Subject Total Weight ({sybilClones} UID{sybilClones > 1 ? "s" : ""})
            </div>
            <div className="mt-1 font-mono text-xl font-bold text-[#111113]">
              {(subjectCombinedShare * 100).toFixed(2)}%
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-[#111113]/70">
              Per-UID: {((subjectCombinedShare / sybilClones) * 100).toFixed(2)}%
            </div>
          </div>

          <div className="rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4">
            <div className="text-[11.5px] font-semibold text-[#111113]/60">
              Subtensor u16 Vector Sum
            </div>
            <div className="mt-1 font-mono text-xl font-bold text-[#111113]">
              {computedRows.reduce((acc, r) => acc + r.u16Weight, 0).toLocaleString()} / 65,535
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-[#111113]/60">
              Zero false promotion of ~0 weights
            </div>
          </div>
        </div>

        {/* CRv3 vs Naive Weight-Copier Comparison Banner */}
        {compareCopier && (
          <div className="mt-5 rounded-2xl border border-[#111113]/15 bg-[#111113] p-4 text-[#FAF7F2] sm:p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Scale className="h-4 w-4 text-[#FF8A3D]" />
                <span className="text-[13.5px] font-bold">
                  Commit-Reveal v3 (CRv3) vs. Naive Epoch t-1 Weight-Copier
                </span>
              </div>
              <span className="rounded-full bg-[#FF8A3D] px-2.5 py-0.5 font-mono text-[11px] font-bold text-[#111113]">
                L1 Vector Drift: {(l1Divergence * 100).toFixed(2)}%
              </span>
            </div>
            <p className="mt-2 text-[12.5px] leading-relaxed text-[#FAF7F2]/80">
              Under encrypted Commit-Reveal v3, current-epoch validator weights remain timelock
              sealed while rotating canary traps execute. A free-riding copier replaying epoch t-1
              weights assigns{" "}
              <span className="font-mono font-semibold text-[#FF8A3D]">
                {(
                  computedRows
                    .filter((r) => r.isSubject)
                    .reduce((acc, r) => acc + r.copierStaleWeight, 0) * 100
                ).toFixed(2)}
                %
              </span>{" "}
              to the test subject instead of the verified{" "}
              <span className="font-mono font-semibold text-emerald-400">
                {(subjectCombinedShare * 100).toFixed(2)}%
              </span>
              , suffering Yuma Consensus clipping and EMA bond decay.
            </p>
          </div>
        )}

        {/* Simulated Miner Scoring Table */}
        <div className="mt-5 overflow-hidden rounded-2xl border border-[#111113]/12 bg-white">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#111113]/10 bg-[#FAF7F2] px-4 py-3 sm:px-5">
            <div className="flex items-center gap-2">
              <Calculator className="h-4 w-4 text-[#F97316]" />
              <span className="text-[13px] font-bold text-[#111113]">
                Epoch Weight Vector Breakdown (1,000,000 Units &amp; Subtensor u16)
              </span>
            </div>
            <span className="font-mono text-[11px] text-[#111113]/65">
              Sharpening: S_i^1.5 | Latency Floor: 800ms
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] border-collapse text-left text-[12.5px]">
              <thead>
                <tr className="border-b border-[#111113]/10 bg-[#F7F4EE] font-mono text-[10.5px] font-semibold tracking-wider text-[#111113]/65 uppercase">
                  <th className="px-4 py-2.5">UID &amp; Node</th>
                  <th className="px-3 py-2.5">Region / Tier</th>
                  <th className="px-3 py-2.5">Hard Gate</th>
                  <th className="px-3 py-2.5">/24 Sybil</th>
                  <th className="px-3 py-2.5">Speed</th>
                  <th className="px-3 py-2.5">Raw Score</th>
                  <th className="px-3 py-2.5 text-right">Normalized Weight</th>
                  <th className="px-4 py-2.5 text-right">
                    {compareCopier ? "CRv3 u16 (vs Copier)" : "Subtensor u16"}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#111113]/8">
                {computedRows.map((row) => {
                  const pct = Math.min(100, Math.max(0, row.yumaWeight * 100));
                  return (
                    <tr
                      key={row.uid}
                      className={`${
                        !row.hardGatePassed
                          ? "bg-red-50/50"
                          : row.isSubject
                          ? "bg-[#FFF8F1]"
                          : "hover:bg-[#FAF7F2]/70"
                      }`}
                    >
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span
                            className={`inline-flex h-5 w-5 items-center justify-center rounded font-mono text-[10.5px] font-bold ${
                              row.isSubject
                                ? "bg-[#F97316] text-[#111113]"
                                : "bg-[#111113] text-[#FAF7F2]"
                            }`}
                          >
                            {row.uid}
                          </span>
                          <div>
                            <div className="font-mono font-semibold text-[#111113]">
                              {row.label}
                            </div>
                            <div className="font-mono text-[10.5px] text-[#111113]/55">
                              {row.ipPrefixHash}
                            </div>
                          </div>
                        </div>
                      </td>

                      <td className="px-3 py-3 font-mono text-[11.5px]">
                        <div className="font-semibold text-[#111113]">{row.region}</div>
                        <span className="text-[10.5px] text-[#111113]/65">
                          {row.tierMultiplier.toFixed(2)}x {row.asnTier}
                        </span>
                      </td>

                      <td className="px-3 py-3">
                        {row.hardGatePassed ? (
                          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-emerald-900">
                            PASS
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full bg-[#111113] px-2 py-0.5 font-mono text-[10.5px] font-semibold text-[#FF8A3D]">
                            <ShieldOff className="h-3 w-3" />
                            SLASH
                          </span>
                        )}
                        <div className="mt-0.5 text-[11px] text-[#111113]/65">
                          {row.hardGateReason}
                        </div>
                      </td>

                      <td className="px-3 py-3 font-mono text-[12px]">
                        <span
                          className={
                            row.sybilFactor < 1.0
                              ? "rounded bg-amber-100 px-1.5 py-0.5 font-semibold text-amber-950"
                              : "text-[#111113]"
                          }
                        >
                          {row.sybilFactor.toFixed(2)}x
                        </span>
                      </td>

                      <td className="px-3 py-3 font-mono text-[11.5px] text-[#111113]/80">
                        {row.speedScore.toFixed(2)}{" "}
                        <span className="text-[10.5px] text-[#111113]/50">
                          ({Math.round(row.latencyMs)}ms)
                        </span>
                      </td>

                      <td className="px-3 py-3 font-mono text-[12px] font-semibold text-[#111113]">
                        {row.rawScore.toFixed(4)}
                      </td>

                      <td className="px-3 py-3 text-right">
                        <div className="font-mono text-[12.5px] font-bold text-[#111113]">
                          {row.yumaWeight.toFixed(6)}
                        </div>
                        <div className="mt-1 ml-auto h-1.5 w-24 overflow-hidden rounded-full bg-[#111113]/10">
                          <div
                            className={`h-full rounded-full ${
                              !row.hardGatePassed
                                ? "bg-red-600"
                                : row.isSubject
                                ? "bg-[#F97316]"
                                : "bg-[#111113]"
                            }`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </td>

                      <td className="px-4 py-3 text-right font-mono text-[12px]">
                        <span
                          className={`font-bold ${
                            !row.hardGatePassed ? "text-red-700" : "text-[#111113]"
                          }`}
                        >
                          {row.u16Weight}
                        </span>
                        {compareCopier && (
                          <div className="text-[10.5px] text-[#111113]/55">
                            copier: {(row.copierStaleWeight * 100).toFixed(1)}%
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {!subjectCanaryPassed && (
            <div className="flex items-center gap-2 border-t border-[#111113]/10 bg-[#FEF2F2] px-4 py-2.5 text-[12px] text-[#991B1B]">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>
                Canary Trap Triggered: Miner missed the validator&apos;s cryptographic beacon nonce,
                forcing Hard Gate failure, EMA reset to 0.0, and u16 weight = 0.
              </span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
