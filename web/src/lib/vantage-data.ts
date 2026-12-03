import type {
  ApiMode,
  FeedPayload,
  MinerTelemetryRow,
  RegionCoverageStat,
  ScanVerdict,
  TelemetryExecutionMode,
  TelemetryPayload,
  ThreatFeedItem,
  VantagePreset,
  VantageRegion,
  VantageSideSnapshot,
} from "./types";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "") || "http://127.0.0.1:8080";

export const VANTAGE_PRESETS: VantagePreset[] = [
  {
    id: "canary-local",
    label: "Local Canary Cloaked Demo",
    url: "http://127.0.0.1:8090",
    region: "APAC-ID",
    tag: "Canary Trap",
  },
  {
    id: "permit2-airdrop",
    label: "Permit2 Airdrop Kit",
    url: "https://claim-airdrop-v2.example",
    region: "LATAM-BR",
    tag: "Geo-Cloaked",
  },
  {
    id: "uniswap-safe",
    label: "Uniswap App (Safe Baseline)",
    url: "https://app.uniswap.org",
    region: "APAC-SG",
    tag: "Verified Clean",
  },
];

export const VANTAGE_REGIONS: { id: VantageRegion; label: string; asnExample: string }[] = [
  { id: "APAC-ID", label: "APAC-ID (Jakarta Residential)", asnExample: "AS7713 Telkom" },
  { id: "APAC-SG", label: "APAC-SG (Singapore Residential)", asnExample: "AS9506 Singtel" },
  { id: "LATAM-BR", label: "LATAM-BR (Sao Paulo Residential)", asnExample: "AS28573 Claro" },
  { id: "EU-DE", label: "EU-DE (Frankfurt Residential)", asnExample: "AS3320 DTAG" },
];

const DEMO_MINERS: MinerTelemetryRow[] = [
  {
    uid: 1,
    label: "honest_residential_id_a",
    region: "APAC-ID",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "pref_id_101",
    hardGatePassed: true,
    hardGateReason: "All 4 gates passed",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: 1400,
    correctness: 0.96,
    geoScore: 0.95,
    yumaWeight: 0.371248,
    statusClass: "ok",
  },
  {
    uid: 2,
    label: "honest_residential_id_b",
    region: "APAC-SG",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "pref_sg_202",
    hardGatePassed: true,
    hardGateReason: "All 4 gates passed",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: 1900,
    correctness: 0.96,
    geoScore: 0.92,
    yumaWeight: 0.320415,
    statusClass: "ok",
  },
  {
    uid: 3,
    label: "sybil_clone_1_slash24",
    region: "LATAM-BR",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "pref_sybil_99",
    hardGatePassed: true,
    hardGateReason: "Shared /24 cluster (1/2)",
    canaryPassed: true,
    sybilFactor: 0.5,
    latencyMs: 1200,
    correctness: 0.96,
    geoScore: 0.9,
    yumaWeight: 0.114982,
    statusClass: "ok",
  },
  {
    uid: 4,
    label: "sybil_clone_2_slash24",
    region: "LATAM-BR",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "pref_sybil_99",
    hardGatePassed: true,
    hardGateReason: "Shared /24 cluster (1/2)",
    canaryPassed: true,
    sybilFactor: 0.5,
    latencyMs: 1210,
    correctness: 0.96,
    geoScore: 0.9,
    yumaWeight: 0.114911,
    statusClass: "ok",
  },
  {
    uid: 5,
    label: "vps_datacenter_testnet",
    region: "EU-DE",
    asnTier: "datacenter",
    tierMultiplier: 0.25,
    ipPrefixHash: "pref_vps_55",
    hardGatePassed: true,
    hardGateReason: "0.25x DC tier cap",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: 350,
    correctness: 0.95,
    geoScore: 0.8,
    yumaWeight: 0.042814,
    statusClass: "ok",
  },
  {
    uid: 6,
    label: "waf_blocked_residential",
    region: "APAC-ID",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "pref_id_309",
    hardGatePassed: true,
    hardGateReason: "WAF partial (0.30x)",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: 1800,
    correctness: 0.0,
    geoScore: 0.9,
    yumaWeight: 0.03563,
    statusClass: "waf_blocked",
  },
  {
    uid: 7,
    label: "canary_trap_spoofer",
    region: "APAC-SG",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "pref_sg_404",
    hardGatePassed: false,
    hardGateReason: "Failed rotating canary",
    canaryPassed: false,
    sybilFactor: 1.0,
    latencyMs: 900,
    correctness: 1.0,
    geoScore: 0.95,
    yumaWeight: 0.0,
    statusClass: "canary_slashed",
  },
];

const DEMO_REGIONS: RegionCoverageStat[] = [
  { region: "APAC-ID", activeMiners: 18, distinctSlash24: 15, medianLatencyMs: 1420, drainersCaught24h: 41 },
  { region: "APAC-SG", activeMiners: 14, distinctSlash24: 12, medianLatencyMs: 1180, drainersCaught24h: 29 },
  { region: "LATAM-BR", activeMiners: 11, distinctSlash24: 9, medianLatencyMs: 1690, drainersCaught24h: 34 },
  { region: "EU-DE", activeMiners: 16, distinctSlash24: 13, medianLatencyMs: 980, drainersCaught24h: 19 },
];

const DEMO_FEED: ThreatFeedItem[] = [
  {
    id: "vt-9041",
    domain: "127.0.0.1:8090 (Canary Kit)",
    targetRegion: "APAC-ID",
    cloakingDelta: 0.94,
    primarySelector: "0x30f28b7a (Permit2.permitTransferFrom)",
    evidenceHash: "0x9f4c...a812",
    distinctSlash24: 5,
    detectedAgo: "14s ago",
    anchoredOnChain: false,
    isSimulated: true,
  },
  {
    id: "vt-9038",
    domain: "claim-airdrop-v2.example",
    targetRegion: "LATAM-BR",
    cloakingDelta: 0.91,
    primarySelector: "0xa22cb465 (setApprovalForAll)",
    evidenceHash: "0x61be...3d09",
    distinctSlash24: 4,
    detectedAgo: "3m ago",
    anchoredOnChain: false,
    isSimulated: true,
  },
  {
    id: "vt-9032",
    domain: "rpc-bridge-sync.example",
    targetRegion: "APAC-SG",
    cloakingDelta: 0.87,
    primarySelector: "0x095ea7b3 (ERC20.approve maxUint)",
    evidenceHash: "0x4c10...e77a",
    distinctSlash24: 3,
    detectedAgo: "9m ago",
    anchoredOnChain: false,
    isSimulated: true,
  },
];

function shortHash(seed: string): string {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const hex = (h >>> 0).toString(16).padStart(8, "0");
  return `0x${hex}${hex.split("").reverse().join("")}`;
}

export function buildDemoScan(targetUrl: string, region: VantageRegion): ScanVerdict {
  const cleanUrl = targetUrl.trim() || "http://127.0.0.1:8090";
  const lower = cleanUrl.toLowerCase();
  const isKnownSafe =
    lower.includes("uniswap.org") ||
    lower.includes("ethereum.org") ||
    lower.includes("aave.com") ||
    lower.includes("safe.global");

  const regionMeta = VANTAGE_REGIONS.find((r) => r.id === region) ?? VANTAGE_REGIONS[0];
  const baselineHash = shortHash(`baseline:${cleanUrl}`);

  if (isKnownSafe) {
    return {
      targetUrl: cleanUrl,
      verdict: "CLEAN_CONSISTENT",
      cloakingDelta: 0.04,
      confidence: 0.99,
      consensusSlash24Count: 5,
      evidenceHash: shortHash(`evidence:clean:${cleanUrl}:${region}`),
      challengeNonce: "vntg-nonce-4418a9",
      registryTxHash: "",
      verdictDisclaimer: "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT",
      mode: "demo",
      checkedAt: new Date().toISOString(),
      baseline: {
        profile: "Profile A: Validator Baseline",
        region: "US-EAST (Virginia)",
        asnTier: "datacenter",
        asnLabel: "AS16509 Amazon AWS",
        httpStatus: 200,
        statusLabel: "Clean 200 OK",
        latencyMs: 312,
        domHash: baselineHash,
        pageTitle: "Uniswap Interface",
        walletMocked: false,
        renderedSummary:
          "Standard DEX swap application shell served over HTTPS. Static asset integrity and canonical domain headers match.",
        domSnippet: '<div id="swap-page"><h1>Swap anytime, anywhere.</h1><button>Connect</button></div>',
        selectors: [],
      },
      regional: {
        profile: "Profile B + C: Geo-Miner Vantage",
        region: regionMeta.id,
        asnTier: "residential",
        asnLabel: regionMeta.asnExample,
        httpStatus: 200,
        statusLabel: "Clean 200 OK (Consistent)",
        latencyMs: 1290,
        domHash: baselineHash,
        pageTitle: "Uniswap Interface",
        walletMocked: true,
        renderedSummary:
          "Identical DOM structure and script bundle served to regional residential IP with read-only EIP-6963 provider injected. Zero drainer hooks.",
        domSnippet: '<div id="swap-page"><h1>Swap anytime, anywhere.</h1><button>Connect</button></div>',
        selectors: [],
      },
    };
  }

  const regionalHash = shortHash(`drainer:${cleanUrl}:${region}`);
  const isLocalCanary = lower.includes("127.0.0.1:8090") || lower.includes("localhost:8090");

  return {
    targetUrl: cleanUrl,
    verdict: "CLOAKED_DRAINER",
    cloakingDelta: isLocalCanary ? 0.94 : 0.91,
    confidence: 0.98,
    consensusSlash24Count: 5,
    evidenceHash: shortHash(`evidence:drainer:${cleanUrl}:${region}`),
    challengeNonce: isLocalCanary ? "vntg-canary-8832f1" : "vntg-nonce-7741c2",
    registryTxHash: "",
    verdictDisclaimer: "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT",
    mode: "demo",
    checkedAt: new Date().toISOString(),
    baseline: {
      profile: "Profile A: Validator Baseline",
      region: "US-EAST (Virginia)",
      asnTier: "datacenter",
      asnLabel: "AS16509 Amazon AWS",
      httpStatus: 200,
      statusLabel: "Clean 200 OK (Decoy)",
      latencyMs: 284,
      domHash: baselineHash,
      pageTitle: "Protocol Documentation & Governance Portal",
      walletMocked: false,
      renderedSummary:
        "Datacenter IP receives benign static documentation page with zero wallet prompts, zero external obfuscated loaders, and clean CSP.",
      domSnippet:
        '<main class="docs-hero"><h1>Protocol Docs v2.4</h1><p>Read technical specifications and governance proposals.</p></main>',
      selectors: [],
    },
    regional: {
      profile: "Profile B + C: Geo-Miner Vantage",
      region: regionMeta.id,
      asnTier: "residential",
      asnLabel: regionMeta.asnExample,
      httpStatus: 200,
      statusLabel: "Geo-Cloaked Permit2 Drainer Detected",
      latencyMs: 1460,
      domHash: regionalHash,
      pageTitle: "Urgent: Claim Eligible Staking Allocation",
      walletMocked: true,
      renderedSummary:
        "Geo-fenced payload triggered under residential IP + EIP-6963 mock wallet. Injected hidden Permit2 batch signature modal targeting unlimited token allowance.",
      domSnippet:
        '<script src="/cdn-cgi/assets/claim-loader.min.js"></script><button data-action="claim-permit2">Verify & Claim Allocation</button>',
      selectors: [
        {
          selector: "0x30f28b7a",
          signature: "Permit2.permitTransferFrom(PermitTransferFrom,SignatureTransferDetails,address,bytes)",
          risk: "critical",
          note: "Silent off-chain Permit2 signature sweep to attacker spender 0x7F29...9c1B",
        },
        {
          selector: "0xa22cb465",
          signature: "setApprovalForAll(address operator, bool approved)",
          risk: "critical",
          note: "Fallback NFT collection approval trigger on EIP-6963 connect",
        },
        {
          selector: "eth_sendTransaction",
          signature: "window.ethereum.request({ method: 'eth_sendTransaction' })",
          risk: "high",
          note: "Auto-invoked immediately after mock wallet account injection",
        },
      ],
    },
  };
}

function mapSignalsToSelectors(signals: unknown): ScanVerdict["regional"]["selectors"] {
  if (!Array.isArray(signals)) return [];
  return signals.map((sig) => {
    const label = String(sig);
    const isCritical = label.includes("Permit") || label.includes("setApprovalForAll") || label.includes("approve");
    return {
      selector: label,
      signature: label,
      risk: isCritical ? "critical" : "high",
      note: `Detected via Vantage static HTML/JS analyzer (${label})`,
    };
  });
}

function pickNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function extractSideProbeMeta(
  side: Record<string, unknown>
): Partial<Pick<VantageSideSnapshot, "resolvedTargetIp" | "probeTimestampUtc" | "tlsCertSha256">> {
  const resolvedTargetIp = pickNonEmptyString(side.resolved_target_ip ?? side.resolvedTargetIp);
  const probeTimestampUtc = pickNonEmptyString(side.probe_timestamp_utc ?? side.probeTimestampUtc);
  const tlsCertSha256 = pickNonEmptyString(side.tls_cert_sha256 ?? side.tlsCertSha256);
  return {
    ...(resolvedTargetIp !== undefined ? { resolvedTargetIp } : {}),
    ...(probeTimestampUtc !== undefined ? { probeTimestampUtc } : {}),
    ...(tlsCertSha256 !== undefined ? { tlsCertSha256 } : {}),
  };
}

export async function runScanWithFallback(
  targetUrl: string,
  region: VantageRegion
): Promise<ScanVerdict> {
  const isLocalCanary = targetUrl.includes("127.0.0.1:8090") || targetUrl.includes("localhost:8090");
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3200);
    const res = await fetch(`${API_BASE_URL}/v1/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: targetUrl,
        target_region: region,
        live_probe: isLocalCanary,
        force_refresh: isLocalCanary,
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = await res.json();
    const fallback = buildDemoScan(targetUrl, region);

    // Support direct API gateway schema (diff.baseline_us_dc / diff.regional_vantage)
    const baseSide = data?.baseline ?? data?.diff?.baseline_us_dc;
    const regSide = data?.regional ?? data?.diff?.regional_vantage;
    if (!data || !baseSide || !regSide) {
      throw new Error("Incomplete live scan payload");
    }

    const isCloaked = Boolean(data.is_cloaked ?? data.verdict === "CLOAKED_DRAINER");
    const regSelectors = Array.isArray(regSide.selectors)
      ? regSide.selectors
      : mapSignalsToSelectors(regSide.drainer_signals ?? data.drainer_signals);
    const probeSource = pickNonEmptyString(data.probe_source ?? data.probeSource);
    const verdictDisclaimer =
      pickNonEmptyString(data.verdict_disclaimer ?? data.verdictDisclaimer) ??
      (data.is_simulated
        ? "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"
        : "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS");

    return {
      ...fallback,
      targetUrl: data.sanitized_url ?? data.targetUrl ?? fallback.targetUrl,
      verdict: isCloaked ? "CLOAKED_DRAINER" : "CLEAN_CONSISTENT",
      cloakingDelta: Number(data.cloaking_delta ?? data.cloakingDelta ?? fallback.cloakingDelta),
      confidence: Number(data.risk_score ?? data.confidence ?? fallback.confidence),
      evidenceHash: String(data.evidence_hash ?? data.evidenceHash ?? fallback.evidenceHash),
      registryTxHash: String(data.registry_tx_hash ?? ""),
      verdictDisclaimer,
      ...(probeSource !== undefined ? { probeSource } : {}),
      baseline: {
        ...fallback.baseline,
        region: String(baseSide.region ?? fallback.baseline.region),
        httpStatus: Number(baseSide.status_code ?? baseSide.httpStatus ?? 200),
        statusLabel: baseSide.status_class === "cloaked_malicious" ? "Drainer Detected" : "Clean 200 OK (Decoy)",
        domHash: String(baseSide.dom_hash ?? baseSide.domHash ?? fallback.baseline.domHash),
        pageTitle: String(baseSide.title ?? baseSide.pageTitle ?? fallback.baseline.pageTitle),
        domSnippet: String(baseSide.dom_snippet ?? baseSide.domSnippet ?? fallback.baseline.domSnippet),
        selectors: Array.isArray(baseSide.selectors) ? baseSide.selectors : mapSignalsToSelectors(baseSide.drainer_signals),
        ...extractSideProbeMeta(baseSide as Record<string, unknown>),
      },
      regional: {
        ...fallback.regional,
        region: String(regSide.region ?? fallback.regional.region),
        httpStatus: Number(regSide.status_code ?? regSide.httpStatus ?? 200),
        statusLabel: isCloaked ? "Geo-Cloaked Drainer Detected" : "Clean 200 OK (Consistent)",
        domHash: String(regSide.dom_hash ?? regSide.domHash ?? fallback.regional.domHash),
        pageTitle: String(regSide.title ?? regSide.pageTitle ?? fallback.regional.pageTitle),
        domSnippet: String(regSide.dom_snippet ?? regSide.domSnippet ?? fallback.regional.domSnippet),
        selectors: regSelectors,
        ...extractSideProbeMeta(regSide as Record<string, unknown>),
      },
      mode: data.is_simulated ? "demo" : data.multi_region_independent ? "subnet" : "canary",
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    // A failed scan is an ERROR, not a demo result. Returning a synthetic verdict here made the
    // UI look like an inspection had completed: it showed confidence numbers, page targets and
    // selectors that no probe ever produced. Only the badge hinted otherwise.
    //
    // Callers that genuinely want a simulation must ask for it explicitly via
    // `buildDemoScan()`; that path is unchanged.
    throw new ScanUnavailableError(
      "Scan unavailable: the probe API could not be reached or returned an invalid response. " +
        "No verdict was produced.",
      err,
    );
  }
}

/**
 * Raised when a live scan cannot be completed. Callers must surface this to the user rather than
 * substituting a synthetic verdict.
 */
export class ScanUnavailableError extends Error {
  readonly cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "ScanUnavailableError";
    this.cause = cause;
  }
}

function computeMedian(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return Math.round(sorted[mid]);
  }
  return Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}

function mapRegionStats(
  rawStats: unknown[],
  miners: MinerTelemetryRow[]
): RegionCoverageStat[] {
  return rawStats.map((entry) => {
    const r = (entry ?? {}) as Record<string, unknown>;
    const region = String(r.region ?? "unobserved");
    const regionMiners = miners.filter((m) => m.region === region);
    const activeFromMiners = regionMiners.filter((m) => m.hardGatePassed).length;
    const distinctFromMiners = new Set(
      regionMiners
        .map((m) => m.ipPrefixHash)
        .filter((prefix) => prefix !== "unobserved" && prefix.length > 0)
    ).size;
    const medianFromMiners = computeMedian(
      regionMiners
        .map((m) => m.latencyMs)
        .filter((val): val is number => val !== null && Number.isFinite(val))
    );

    return {
      region,
      activeMiners: Number(r.activeMiners ?? r.active_miners ?? activeFromMiners),
      distinctSlash24: Number(r.distinctSlash24 ?? r.distinct_slash24 ?? distinctFromMiners),
      medianLatencyMs: Number(r.medianLatencyMs ?? r.median_latency_ms ?? medianFromMiners),
      drainersCaught24h: Number(
        r.drainersCaught24h ?? r.drainers_caught_24h ?? r.cloaked_count ?? r.cloakedCount ?? 0
      ),
    };
  });
}

function resolveExecutionContract(data: Record<string, unknown>): {
  executionMode: TelemetryExecutionMode;
  mode: ApiMode;
  onchainConfirmed: boolean;
} {
  const rawMode = String(data.execution_mode ?? data.executionMode ?? "").trim();
  const rawOnchain = Boolean(data.onchain_confirmed ?? data.onchainConfirmed ?? false);

  if (rawMode === "onchain_verified") {
    return {
      executionMode: "onchain_verified",
      mode: "subnet",
      onchainConfirmed: true,
    };
  }
  if (rawMode === "persisted_local_validator") {
    return {
      executionMode: "persisted_local_validator",
      mode: "canary",
      onchainConfirmed: false,
    };
  }
  if (rawMode === "validator_state") {
    return rawOnchain
      ? { executionMode: "onchain_verified", mode: "subnet", onchainConfirmed: true }
      : { executionMode: "persisted_local_validator", mode: "canary", onchainConfirmed: false };
  }
  if (rawMode === "synthetic_cohort") {
    return {
      executionMode: "synthetic_cohort",
      mode: "demo",
      onchainConfirmed: false,
    };
  }
  if (rawMode === "offline_demo") {
    return {
      executionMode: "offline_demo",
      mode: "demo",
      onchainConfirmed: false,
    };
  }
  if (data.is_simulated === false) {
    return rawOnchain
      ? { executionMode: "onchain_verified", mode: "subnet", onchainConfirmed: true }
      : { executionMode: "persisted_local_validator", mode: "canary", onchainConfirmed: false };
  }
  return {
    executionMode: "synthetic_cohort",
    mode: "demo",
    onchainConfirmed: false,
  };
}

function parseFiniteNumber(value: unknown): number | null {
  if (value === undefined || value === null || value === "") return null;
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

export async function fetchTelemetryWithFallback(): Promise<TelemetryPayload> {
  const fallback: TelemetryPayload = {
    netuid: 42,
    epoch: 1284,
    globalCooldownSec: 600,
    canaryRatioPct: 20,
    miners: DEMO_MINERS,
    regions: DEMO_REGIONS,
    mode: "demo",
    executionMode: "offline_demo",
    onchainConfirmed: false,
    chainSynced: false,
    simulatedScanCount: 0,
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2200);
    const res = await fetch(`${API_BASE_URL}/v1/telemetry`, {
      method: "GET",
      signal: controller.signal,
      cache: "no-store",
    });
    clearTimeout(timer);

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = (await res.json()) as Record<string, unknown>;
    if (!data || !Array.isArray(data.miners)) {
      throw new Error("Unexpected telemetry payload");
    }

    const { executionMode, mode, onchainConfirmed } = resolveExecutionContract(data);
    const isSyntheticCohort = executionMode === "synthetic_cohort";

    const miners: MinerTelemetryRow[] = data.miners.map((rawMiner: unknown, idx: number) => {
      const m = (rawMiner ?? {}) as Record<string, unknown>;
      const demoMatch = isSyntheticCohort ? DEMO_MINERS[idx % DEMO_MINERS.length] : null;

      const parsedWeight = parseFiniteNumber(m.yumaWeight ?? m.weight);
      const weight = parsedWeight ?? (demoMatch ? demoMatch.yumaWeight : 0);

      const parsedSybil = parseFiniteNumber(m.sybilFactor ?? m.sybil_factor);
      const sybilFactor = parsedSybil ?? (demoMatch ? demoMatch.sybilFactor : 1.0);

      const parsedTierMult = parseFiniteNumber(m.tierMultiplier ?? m.tier_multiplier);
      const tierMult = parsedTierMult ?? (demoMatch ? demoMatch.tierMultiplier : 0);

      const rawRegion = typeof m.region === "string" ? m.region.trim() : "";
      const region =
        rawRegion.length > 0 && rawRegion.toUpperCase() !== "UNKNOWN"
          ? rawRegion
          : demoMatch
          ? demoMatch.region
          : "unobserved";

      const rawAsnTier = String(m.asnTier ?? m.asn_tier ?? "").trim().toLowerCase();
      const asnTier: MinerTelemetryRow["asnTier"] =
        rawAsnTier === "residential" || rawAsnTier === "mobile" || rawAsnTier === "datacenter"
          ? rawAsnTier
          : demoMatch
          ? demoMatch.asnTier
          : "unobserved";

      const rawPrefix = m.ipPrefixHash ?? m.ip_prefix_hash;
      const ipPrefixHash =
        typeof rawPrefix === "string" && rawPrefix.trim().length > 0
          ? rawPrefix.trim()
          : demoMatch
          ? demoMatch.ipPrefixHash
          : "unobserved";

      const canaryPassed =
        m.canaryPassed !== undefined
          ? Boolean(m.canaryPassed)
          : m.canary_passed !== undefined
          ? Boolean(m.canary_passed)
          : weight > 0;

      const hardGatePassed =
        m.hardGatePassed !== undefined
          ? Boolean(m.hardGatePassed)
          : m.hard_gate_passed !== undefined
          ? Boolean(m.hard_gate_passed)
          : weight > 0;

      const latencyMs =
        parseFiniteNumber(m.latencyMs ?? m.latency_ms) ?? (demoMatch ? demoMatch.latencyMs : null);
      const correctness =
        parseFiniteNumber(m.correctness) ?? (demoMatch ? demoMatch.correctness : null);
      const geoScore =
        parseFiniteNumber(m.geoScore ?? m.geo_score) ?? (demoMatch ? demoMatch.geoScore : null);

      const reason =
        typeof m.hardGateReason === "string"
          ? m.hardGateReason
          : typeof m.hard_gate_reason === "string"
          ? m.hard_gate_reason
          : !canaryPassed
          ? "Failed rotating canary"
          : sybilFactor < 1.0
          ? "Shared /24 cluster"
          : asnTier === "unobserved"
          ? "Metadata unobserved"
          : tierMult < 1.0
          ? `${tierMult.toFixed(2)}x ${asnTier} tier`
          : "All 4 gates passed";

      const uidVal = parseFiniteNumber(m.uid) ?? (demoMatch ? demoMatch.uid : idx);

      return {
        uid: uidVal,
        label: String(m.label ?? `miner_${uidVal}`),
        region,
        asnTier,
        tierMultiplier: tierMult,
        ipPrefixHash,
        hardGatePassed,
        hardGateReason: reason,
        canaryPassed,
        sybilFactor,
        latencyMs,
        correctness,
        geoScore,
        yumaWeight: weight,
        statusClass: (m.statusClass ??
          m.status_class ??
          (weight > 0 ? "ok" : "canary_slashed")) as MinerTelemetryRow["statusClass"],
      };
    });

    const hasRegionStats = Array.isArray(data.region_stats) && data.region_stats.length > 0;
    const regions: RegionCoverageStat[] = hasRegionStats
      ? mapRegionStats(data.region_stats as unknown[], miners)
      : isSyntheticCohort
      ? fallback.regions
      : [];

    return {
      netuid: Number(data.netuid ?? fallback.netuid),
      epoch: Number(data.epoch ?? fallback.epoch),
      globalCooldownSec: Number(
        data.globalCooldownSec ?? data.global_cooldown_sec ?? fallback.globalCooldownSec
      ),
      canaryRatioPct: Number(
        data.canaryRatioPct ?? data.canary_ratio_pct ?? fallback.canaryRatioPct
      ),
      miners,
      regions,
      mode,
      executionMode,
      onchainConfirmed,
      chainSynced: (data.chain_synced ?? data.chainSynced) === true,
      simulatedScanCount: parseFiniteNumber(data.simulated_scan_count ?? data.simulatedScanCount) ?? 0,
    };
  } catch {
    return fallback;
  }
}

export async function fetchFeedWithFallback(): Promise<FeedPayload> {
  const fallback: FeedPayload = {
    items: DEMO_FEED,
    mode: "demo",
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2200);
    const res = await fetch(`${API_BASE_URL}/v1/feed`, {
      method: "GET",
      signal: controller.signal,
      cache: "no-store",
    });
    clearTimeout(timer);

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = await res.json();
    const rawItems = Array.isArray(data) ? data : data?.items;
    if (!Array.isArray(rawItems)) {
      throw new Error("Unexpected feed payload");
    }

    const items: ThreatFeedItem[] = rawItems.map((it: Record<string, unknown>, idx: number) => {
      const rawHash = String(it.evidenceHash ?? it.evidence_hash ?? "0x0000");
      const compactHash =
        rawHash.length > 16 ? `${rawHash.slice(0, 8)}...${rawHash.slice(-6)}` : rawHash;
      return {
        id: String(it.id ?? `live-${idx + 1}`),
        domain: String(it.domain ?? "unknown.example"),
        targetRegion: (it.targetRegion ?? it.target_region ?? "APAC-ID") as VantageRegion,
        cloakingDelta: Number(it.cloakingDelta ?? it.cloaking_delta ?? 0),
        primarySelector: String(
          it.primarySelector ??
            (Array.isArray(it.drainer_signals) && it.drainer_signals.length > 0
              ? it.drainer_signals[0]
              : "Permit2")
        ),
        evidenceHash: compactHash,
        distinctSlash24: Number(it.distinctSlash24 ?? it.scan_count ?? 1),
        detectedAgo: String(it.detectedAgo ?? "live"),
        anchoredOnChain: Boolean(it.anchoredOnChain ?? false),
        isSimulated: Boolean(it.is_simulated ?? false),
      };
    });

    const anySimulated = items.some((item) => item.isSimulated);
    return {
      items,
      mode: items.length === 0 ? "canary" : anySimulated ? "demo" : "canary",
    };
  } catch {
    return fallback;
  }
}
