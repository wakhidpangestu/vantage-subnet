import type {
  ApiMode,
  DecodedSelector,
  FeedPayload,
  MinerTelemetryRow,
  NetworkWitness,
  RegionCoverageStat,
  ScanVerdict,
  TelemetryExecutionMode,
  TelemetryPayload,
  ThreatFeedItem,
  ValidatorRuntimeSummary,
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
    networkWitness: null,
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
    networkWitness: null,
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
    networkWitness: null,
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
    networkWitness: null,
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
    networkWitness: null,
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
    networkWitness: null,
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
    networkWitness: null,
  },
];

const DEMO_REGIONS: RegionCoverageStat[] = [
  { region: "APAC-ID", activeMiners: 18, distinctSlash24: 15, medianLatencyMs: 1420, cloakedObserved: 41 },
  { region: "APAC-SG", activeMiners: 14, distinctSlash24: 12, medianLatencyMs: 1180, cloakedObserved: 29 },
  { region: "LATAM-BR", activeMiners: 11, distinctSlash24: 9, medianLatencyMs: 1690, cloakedObserved: 34 },
  { region: "EU-DE", activeMiners: 16, distinctSlash24: 13, medianLatencyMs: 980, cloakedObserved: 19 },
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
    scanCount: 5,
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
    scanCount: 4,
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
    scanCount: 3,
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
      probeSource: "synthetic_sample",
      executionMode: "synthetic_simulation",
      isSimulated: true,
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
          "Synthetic sample baseline showing a consistent DEX application shell with zero drainer hooks.",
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
        walletMocked: false,
        renderedSummary:
          "Synthetic sample regional snapshot matching baseline DOM structure with zero detected drainer hooks.",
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
    probeSource: "synthetic_sample",
    executionMode: "synthetic_simulation",
    isSimulated: true,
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
        "Synthetic sample decoy page served to a datacenter IP with zero wallet prompts and clean static markup.",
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
      statusLabel: "Simulated Cloaking Sample",
      latencyMs: 1460,
      domHash: regionalHash,
      pageTitle: "Urgent: Claim Eligible Staking Allocation",
      walletMocked: false,
      renderedSummary:
        "Synthetic sample showing a geo-fenced Permit2 and setApprovalForAll payload served to a regional residential vantage.",
      domSnippet:
        '<script src="/cdn-cgi/assets/claim-loader.min.js"></script><button data-action="claim-permit2">Verify & Claim Allocation</button>',
      selectors: [
        {
          selector: "0x30f28b7a",
          signature: "Permit2.permitTransferFrom(PermitTransferFrom,SignatureTransferDetails,address,bytes)",
          risk: "critical",
          note: "Synthetic sample: off-chain Permit2 signature sweep to attacker spender",
        },
        {
          selector: "0xa22cb465",
          signature: "setApprovalForAll(address operator, bool approved)",
          risk: "critical",
          note: "Synthetic sample: fallback NFT collection approval trigger",
        },
        {
          selector: "eth_sendTransaction",
          signature: "window.ethereum.request({ method: 'eth_sendTransaction' })",
          risk: "high",
          note: "Synthetic sample: automated wallet send transaction call",
        },
      ],
    },
  };
}

function mapSignalsToSelectors(signals: unknown): DecodedSelector[] {
  if (!Array.isArray(signals)) return [];
  return signals.map((sig) => {
    const label = String(sig);
    const isCritical =
      label.includes("Permit") || label.includes("setApprovalForAll") || label.includes("approve");
    return {
      selector: label,
      signature: label,
      risk: isCritical ? "critical" : "high",
      note: `Detected via Vantage HTML/JS analyzer (${label})`,
    };
  });
}

function pickNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => (typeof item === "string" ? item.trim() : String(item ?? "").trim()))
    .filter((item) => item.length > 0);
}

function extractSideProbeMeta(
  side: Record<string, unknown>
): Partial<
  Pick<VantageSideSnapshot, "resolvedTargetIp" | "probeTimestampUtc" | "tlsCertSha256" | "dnsAnswers">
> {
  const resolvedTargetIp = pickNonEmptyString(side.resolved_target_ip ?? side.resolvedTargetIp);
  const probeTimestampUtc = pickNonEmptyString(side.probe_timestamp_utc ?? side.probeTimestampUtc);
  const tlsCertSha256 = pickNonEmptyString(side.tls_cert_sha256 ?? side.tlsCertSha256);
  const dnsAnswers = parseStringList(side.dns_answers ?? side.dnsAnswers);
  return {
    ...(resolvedTargetIp !== undefined ? { resolvedTargetIp } : {}),
    ...(probeTimestampUtc !== undefined ? { probeTimestampUtc } : {}),
    ...(tlsCertSha256 !== undefined ? { tlsCertSha256 } : {}),
    ...(dnsAnswers.length > 0 ? { dnsAnswers } : {}),
  };
}

function parseAsnTier(raw: unknown): VantageSideSnapshot["asnTier"] {
  const norm = String(raw ?? "").trim().toLowerCase();
  if (norm === "residential" || norm === "mobile" || norm === "datacenter") {
    return norm;
  }
  return "unobserved";
}

function buildBaselineStatusLabel(
  httpStatus: number,
  statusClass: string,
  signalsCount: number,
  isCloaked: boolean
): string {
  if (statusClass === "cloaked_malicious" || signalsCount > 0) {
    return "Drainer Signals Observed";
  }
  if (httpStatus >= 400) {
    return `HTTP ${httpStatus} Response`;
  }
  if (isCloaked) {
    return `Clean ${httpStatus || 200} (Decoy Surface)`;
  }
  return `Clean ${httpStatus || 200} OK`;
}

function buildRegionalStatusLabel(
  httpStatus: number,
  isCloaked: boolean,
  selectorsCount: number,
  executionMode: string,
  isSimulated: boolean
): string {
  if (isCloaked) {
    if (isSimulated) {
      return selectorsCount > 0 ? "Simulated Cloaking Sample" : "Simulated DOM Divergence";
    }
    if (executionMode === "single_host_canary") {
      return selectorsCount > 0 ? "Drainer Signals Observed (Single-Host)" : "DOM Divergence (Single-Host)";
    }
    return selectorsCount > 0 ? "Geo-Cloaked Drainer Detected" : "Regional DOM Divergence";
  }
  if (httpStatus >= 400) {
    return `HTTP ${httpStatus} Response`;
  }
  return `Clean ${httpStatus || 200} OK (Consistent)`;
}

function buildBaselineSummary(
  httpStatus: number,
  selectors: DecodedSelector[],
  isCloaked: boolean,
  cloakingDelta: number,
  isSimulated: boolean
): string {
  const prefix = isSimulated ? "Synthetic simulation baseline" : "Baseline probe";
  if (selectors.length > 0) {
    const names = selectors.slice(0, 3).map((s) => s.selector).join(", ");
    return `${prefix} returned HTTP ${httpStatus || 200} with ${selectors.length} detected signal(s): ${names}.`;
  }
  if (isCloaked) {
    return `${prefix} returned HTTP ${httpStatus || 200} with zero detected drainer signals while the regional response diverged (delta ${cloakingDelta.toFixed(2)}).`;
  }
  return `${prefix} returned HTTP ${httpStatus || 200} with zero detected drainer signals.`;
}

function buildRegionalSummary(
  region: string,
  httpStatus: number,
  selectors: DecodedSelector[],
  isCloaked: boolean,
  cloakingDelta: number,
  executionMode: string,
  isSimulated: boolean
): string {
  const sourceDesc = isSimulated
    ? "Synthetic simulation"
    : executionMode === "single_host_canary"
    ? "Single-host HTTP probe"
    : "Regional vantage probe";

  if (isCloaked) {
    if (selectors.length > 0) {
      const names = selectors.slice(0, 3).map((s) => s.selector).join(", ");
      return `${sourceDesc} for ${region} returned HTTP ${httpStatus || 200} with cloaking delta ${cloakingDelta.toFixed(2)} and signals: ${names}.`;
    }
    return `${sourceDesc} for ${region} returned HTTP ${httpStatus || 200} with DOM divergence (delta ${cloakingDelta.toFixed(2)}) and zero named drainer selectors.`;
  }
  return `${sourceDesc} for ${region} returned HTTP ${httpStatus || 200} consistent with baseline (delta ${cloakingDelta.toFixed(2)}) and zero drainer signals.`;
}

async function parseErrorDetail(res: Response): Promise<string> {
  try {
    const text = await res.text();
    if (!text) return res.statusText || "Request failed";
    try {
      const parsed = JSON.parse(text) as { detail?: unknown };
      if (typeof parsed.detail === "string" && parsed.detail.trim()) {
        return parsed.detail.trim();
      }
      if (Array.isArray(parsed.detail)) {
        const msgs = parsed.detail
          .map((item) => {
            if (typeof item === "string") return item;
            if (item && typeof item === "object" && "msg" in item) {
              return String((item as { msg: unknown }).msg);
            }
            return "";
          })
          .filter(Boolean);
        if (msgs.length > 0) return msgs.join("; ");
      }
    } catch {
      // Plain text error body
    }
    return text.slice(0, 240);
  } catch {
    return res.statusText || "Request failed";
  }
}

export interface RunScanOptions {
  liveProbe?: boolean;
  forceRefresh?: boolean;
}

export async function runScanWithFallback(
  targetUrl: string,
  region: VantageRegion,
  options: RunScanOptions = {}
): Promise<ScanVerdict> {
  const isLocalCanary = targetUrl.includes("127.0.0.1:8090") || targetUrl.includes("localhost:8090");
  const liveProbe = options.liveProbe ?? true;
  const forceRefresh = options.forceRefresh ?? isLocalCanary;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const res = await fetch(`${API_BASE_URL}/v1/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: targetUrl,
        target_region: region,
        live_probe: liveProbe,
        force_refresh: forceRefresh,
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!res.ok) {
      const detail = await parseErrorDetail(res);
      throw new ScanUnavailableError(`HTTP ${res.status}: ${detail}`, {
        httpStatus: res.status,
        detail,
      });
    }

    const data = (await res.json()) as Record<string, unknown>;
    const diff = (data?.diff ?? {}) as Record<string, unknown>;
    const baseSide = (data?.baseline ?? diff?.baseline_us_dc) as Record<string, unknown> | undefined;
    const regSide = (data?.regional ?? diff?.regional_vantage) as Record<string, unknown> | undefined;
    if (!data || !baseSide || !regSide) {
      throw new ScanUnavailableError("Probe API returned an incomplete scan payload.", {
        httpStatus: res.status,
        detail: "Missing baseline_us_dc or regional_vantage in /v1/scan response",
      });
    }

    const isCloaked = Boolean(data.is_cloaked ?? data.verdict === "CLOAKED_DRAINER");
    const statusClass = pickNonEmptyString(data.status_class) ?? (isCloaked ? "cloaked_malicious" : "clean");
    const cloakingDelta = parseFiniteNumber(data.cloaking_delta ?? data.cloakingDelta) ?? 0;
    const confidence = parseFiniteNumber(data.risk_score ?? data.confidence) ?? 0;
    const isSimulated = Boolean(data.is_simulated);
    const executionMode =
      pickNonEmptyString(data.execution_mode ?? data.executionMode) ??
      (isSimulated ? "synthetic_simulation" : "single_host_canary");
    const probeSource = pickNonEmptyString(data.probe_source ?? data.probeSource);
    const walletMocked = Boolean(probeSource && probeSource.toLowerCase().includes("playwright"));
    const verdictDisclaimer =
      pickNonEmptyString(data.verdict_disclaimer ?? data.verdictDisclaimer) ??
      (isSimulated
        ? "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"
        : "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS");

    const baseHttpStatus = parseFiniteNumber(baseSide.status_code ?? baseSide.httpStatus) ?? 0;
    const baseStatusClass = pickNonEmptyString(baseSide.status_class) ?? "clean";
    const baseSelectors = Array.isArray(baseSide.selectors)
      ? (baseSide.selectors as DecodedSelector[])
      : mapSignalsToSelectors(baseSide.drainer_signals);
    const baseRegion = pickNonEmptyString(baseSide.region) ?? "US-DC";

    const regHttpStatus = parseFiniteNumber(regSide.status_code ?? regSide.httpStatus) ?? 0;
    const regSelectors = Array.isArray(regSide.selectors)
      ? (regSide.selectors as DecodedSelector[])
      : mapSignalsToSelectors(regSide.drainer_signals ?? data.drainer_signals);
    const regRegion = pickNonEmptyString(regSide.region) ?? region;

    return {
      targetUrl: pickNonEmptyString(data.sanitized_url ?? data.targetUrl) ?? targetUrl,
      verdict: isCloaked
        ? "CLOAKED_DRAINER"
        : statusClass === "waf_blocked"
        ? "WAF_CHALLENGE"
        : "CLEAN_CONSISTENT",
      cloakingDelta,
      confidence,
      consensusSlash24Count: parseFiniteNumber(
        data.consensus_slash24_count ?? data.consensusSlash24Count
      ),
      evidenceHash: pickNonEmptyString(data.evidence_hash ?? data.evidenceHash) ?? "--",
      challengeNonce: pickNonEmptyString(data.challenge_nonce ?? data.challengeNonce) ?? null,
      registryTxHash: pickNonEmptyString(data.registry_tx_hash ?? data.registryTxHash) ?? "",
      executionMode,
      isSimulated,
      verdictDisclaimer,
      ...(probeSource !== undefined ? { probeSource } : {}),
      baseline: {
        profile: "Profile A: Validator Baseline",
        region: baseRegion,
        asnTier: parseAsnTier(baseSide.asn_tier ?? baseSide.asnTier ?? "datacenter"),
        asnLabel: pickNonEmptyString(baseSide.asn_label ?? baseSide.asnLabel) ?? null,
        httpStatus: baseHttpStatus,
        statusLabel: buildBaselineStatusLabel(
          baseHttpStatus,
          baseStatusClass,
          baseSelectors.length,
          isCloaked
        ),
        latencyMs: parseFiniteNumber(baseSide.latency_ms ?? baseSide.latencyMs),
        domHash: pickNonEmptyString(baseSide.dom_hash ?? baseSide.domHash) ?? "--",
        pageTitle: pickNonEmptyString(baseSide.title ?? baseSide.pageTitle) ?? "Untitled",
        walletMocked,
        renderedSummary:
          pickNonEmptyString(baseSide.renderedSummary) ??
          buildBaselineSummary(
            baseHttpStatus,
            baseSelectors,
            isCloaked,
            cloakingDelta,
            isSimulated
          ),
        domSnippet:
          pickNonEmptyString(baseSide.dom_snippet ?? baseSide.domSnippet) ??
          "No HTML snippet captured.",
        selectors: baseSelectors,
        ...extractSideProbeMeta(baseSide),
      },
      regional: {
        profile: "Profile B + C: Geo-Miner Vantage",
        region: regRegion,
        asnTier: parseAsnTier(regSide.asn_tier ?? regSide.asnTier ?? "residential"),
        asnLabel: pickNonEmptyString(regSide.asn_label ?? regSide.asnLabel) ?? null,
        httpStatus: regHttpStatus,
        statusLabel: buildRegionalStatusLabel(
          regHttpStatus,
          isCloaked,
          regSelectors.length,
          executionMode,
          isSimulated
        ),
        latencyMs: parseFiniteNumber(regSide.latency_ms ?? regSide.latencyMs),
        domHash: pickNonEmptyString(regSide.dom_hash ?? regSide.domHash) ?? "--",
        pageTitle: pickNonEmptyString(regSide.title ?? regSide.pageTitle) ?? "Untitled",
        walletMocked,
        renderedSummary:
          pickNonEmptyString(regSide.renderedSummary) ??
          buildRegionalSummary(
            regRegion,
            regHttpStatus,
            regSelectors,
            isCloaked,
            cloakingDelta,
            executionMode,
            isSimulated
          ),
        domSnippet:
          pickNonEmptyString(regSide.dom_snippet ?? regSide.domSnippet) ??
          "No HTML snippet captured.",
        selectors: regSelectors,
        ...extractSideProbeMeta(regSide),
      },
      mode: isSimulated ? "demo" : data.multi_region_independent ? "subnet" : "canary",
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    if (err instanceof ScanUnavailableError) {
      throw err;
    }
    const isAbort = err instanceof Error && err.name === "AbortError";
    throw new ScanUnavailableError(
      isAbort
        ? `Scan timed out after 12s while querying ${API_BASE_URL}/v1/scan. No verdict was produced.`
        : `Scan unavailable: could not reach ${API_BASE_URL}/v1/scan. No verdict was produced.`,
      { cause: err }
    );
  }
}

/**
 * Raised when a live scan cannot be completed. Callers must surface this to the user rather than
 * substituting a synthetic verdict.
 */
export class ScanUnavailableError extends Error {
  readonly cause?: unknown;
  readonly httpStatus?: number;
  readonly detail?: string;

  constructor(
    message: string,
    options?: { cause?: unknown; httpStatus?: number; detail?: string }
  ) {
    super(message);
    this.name = "ScanUnavailableError";
    this.cause = options?.cause;
    this.httpStatus = options?.httpStatus;
    this.detail = options?.detail;
  }
}

function computeMedian(values: number[]): number | null {
  if (values.length === 0) return null;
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
    const activeFromMiners = regionMiners.filter((m) => m.hardGatePassed === true).length;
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

    const parsedMedian = parseFiniteNumber(r.medianLatencyMs ?? r.median_latency_ms);

    return {
      region,
      activeMiners: Number(r.activeMiners ?? r.active_miners ?? activeFromMiners),
      distinctSlash24: Number(r.distinctSlash24 ?? r.distinct_slash24 ?? distinctFromMiners),
      medianLatencyMs: parsedMedian ?? medianFromMiners,
      cloakedObserved: Number(
        r.cloakedObserved ??
          r.cloaked_count ??
          r.cloakedCount ??
          r.drainersCaught24h ??
          r.drainers_caught_24h ??
          0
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
  if (value === undefined || value === null || value === "" || typeof value === "boolean") {
    return null;
  }
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function parseNetworkWitness(raw: unknown): NetworkWitness | null {
  if (!raw || typeof raw !== "object") return null;
  const w = raw as Record<string, unknown>;
  const rawMatches = w.axon_matches_egress ?? w.axonMatchesEgress;
  return {
    egressVerifiedSigned: Boolean(w.egress_verified_signed ?? w.egressVerifiedSigned ?? false),
    egressBindingBasis:
      pickNonEmptyString(w.egress_binding_basis ?? w.egressBindingBasis) ?? null,
    axonMatchesEgress: typeof rawMatches === "boolean" ? rawMatches : null,
    axonObservedIp: pickNonEmptyString(w.axon_observed_ip ?? w.axonObservedIp) ?? null,
    externalWitnessEgressIp:
      pickNonEmptyString(w.external_witness_egress_ip ?? w.externalWitnessEgressIp) ?? null,
    probeTimestampUtc:
      pickNonEmptyString(w.probe_timestamp_utc ?? w.probeTimestampUtc) ?? null,
    resolvedTargetIp:
      pickNonEmptyString(w.resolved_target_ip ?? w.resolvedTargetIp) ?? null,
    dnsAnswers: parseStringList(w.dns_answers ?? w.dnsAnswers),
    tlsCertSha256: pickNonEmptyString(w.tls_cert_sha256 ?? w.tlsCertSha256) ?? null,
    sandboxMode: pickNonEmptyString(w.sandbox_mode ?? w.sandboxMode) ?? null,
  };
}

function parseValidatorRuntime(raw: unknown): ValidatorRuntimeSummary | null {
  if (!raw || typeof raw !== "object") return null;
  const rt = raw as Record<string, unknown>;
  return {
    netuid: parseFiniteNumber(rt.netuid),
    blockNumber: parseFiniteNumber(rt.block_number ?? rt.blockNumber),
    epoch: parseFiniteNumber(rt.epoch),
    network: pickNonEmptyString(rt.network) ?? null,
    unverifiedRpcClaims: Boolean(rt.unverified_rpc_claims ?? rt.unverifiedRpcClaims ?? false),
  };
}

export async function fetchTelemetryWithFallback(): Promise<TelemetryPayload> {
  const fallback: TelemetryPayload = {
    netuid: null,
    epoch: null,
    blockNumber: null,
    globalCooldownSec: 600,
    canaryRatioPct: null,
    miners: DEMO_MINERS,
    regions: DEMO_REGIONS,
    mode: "demo",
    executionMode: "offline_demo",
    chainVerificationStatus: "offline_demo",
    validatorRuntime: null,
    onchainConfirmed: false,
    chainSynced: false,
    simulatedScanCount: 0,
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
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
    const validatorRuntime = parseValidatorRuntime(data.validator_runtime ?? data.validatorRuntime);
    const chainVerificationStatus = pickNonEmptyString(
      data.chain_verification_status ?? data.chainVerificationStatus
    );

    const miners: MinerTelemetryRow[] = data.miners.map((rawMiner: unknown, idx: number) => {
      const m = (rawMiner ?? {}) as Record<string, unknown>;
      const demoMatch = isSyntheticCohort ? DEMO_MINERS[idx % DEMO_MINERS.length] : null;

      const parsedWeight = parseFiniteNumber(m.yumaWeight ?? m.weight);
      const weight = parsedWeight ?? (demoMatch ? demoMatch.yumaWeight : 0);

      const parsedSybil = parseFiniteNumber(m.sybilFactor ?? m.sybil_factor);
      const sybilFactor = parsedSybil ?? (demoMatch ? demoMatch.sybilFactor : null);

      const parsedTierMult = parseFiniteNumber(m.tierMultiplier ?? m.tier_multiplier);
      const tierMult = parsedTierMult ?? (demoMatch ? demoMatch.tierMultiplier : null);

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

      const rawCanary = m.canaryPassed ?? m.canary_passed;
      const canaryPassed: boolean | null =
        rawCanary != null ? Boolean(rawCanary) : demoMatch ? demoMatch.canaryPassed : null;

      const rawHardGate = m.hardGatePassed ?? m.hard_gate_passed;
      const hardGatePassed: boolean | null =
        rawHardGate != null ? Boolean(rawHardGate) : demoMatch ? demoMatch.hardGatePassed : null;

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
          : canaryPassed === false
          ? "Failed rotating canary"
          : hardGatePassed === null
          ? "Gate unobserved"
          : sybilFactor !== null && sybilFactor < 1.0
          ? "Shared /24 cluster"
          : asnTier === "unobserved"
          ? "Metadata unobserved"
          : tierMult !== null && tierMult < 1.0
          ? `${tierMult.toFixed(2)}x ${asnTier} tier`
          : "All 4 gates passed";

      const uidVal = parseFiniteNumber(m.uid) ?? (demoMatch ? demoMatch.uid : idx);
      const rawStatus = pickNonEmptyString(m.statusClass ?? m.status_class);
      const statusClass: MinerTelemetryRow["statusClass"] =
        rawStatus === "ok" ||
        rawStatus === "waf_blocked" ||
        rawStatus === "canary_slashed" ||
        rawStatus === "unobserved"
          ? rawStatus
          : weight > 0
          ? "ok"
          : canaryPassed === false
          ? "canary_slashed"
          : "unobserved";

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
        statusClass,
        networkWitness: parseNetworkWitness(m.network_witness ?? m.networkWitness),
      };
    });

    const hasRegionStats = Array.isArray(data.region_stats) && data.region_stats.length > 0;
    const regions: RegionCoverageStat[] = hasRegionStats
      ? mapRegionStats(data.region_stats as unknown[], miners)
      : isSyntheticCohort
      ? fallback.regions
      : [];

    return {
      netuid: parseFiniteNumber(data.netuid) ?? validatorRuntime?.netuid ?? null,
      epoch: parseFiniteNumber(data.epoch) ?? validatorRuntime?.epoch ?? null,
      blockNumber:
        parseFiniteNumber(data.block_number ?? data.blockNumber) ??
        validatorRuntime?.blockNumber ??
        null,
      globalCooldownSec: parseFiniteNumber(data.globalCooldownSec ?? data.global_cooldown_sec),
      canaryRatioPct: parseFiniteNumber(data.canaryRatioPct ?? data.canary_ratio_pct),
      miners,
      regions,
      mode,
      executionMode,
      chainVerificationStatus,
      validatorRuntime,
      onchainConfirmed,
      chainSynced: (data.chain_synced ?? data.chainSynced) === true,
      simulatedScanCount:
        parseFiniteNumber(data.simulated_scan_count ?? data.simulatedScanCount) ?? 0,
    };
  } catch {
    return fallback;
  }
}

export function formatRelativeTimestamp(isoString: unknown): string {
  if (typeof isoString !== "string" || !isoString.trim()) {
    return "--";
  }
  const parsed = Date.parse(isoString);
  if (Number.isNaN(parsed)) {
    return "--";
  }
  const diffSec = Math.max(0, Math.floor((Date.now() - parsed) / 1000));
  if (diffSec < 10) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

export async function fetchFeedWithFallback(): Promise<FeedPayload> {
  const fallback: FeedPayload = {
    items: DEMO_FEED,
    mode: "demo",
    isOfflineFallback: true,
    feedProvenance: "offline_demo",
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const res = await fetch(`${API_BASE_URL}/v1/feed`, {
      method: "GET",
      signal: controller.signal,
      cache: "no-store",
    });
    clearTimeout(timer);

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data = (await res.json()) as Record<string, unknown> | unknown[];
    const rawItems = Array.isArray(data) ? data : (data?.items as unknown);
    if (!Array.isArray(rawItems)) {
      throw new Error("Unexpected feed payload");
    }

    const items: ThreatFeedItem[] = rawItems.map((rawIt: unknown, idx: number) => {
      const it = (rawIt ?? {}) as Record<string, unknown>;
      const rawHash = String(it.evidenceHash ?? it.evidence_hash ?? "--");
      const compactHash =
        rawHash.length > 16 ? `${rawHash.slice(0, 8)}...${rawHash.slice(-6)}` : rawHash;
      const signals = parseStringList(it.drainer_signals ?? it.drainerSignals);
      const delta = parseFiniteNumber(it.cloakingDelta ?? it.cloaking_delta) ?? 0;
      const primarySelector =
        pickNonEmptyString(it.primarySelector ?? it.primary_selector) ??
        (signals.length > 0 ? signals[0] : delta > 0 ? "DOM divergence" : "None");
      const distinctSlash24 = parseFiniteNumber(it.distinctSlash24 ?? it.distinct_slash24);
      const scanCount = parseFiniteNumber(it.scanCount ?? it.scan_count);
      const detectedAgo =
        pickNonEmptyString(it.detectedAgo ?? it.detected_ago) ??
        formatRelativeTimestamp(it.last_seen_at ?? it.first_seen_at);

      return {
        id: String(it.id ?? `${it.domain ?? "item"}-${it.target_region ?? idx}-${idx}`),
        domain: String(it.domain ?? "unknown.example"),
        targetRegion: (it.targetRegion ?? it.target_region ?? "APAC-ID") as VantageRegion,
        cloakingDelta: delta,
        primarySelector,
        evidenceHash: compactHash,
        distinctSlash24,
        scanCount,
        detectedAgo,
        anchoredOnChain: Boolean(it.anchoredOnChain ?? it.anchored_on_chain ?? false),
        isSimulated: Boolean(it.is_simulated ?? it.isSimulated ?? false),
      };
    });

    const feedProvenance = !Array.isArray(data)
      ? pickNonEmptyString(data.feed_provenance ?? data.feedProvenance) ?? "single_host_canary"
      : "single_host_canary";
    const anySimulated = items.some((item) => item.isSimulated);
    const mode: ApiMode =
      items.length === 0
        ? "demo"
        : anySimulated
        ? "demo"
        : feedProvenance === "validator_consensus"
        ? "subnet"
        : "canary";

    return {
      items,
      mode,
      isOfflineFallback: false,
      feedProvenance,
    };
  } catch {
    return fallback;
  }
}
