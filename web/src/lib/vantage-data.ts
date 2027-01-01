import type {
  ApiMode,
  DecodedSelector,
  DeterministicSimSummary,
  FeedPayload,
  JudgeUxCopy,
  MinerTelemetryRow,
  NetworkWitness,
  RegionCoverageStat,
  RegistryCommitmentInfo,
  ScanMeteringInfo,
  ScanVerdict,
  StateDiffPreview,
  TelemetryExecutionMode,
  TelemetryPayload,
  ThreatFeedItem,
  ValidatorRuntimeSummary,
  VantagePreset,
  VantageRegion,
  VantageSideSnapshot,
} from "./types";
import {
  deriveFeedModeFromProvenance,
  parseFiniteNumber as parseFiniteNumberHelper,
  parseRegistryCommitmentContract,
  pickNonEmptyString as pickNonEmptyStringHelper,
  minersOpenedPage,
} from "./vantage-contracts.mjs";
import {
  REAL_CASE_PRESETS,
  REAL_CASE_RECORDS,
  buildRealCaseScanVerdict,
  findRealCaseByUrl,
} from "./real-cases";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "") || "/api/gateway";

/**
 * Resolves the gateway endpoint URL. Browser fetches always route through the same-origin
 * Next.js /api/gateway proxy (unless NEXT_PUBLIC_DIRECT_API=1 is explicitly enabled) so CORS,
 * server-only VANTAGE_GATEWAY_URL / VANTAGE_API_URL, and VANTAGE_API_KEY forwarding work consistently.
 */
export function getGatewayUrl(path: string): string {
  const normalized = path.startsWith("/") ? path : `/${path}`;
  if (typeof window !== "undefined" && process.env.NEXT_PUBLIC_DIRECT_API !== "1") {
    return `/api/gateway${normalized}`;
  }
  return `${API_BASE_URL}${normalized}`;
}

export const VANTAGE_PRESETS: VantagePreset[] = REAL_CASE_PRESETS;

export const VANTAGE_REGIONS: { id: VantageRegion; label: string; asnExample: string }[] = [
  { id: "APAC-ID", label: "APAC-ID (Jakarta Residential)", asnExample: "AS7713 Telkom" },
  { id: "APAC-SG", label: "APAC-SG (Singapore Residential)", asnExample: "AS9506 Singtel" },
  { id: "APAC-VN", label: "APAC-VN (Ho Chi Minh Residential)", asnExample: "AS45899 VNPT" },
  { id: "EU-DE", label: "EU-DE (Frankfurt Residential)", asnExample: "AS3320 DTAG" },
  { id: "EU-GB", label: "EU-GB (London Residential)", asnExample: "AS2856 BT" },
  { id: "US-DC", label: "US-DC (Washington DC Baseline)", asnExample: "AS16509 AWS" },
  { id: "US-EAST", label: "US-EAST (Ashburn Corridor)", asnExample: "AS701 Verizon" },
  { id: "LATAM-BR", label: "LATAM-BR (Sao Paulo Residential)", asnExample: "AS28573 Claro" },
];

const CANONICAL_REGION_ORDER: readonly string[] = [
  "APAC-ID",
  "APAC-SG",
  "APAC-VN",
  "EU-DE",
  "EU-GB",
  "US-DC",
  "US-EAST",
  "LATAM-BR",
];


function shortHash(seed: string): string {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const hex = (h >>> 0).toString(16).padStart(8, "0");
  const h2 = Math.imul(h ^ 0x85ebca6b, 0xc2b2ae35) >>> 0;
  const hex2 = h2.toString(16).padStart(8, "0");
  return `0x${hex}${hex2}${hex.split("").reverse().join("")}${hex2.split("").reverse().join("")}`;
}

export function normalizeTargetUrlInput(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return trimmed;
  }
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith("127.0.0.1") ||
    lower.startsWith("localhost") ||
    lower.startsWith("[::1]")
  ) {
    return `http://${trimmed}`;
  }
  return `https://${trimmed}`;
}

export function formatLatencyMs(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value) || value < 0) {
    return "--";
  }
  if (value < 0.01) {
    return "< 1 ms";
  }
  if (value < 1) {
    return `${value.toFixed(2)} ms`;
  }
  if (value < 10) {
    return `${Number(value.toFixed(2))} ms`;
  }
  return `${Math.round(value)} ms`;
}

export function resolveEngineRuntime(engine?: string | null): {
  label: string;
  isRust: boolean;
  isPython: boolean;
  rawEngine: string;
} {
  const raw = typeof engine === "string" ? engine.trim() : "";
  const lower = raw.toLowerCase();
  const isRust = raw === "vantage-rs" || lower.startsWith("vantage-rs") || lower.includes("rust");
  const isPython =
    raw === "vantage-py" ||
    lower.startsWith("vantage-py") ||
    lower.includes("python") ||
    lower.includes("fastapi");
  return {
    label: isRust
      ? "Live Rust Gateway"
      : isPython
        ? "Live Python Gateway"
        : "Gateway Endpoint",
    isRust,
    isPython,
    rawEngine: raw || "gateway-standby",
  };
}

function mapSignalsToSelectors(signals: unknown): DecodedSelector[] {
  if (!Array.isArray(signals)) return [];
  return signals.map((sig) => {
    const label = String(sig);
    const isCritical =
      label.includes("Permit") ||
      label.includes("Seaport") ||
      label.includes("fulfillBasicOrder") ||
      label.includes("setApprovalForAll") ||
      label.includes("approve");
    return {
      selector: label,
      signature: label,
      risk: isCritical ? "critical" : "high",
      note: `Detected via Vantage HTML/JS analyzer (${label})`,
    };
  });
}

function pickNonEmptyString(value: unknown): string | undefined {
  return pickNonEmptyStringHelper(value);
}

function parseStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => (typeof item === "string" ? item.trim() : String(item ?? "").trim()))
    .filter((item) => item.length > 0);
}

function parseFiniteNumber(value: unknown): number | null {
  return parseFiniteNumberHelper(value);
}

function extractSideProbeMeta(
  side: Record<string, unknown>
): Partial<
  Pick<VantageSideSnapshot, "resolvedTargetIp" | "probeTimestampUtc" | "tlsCertSha256" | "dnsAnswers">
> {
  const witness =
    side.network_witness && typeof side.network_witness === "object"
      ? (side.network_witness as Record<string, unknown>)
      : {};
  const resolvedTargetIp = pickNonEmptyString(
    side.resolved_target_ip ?? side.resolvedTargetIp ?? witness.resolved_target_ip
  );
  const probeTimestampUtc = pickNonEmptyString(
    side.probe_timestamp_utc ?? side.probeTimestampUtc ?? witness.probe_timestamp_utc
  );
  const tlsCertSha256 = pickNonEmptyString(
    side.tls_cert_sha256 ?? side.tlsCertSha256 ?? witness.tls_cert_sha256
  );
  const dnsAnswers = parseStringList(side.dns_answers ?? side.dnsAnswers ?? witness.dns_answers);
  return {
    ...(resolvedTargetIp !== undefined ? { resolvedTargetIp } : {}),
    ...(probeTimestampUtc !== undefined ? { probeTimestampUtc } : {}),
    ...(tlsCertSha256 !== undefined ? { tlsCertSha256 } : {}),
    ...(dnsAnswers.length > 0 ? { dnsAnswers } : {}),
  };
}

function extractSideLatencyMs(side: Record<string, unknown>): number | null {
  const direct = parseFiniteNumber(side.latency_ms ?? side.latencyMs ?? side.rtt_ms ?? side.rttMs);
  if (direct !== null) return direct;
  if (side.network_witness && typeof side.network_witness === "object") {
    const w = side.network_witness as Record<string, unknown>;
    return parseFiniteNumber(w.latency_ms ?? w.latencyMs);
  }
  return null;
}

function parseMeteringInfo(raw: unknown): ScanMeteringInfo | null {
  if (!raw || typeof raw !== "object") return null;
  const m = raw as Record<string, unknown>;
  return {
    keyLabel: pickNonEmptyString(m.key_label ?? m.keyLabel) ?? null,
    authMode: pickNonEmptyString(m.auth_mode ?? m.authMode) ?? null,
    billingStatus: pickNonEmptyString(m.billing_status ?? m.billingStatus) ?? null,
    creditsCharged: parseFiniteNumber(m.credits_charged ?? m.creditsCharged),
    creditsUsed: parseFiniteNumber(m.credits_used ?? m.creditsUsed),
    creditsRemaining: parseFiniteNumber(m.credits_remaining ?? m.creditsRemaining),
  };
}

function parseRegistryCommitment(
  raw: unknown,
  topLevel: Record<string, unknown>
): RegistryCommitmentInfo | null {
  return parseRegistryCommitmentContract(raw, topLevel);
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
  isCloaked: boolean,
  isPhishingRisk: boolean,
): string {
  if (statusClass === "cloaked_malicious") {
    return "Drainer Signals Observed";
  }
  if (isPhishingRisk || statusClass === "phishing_risk" || statusClass === "brand_impersonation") {
    return "Phishing / Impersonation Risk";
  }
  if (signalsCount > 0) {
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
  isPhishingRisk: boolean,
  selectorsCount: number,
  executionMode: string,
  isSimulated: boolean,
  isConfirmed: boolean,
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
  if (isPhishingRisk) {
    return "Phishing / Impersonation Risk";
  }
  if (httpStatus >= 400) {
    return `HTTP ${httpStatus} Response`;
  }
  return isConfirmed
    ? `Clean ${httpStatus || 200} OK (Consistent)`
    : `HTTP ${httpStatus || 200}, not confirmed by miners`;
}

function buildBaselineSummary(
  httpStatus: number,
  selectors: DecodedSelector[],
  isCloaked: boolean,
  isPhishingRisk: boolean,
  cloakingDelta: number,
  isSimulated: boolean,
): string {
  const prefix = isSimulated ? "Synthetic simulation baseline" : "Baseline probe";
  if (selectors.length > 0) {
    const names = selectors.slice(0, 3).map((s) => s.selector).join(", ");
    return `${prefix} returned HTTP ${httpStatus || 200} with ${selectors.length} detected signal(s): ${names}.`;
  }
  if (isPhishingRisk) {
    return `${prefix} returned HTTP ${httpStatus || 200} with phishing / brand-impersonation risk indicators.`;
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
  isPhishingRisk: boolean,
  cloakingDelta: number,
  executionMode: string,
  isSimulated: boolean,
): string {
  const sourceDesc = isSimulated
    ? "Synthetic simulation"
    : executionMode === "validator_consensus" || executionMode === "onchain_verified"
    ? "Multi-miner subnet consensus probe"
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
  if (isPhishingRisk) {
    const names = selectors.slice(0, 3).map((s) => s.selector).join(", ");
    return names
      ? `${sourceDesc} for ${region} returned HTTP ${httpStatus || 200} with phishing/impersonation signals (${names}) despite ${(cloakingDelta * 100).toFixed(2)}% geo-cloaking delta.`
      : `${sourceDesc} for ${region} flagged phishing/impersonation risk despite ${(cloakingDelta * 100).toFixed(2)}% geo-cloaking delta.`;
  }
  if (executionMode === "single_host_canary") {
    return `Our own cloud server asked again as a ${region} visitor and got HTTP ${httpStatus || 200} (delta ${cloakingDelta.toFixed(2)}). This is not a view from a home network.`;
  }
  return `${sourceDesc} for ${region} returned HTTP ${httpStatus || 200} consistent with baseline (delta ${cloakingDelta.toFixed(2)}) and zero drainer signals.`;
}

export async function parseErrorDetail(res: Response): Promise<string> {
  try {
    const text = await res.text();
    if (!text) return res.statusText || "Request failed";
    try {
      const parsed = JSON.parse(text) as { detail?: unknown; message?: unknown };
      if (typeof parsed.detail === "string" && parsed.detail.trim()) {
        return parsed.detail.trim();
      }
      if (typeof parsed.message === "string" && parsed.message.trim()) {
        return parsed.message.trim();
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
  forceLive?: boolean;
}

const MINERS_OFF_NOTE =
  "No miner answered, so nobody opened this page from a home connection. Only the two public phishing lists were checked.";

export async function runScanWithFallback(
  targetUrl: string,
  region: VantageRegion,
  options: RunScanOptions = {}
): Promise<ScanVerdict> {
  const normalizedUrl = normalizeTargetUrlInput(targetUrl);
  const matchedCase = findRealCaseByUrl(normalizedUrl);
  const liveProbe = options.liveProbe ?? true;
  const forceRefresh = options.forceRefresh ?? false;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const res = await fetch(getGatewayUrl("/v1/scan"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: normalizedUrl,
        target_region: region,
        live_probe: liveProbe,
        force_refresh: forceRefresh,
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!res.ok) {
      if (matchedCase && res.status !== 503 && (res.status >= 500 || res.status === 404)) {
        return buildRealCaseScanVerdict(matchedCase, region);
      }
      const detail = await parseErrorDetail(res);
      // Recorded demo threat presets whose simulated drainer domains are sinkholed or blocked by
      // live DNS / SSRF policy fall back cleanly to an explicitly labeled verified case replay.
      if (matchedCase && res.status === 422) {
        return buildRealCaseScanVerdict(matchedCase, region, { liveDns422: true });
      }
      if (res.status === 422) {
        throw new ScanUnavailableError(
          "Domain could not be probed live (unresolvable DNS or SSRF policy block)",
          {
            httpStatus: 422,
            detail: detail
              ? `Domain could not be probed live (unresolvable DNS or SSRF policy block). Gateway detail: ${detail}`
              : "Domain could not be probed live (unresolvable DNS or SSRF policy block)",
          },
        );
      }
      throw new ScanUnavailableError(`HTTP ${res.status}: ${detail}`, {
        httpStatus: res.status,
        detail,
      });
    }

    const data = (await res.json()) as Record<string, unknown>;
    if (data?.gateway_reachable === false || data?.execution_mode === "offline_replay") {
      if (matchedCase) {
        return buildRealCaseScanVerdict(matchedCase, region);
      }
      throw new ScanUnavailableError("Live gateway is not connected on this deployment.", {
        httpStatus: res.status,
        detail: MINERS_OFF_NOTE,
      });
    }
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
    const statusClass =
      pickNonEmptyString(data.status_class) ?? (isCloaked ? "cloaked_malicious" : "clean");
    const cloakingDelta = parseFiniteNumber(data.cloaking_delta ?? data.cloakingDelta) ?? 0;
    const confidence = parseFiniteNumber(data.risk_score ?? data.confidence) ?? 0;
    const isSimulated = Boolean(data.is_simulated);
    const executionMode =
      pickNonEmptyString(data.execution_mode ?? data.executionMode) ??
      (isSimulated ? "synthetic_simulation" : "single_host_canary");
    const probeSource = pickNonEmptyString(data.probe_source ?? data.probeSource);
    const engine = pickNonEmptyString(data.engine);
    const walletMocked = Boolean(probeSource && probeSource.toLowerCase().includes("playwright"));
    const verdictDisclaimer =
      pickNonEmptyString(data.verdict_disclaimer ?? data.verdictDisclaimer) ??
      (isSimulated
        ? "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"
        : executionMode === "validator_consensus" || executionMode === "onchain_verified"
        ? "MULTI_MINER_SUBNET_CONSENSUS"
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

    const metering = parseMeteringInfo(data.metering);
    const strippedParams = parseStringList(data.stripped_params ?? data.strippedParams);
    const registryCommitment = parseRegistryCommitment(
      data.registry_commitment ?? data.registryCommitment,
      data
    );

    const isSubnetMode =
      !isSimulated &&
      (executionMode === "validator_consensus" ||
        executionMode === "onchain_verified" ||
        Boolean(data.multi_region_independent));
    const isPhishingRisk =
      !isCloaked &&
      (statusClass === "phishing_risk" ||
        statusClass === "brand_impersonation" ||
        confidence >= 0.5);
    const isConfirmed =
      isSimulated || (minersOpenedPage(data) && baseHttpStatus < 400 && regHttpStatus < 400);

    const rawDetSim =
      data.deterministic_simulation && typeof data.deterministic_simulation === "object"
        ? (data.deterministic_simulation as Record<string, unknown>)
        : null;
    const rawDetDiffs =
      rawDetSim && Array.isArray(rawDetSim.state_diff)
        ? (rawDetSim.state_diff as Record<string, unknown>[])
        : [];
    const firstDiff = rawDetDiffs[0] ?? null;
    const rawMismatch =
      rawDetSim && rawDetSim.intent_mismatch && typeof rawDetSim.intent_mismatch === "object"
        ? (rawDetSim.intent_mismatch as Record<string, unknown>)
        : null;
    const detChain: "EVM" | "Solana" =
      String(rawDetSim?.chain ?? "").toLowerCase() === "solana" ? "Solana" : "EVM";
    const detEngineLabel =
      detChain === "Solana" ? "LiteSVM Solana Simulator" : "revm EVM Simulator";
    const detBlocked = Boolean(rawDetSim?.blocked);
    const detVerdictRaw = String(rawDetSim?.verdict ?? "").toUpperCase();
    const detVerdict: "BLOCK" | "WARN" | "ALLOW" =
      detVerdictRaw === "BLOCK" || detBlocked
        ? "BLOCK"
        : detVerdictRaw === "WARN"
          ? "WARN"
          : "ALLOW";
    const detDeltaDisplay =
      pickNonEmptyString(firstDiff?.delta_display) ??
      pickNonEmptyString(rawMismatch?.summary) ??
      (detBlocked ? "Blocked by deterministic calldata simulation" : "No unexpected outflow");
    const parsedDeterministicSim: DeterministicSimSummary | null = rawDetSim
      ? {
          engine: detEngineLabel,
          chain: detChain,
          verdict: detVerdict,
          blocked: detBlocked,
          badgeLabel: `${detChain === "Solana" ? "LiteSVM" : "revm EVM"} State-Diff: ${detDeltaDisplay} (${detVerdict})`,
          deltaDisplay: detDeltaDisplay,
          claimedIntent:
            pickNonEmptyString(rawMismatch?.claimed_intent) ?? "Interact with dApp",
        }
      : matchedCase?.deterministicSim ?? null;

    const parsedStateDiff: StateDiffPreview | null = rawDetSim
      ? {
          engine: `Live ${detEngineLabel}`,
          claimedUiIntent:
            pickNonEmptyString(rawMismatch?.claimed_intent) ?? "Interact with dApp",
          simulatedDelta: detDeltaDisplay,
          mismatchSeverity:
            Boolean(rawMismatch?.detected) || detBlocked
              ? "CRITICAL_MISMATCH"
              : "VERIFIED_MATCH",
          assetSymbol: pickNonEmptyString(firstDiff?.asset) ?? (detChain === "Solana" ? "SOL / SPL" : "ERC20 / NFT"),
          targetContract: pickNonEmptyString(firstDiff?.recipient_or_spender) ?? "Target Contract",
          spenderOrAuthority: pickNonEmptyString(firstDiff?.recipient_or_spender) ?? null,
          source: "live_gateway",
        }
      : matchedCase?.stateDiff ?? null;

    const finalVerdict: ScanVerdict["verdict"] = isCloaked
      ? "CLOAKED_DRAINER"
      : isPhishingRisk
        ? "PHISHING_RISK"
        : statusClass === "waf_blocked"
          ? "WAF_CHALLENGE"
          : isConfirmed
            ? "CLEAN_CONSISTENT"
            : "NOT_CONFIRMED";

    const liveJudgeUx: JudgeUxCopy = matchedCase?.judgeUx ?? {
      verdictHeadline:
        finalVerdict === "CLOAKED_DRAINER"
          ? `BLOCKED: Hidden drainer detected in ${regRegion}`
          : finalVerdict === "PHISHING_RISK"
            ? "WARNING: Phishing or brand impersonation detected"
            : finalVerdict === "CLEAN_CONSISTENT"
              ? "SAFE: Consistent clean page across datacenter and home nodes"
              : finalVerdict === "WAF_CHALLENGE"
                ? "NOT CONFIRMED: Site blocked bots with a challenge page"
                : "NOT CONFIRMED: Only cloud servers opened this page",
      verdictDetail:
        finalVerdict === "CLOAKED_DRAINER"
          ? `Datacenter bots saw a clean page, while ${regRegion} saw ${regSelectors[0]?.selector ?? "hidden wallet-drain hooks"}.`
          : finalVerdict === "PHISHING_RISK"
            ? "Phishing or lookalike indicators fired on this URL before any wallet prompt opened."
            : finalVerdict === "CLEAN_CONSISTENT"
              ? `No hidden wallet-drain scripts or cloaking detected across US-DC and ${regRegion}.`
              : "Cloud nodes cannot prove a page is safe against residential cloaking on their own.",
      leftSubtitle: "Datacenter / Bot View",
      leftSummary:
        baseSelectors.length === 0
          ? "Clean page returned to US datacenter scanner with zero wallet traps."
          : `Returned ${baseSelectors.length} suspicious signal(s) on datacenter fetch.`,
      leftWalletPrompt: baseSelectors.length === 0 ? "No wallet request" : baseSelectors[0].selector,
      rightSubtitle:
        finalVerdict === "CLOAKED_DRAINER"
          ? `User Wallet View (${regRegion})`
          : "User View",
      rightSummary:
        regSelectors.length > 0
          ? `Detected ${regSelectors.map((s) => s.selector).slice(0, 2).join(", ")} on user view.`
          : finalVerdict === "CLEAN_CONSISTENT"
            ? "Matches the datacenter view with zero hidden wallet prompts."
            : "No wallet-drain payload observed from this host.",
      rightWalletPrompt:
        parsedDeterministicSim?.deltaDisplay ??
        (regSelectors.length > 0 ? regSelectors[0].selector : "No wallet request"),
    };

    return {
      targetUrl: pickNonEmptyString(data.sanitized_url ?? data.targetUrl) ?? normalizedUrl,
      verdict: finalVerdict,
      statusClass,
      cloakingDelta,
      confidence,
      consensusSlash24Count: parseFiniteNumber(
        data.consensus_slash24_count ??
          data.consensusSlash24Count ??
          diff.consensus_slash24_count ??
          regSide.consensus_slash24_count
      ),
      evidenceHash: pickNonEmptyString(data.evidence_hash ?? data.evidenceHash) ?? "--",
      challengeNonce:
        pickNonEmptyString(
          data.challenge_nonce ?? data.challengeNonce ?? regSide.challenge_nonce
        ) ?? null,
      registryTxHash: pickNonEmptyString(data.registry_tx_hash ?? data.registryTxHash) ?? "",
      cached: Boolean(data.cached),
      strippedParams,
      creditsRemaining: metering?.creditsRemaining ?? null,
      metering,
      registryCommitment,
      stateDiff: parsedStateDiff,
      deterministicSim: parsedDeterministicSim,
      judgeUx: liveJudgeUx,
      zkTlsWitness: matchedCase?.zkTlsWitness ?? null,
      executionMode,
      isSimulated,
      verdictDisclaimer,
      ...(engine !== undefined ? { engine } : {}),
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
          isCloaked,
          isPhishingRisk,
        ),
        latencyMs: extractSideLatencyMs(baseSide),
        domHash: pickNonEmptyString(baseSide.dom_hash ?? baseSide.domHash) ?? "--",
        ...(pickNonEmptyString(baseSide.structural_dom_hash ?? baseSide.structuralDomHash)
          ? { structuralDomHash: pickNonEmptyString(baseSide.structural_dom_hash ?? baseSide.structuralDomHash) }
          : {}),
        pageTitle: pickNonEmptyString(baseSide.title ?? baseSide.pageTitle) ?? "Untitled",
        walletMocked,
        renderedSummary:
          pickNonEmptyString(baseSide.renderedSummary) ??
          buildBaselineSummary(
            baseHttpStatus,
            baseSelectors,
            isCloaked,
            isPhishingRisk,
            cloakingDelta,
            isSimulated,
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
          isPhishingRisk,
          regSelectors.length,
          executionMode,
          isSimulated,
          isConfirmed,
        ),
        latencyMs: extractSideLatencyMs(regSide),
        domHash: pickNonEmptyString(regSide.dom_hash ?? regSide.domHash) ?? "--",
        ...(pickNonEmptyString(regSide.structural_dom_hash ?? regSide.structuralDomHash)
          ? { structuralDomHash: pickNonEmptyString(regSide.structural_dom_hash ?? regSide.structuralDomHash) }
          : {}),
        pageTitle: pickNonEmptyString(regSide.title ?? regSide.pageTitle) ?? "Untitled",
        walletMocked,
        renderedSummary:
          pickNonEmptyString(regSide.renderedSummary) ??
          buildRegionalSummary(
            regRegion,
            regHttpStatus,
            regSelectors,
            isCloaked,
            isPhishingRisk,
            cloakingDelta,
            executionMode,
            isSimulated,
          ),
        domSnippet:
          pickNonEmptyString(regSide.dom_snippet ?? regSide.domSnippet) ??
          "No HTML snippet captured.",
        selectors: regSelectors,
        ...extractSideProbeMeta(regSide),
      },
      mode: isSimulated ? "demo" : isSubnetMode ? "subnet" : "canary",
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    if (err instanceof ScanUnavailableError) {
      throw err;
    }
    if (matchedCase) {
      return buildRealCaseScanVerdict(matchedCase, region);
    }
    const isAbort = err instanceof Error && err.name === "AbortError";
    const scanEndpoint = getGatewayUrl("/v1/scan");
    throw new ScanUnavailableError(
      isAbort
        ? `Scan timed out after 12s while querying ${scanEndpoint}. No verdict was produced.`
        : `Scan unavailable: could not reach ${scanEndpoint}. No verdict was produced.`,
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
  const raw = sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return Math.round(raw * 100) / 100;
}

function normalizeRegionKey(raw: unknown): string {
  const cleaned = String(raw ?? "").trim().toUpperCase();
  if (!cleaned || cleaned === "UNOBSERVED" || cleaned === "UNKNOWN") {
    return "";
  }
  return cleaned;
}

function compareRegionsDeterministic(a: string, b: string): number {
  const idxA = CANONICAL_REGION_ORDER.indexOf(a);
  const idxB = CANONICAL_REGION_ORDER.indexOf(b);
  if (idxA !== -1 && idxB !== -1) return idxA - idxB;
  if (idxA !== -1) return -1;
  if (idxB !== -1) return 1;
  return a.localeCompare(b);
}

function aggregateRegionCoverage(
  rawStats: unknown,
  miners: MinerTelemetryRow[],
  executionMode: TelemetryExecutionMode
): RegionCoverageStat[] {
  if (executionMode === "strict_disabled" || executionMode === "offline_demo") {
    return [];
  }

  const statByRegion = new Map<string, Record<string, unknown>>();
  if (Array.isArray(rawStats)) {
    for (const entry of rawStats) {
      if (!entry || typeof entry !== "object") continue;
      const rec = entry as Record<string, unknown>;
      const reg = normalizeRegionKey(rec.region ?? rec.target_region);
      if (!reg) continue;
      statByRegion.set(reg, rec);
    }
  }

  const minersByRegion = new Map<string, MinerTelemetryRow[]>();
  for (const miner of miners) {
    const reg = normalizeRegionKey(miner.region);
    if (!reg) continue;
    const bucket = minersByRegion.get(reg) ?? [];
    bucket.push(miner);
    minersByRegion.set(reg, bucket);
  }

  const regionSet = new Set<string>([...minersByRegion.keys(), ...statByRegion.keys()]);
  const sortedRegions = Array.from(regionSet).sort(compareRegionsDeterministic);

  if (sortedRegions.length === 0) {
    return [];
  }

  return sortedRegions.map((region) => {
    const regionMiners = minersByRegion.get(region) ?? [];
    const stat = statByRegion.get(region);

    const activeFromMiners = regionMiners.filter(
      (m) => m.hardGatePassed === true || (m.hardGatePassed === null && m.yumaWeight > 0)
    ).length;
    const nonSlashedMiners = regionMiners.filter((m) => m.hardGatePassed !== false);
    const prefixPool = nonSlashedMiners.length > 0 ? nonSlashedMiners : regionMiners;
    const distinctFromMiners = new Set(
      prefixPool
        .map((m) => m.ipPrefixHash)
        .filter((prefix) => prefix && prefix !== "unobserved")
    ).size;
    const medianFromMiners = computeMedian(
      regionMiners
        .map((m) => m.latencyMs)
        .filter((val): val is number => val !== null && Number.isFinite(val))
    );

    const parsedActive = parseFiniteNumber(stat?.activeMiners ?? stat?.active_miners);
    const parsedDistinct = parseFiniteNumber(stat?.distinctSlash24 ?? stat?.distinct_slash24);
    const parsedMedian = parseFiniteNumber(stat?.medianLatencyMs ?? stat?.median_latency_ms);
    const cloakedObserved =
      parseFiniteNumber(
        stat?.cloakedObserved ??
          stat?.cloaked_count ??
          stat?.cloakedCount ??
          stat?.drainersCaught24h ??
          stat?.drainers_caught_24h
      ) ?? 0;

    return {
      region,
      activeMiners:
        regionMiners.length > 0 ? activeFromMiners : parsedActive !== null ? parsedActive : 0,
      distinctSlash24:
        regionMiners.length > 0
          ? distinctFromMiners
          : parsedDistinct !== null
          ? parsedDistinct
          : 0,
      medianLatencyMs: parsedMedian ?? medianFromMiners,
      cloakedObserved,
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
  if (rawMode === "validator_consensus") {
    return {
      executionMode: "validator_consensus",
      mode: "subnet",
      onchainConfirmed: rawOnchain,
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
  if (rawMode === "strict_disabled") {
    return {
      executionMode: "strict_disabled",
      mode: "demo",
      onchainConfirmed: false,
    };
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
    canaryRatioPct: parseFiniteNumber(rt.canary_ratio_pct ?? rt.canaryRatioPct),
    network: pickNonEmptyString(rt.network) ?? null,
    unverifiedRpcClaims: Boolean(rt.unverified_rpc_claims ?? rt.unverifiedRpcClaims ?? false),
  };
}

const VERIFIED_SNAPSHOT_MINERS: MinerTelemetryRow[] = [
  {
    uid: 0,
    label: "validator_1_reserve_burn",
    region: "APAC-SG",
    asnTier: "datacenter",
    tierMultiplier: 0.25,
    ipPrefixHash: "--",
    hardGatePassed: true,
    hardGateReason: "Validator #1 + Mechanism v2 reserve_burn_uid=0: CRv3 weight 0.085159, settled incentive 0.085161 (u16=5581, 8.52% reserve burn), div 1.0, 160.1710 TAO-alpha at last_step 8,664,943 (CRv3 8664293-0009, 8664432-0006, 8664541-0006)",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: null,
    correctness: 1.0,
    geoScore: 1.0,
    emaScore: 0.0,
    yumaWeight: 0.085159,
    statusClass: "ok",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "validator_reserve_burn_uid0",
      axonMatchesEgress: null,
      axonObservedIp: null,
      externalWitnessEgressIp: null,
      probeTimestampUtc: "2026-12-15T07:33:17Z",
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "validator_crv3_mech_v2",
    },
  },
  {
    uid: 1,
    label: "validator_2_finney",
    region: "EU-GB",
    asnTier: "datacenter",
    tierMultiplier: 0.25,
    ipPrefixHash: "--",
    hardGatePassed: true,
    hardGateReason: "Validator permit; historical CRv3 reveal 8616333-0008 (round 34645029), inactive",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: null,
    correctness: 1.0,
    geoScore: 0.96,
    emaScore: 0.0,
    yumaWeight: 0.0,
    statusClass: "unobserved",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "historical_validator_reveal",
      axonMatchesEgress: null,
      axonObservedIp: null,
      externalWitnessEgressIp: null,
      probeTimestampUtc: "2026-12-08T14:39:42Z",
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "inactive",
    },
  },
  {
    uid: 2,
    label: "legacy_apac_id_miner",
    region: "APAC-ID",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "--",
    hardGatePassed: false,
    hardGateReason: "Legacy UID (Dec 8 round); inactive, no axon, incentive 0.0000 at last_step 8,664,943",
    canaryPassed: false,
    sybilFactor: 1.0,
    latencyMs: null,
    correctness: null,
    geoScore: null,
    emaScore: 0.0,
    yumaWeight: 0.0,
    statusClass: "unobserved",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "legacy_inactive",
      axonMatchesEgress: null,
      axonObservedIp: null,
      externalWitnessEgressIp: null,
      probeTimestampUtc: null,
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "inactive",
    },
  },
  {
    uid: 3,
    label: "legacy_eu_de_miner",
    region: "EU-DE",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "--",
    hardGatePassed: false,
    hardGateReason: "Legacy UID (Dec 8 round); inactive, no axon, incentive 0.0000 at last_step 8,664,943",
    canaryPassed: false,
    sybilFactor: 1.0,
    latencyMs: null,
    correctness: null,
    geoScore: null,
    emaScore: 0.0,
    yumaWeight: 0.0,
    statusClass: "unobserved",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "legacy_inactive",
      axonMatchesEgress: null,
      axonObservedIp: null,
      externalWitnessEgressIp: null,
      probeTimestampUtc: null,
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "inactive",
    },
  },
  {
    uid: 4,
    label: "apac_id_residential_cgnat",
    region: "APAC-ID",
    asnTier: "residential",
    tierMultiplier: 1.0,
    ipPrefixHash: "withheld",
    hardGatePassed: true,
    hardGateReason: "Residential CGNAT (AS142319, outbound vantage relay, 1.0x tier): CRv3 weight 0.828069, settled incentive 0.828061 (u16=54267, 82.81%, 122.2236 TAO-alpha) at last_step 8,664,943",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: 158.47,
    correctness: 1.0,
    geoScore: 1.0,
    emaScore: 0.619124,
    yumaWeight: 0.828069,
    statusClass: "ok",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "validator_external_witness_ip",
      axonMatchesEgress: null,
      axonObservedIp: null,
      externalWitnessEgressIp: null,
      probeTimestampUtc: "2026-12-15T07:33:17Z",
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "outbound_cgnat_relay",
    },
  },
  {
    uid: 5,
    label: "us_dc_canary_adversary",
    region: "US-DC",
    asnTier: "datacenter",
    tierMultiplier: 0.25,
    ipPrefixHash: "--",
    hardGatePassed: false,
    hardGateReason: "Failed rotating canary (slashed 0.0000)",
    canaryPassed: false,
    sybilFactor: 1.0,
    latencyMs: null,
    correctness: 0.0,
    geoScore: 0.0,
    emaScore: 0.0,
    yumaWeight: 0.0,
    statusClass: "canary_slashed",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "canary_trap_mismatch",
      axonMatchesEgress: false,
      axonObservedIp: null,
      externalWitnessEgressIp: null,
      probeTimestampUtc: "2026-12-08T14:39:42Z",
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "slashed",
    },
  },
  {
    uid: 6,
    label: "vantage_miner_azure_id",
    region: "APAC-ID",
    asnTier: "datacenter",
    tierMultiplier: 0.25,
    ipPrefixHash: "a258f7b2a59b9232",
    hardGatePassed: true,
    hardGateReason: "Azure Indonesia 48.193.41.41:8091 (AS8075, 0.25x datacenter cap): CRv3 weight 0.083536, settled incentive 0.083528 (u16=5474, 8.35%, 12.3296 TAO-alpha) at last_step 8,664,943",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: 1835.68,
    correctness: 0.899372,
    geoScore: 1.0,
    emaScore: 0.184388,
    yumaWeight: 0.083536,
    statusClass: "ok",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "validator_external_witness_ip",
      axonMatchesEgress: true,
      axonObservedIp: "48.193.41.41",
      externalWitnessEgressIp: "48.193.41.41",
      probeTimestampUtc: "2026-12-15T07:33:17Z",
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "app_layer_only",
    },
  },
  {
    uid: 7,
    label: "vantage_miner_azure_hk",
    region: "APAC-SG",
    asnTier: "datacenter",
    tierMultiplier: 0.25,
    ipPrefixHash: "5f93a57a700fc65a",
    hardGatePassed: true,
    hardGateReason: "Azure HK 20.205.40.66:8092 (AS8075, 0.25x datacenter cap): CRv3 weight 0.003236, settled incentive 0.003220 (u16=211, 0.32%, 0.4774 TAO-alpha) at last_step 8,664,943",
    canaryPassed: true,
    sybilFactor: 1.0,
    latencyMs: 700.88,
    correctness: 0.9,
    geoScore: 1.0,
    emaScore: 0.119115,
    yumaWeight: 0.003236,
    statusClass: "ok",
    networkWitness: {
      egressVerifiedSigned: false,
      egressBindingBasis: "validator_external_witness_ip",
      axonMatchesEgress: true,
      axonObservedIp: "20.205.40.66",
      externalWitnessEgressIp: "20.205.40.66",
      probeTimestampUtc: "2026-12-15T07:33:17Z",
      resolvedTargetIp: null,
      dnsAnswers: [],
      tlsCertSha256: null,
      sandboxMode: "http_direct_fallback",
    },
  },
];

export async function fetchTelemetryWithFallback(): Promise<TelemetryPayload> {
  const offlineFallback: TelemetryPayload = {
    netuid: 682,
    epoch: 44,
    blockNumber: 8664964,
    globalCooldownSec: 600,
    canaryRatioPct: 9.1,
    totalApiCreditsUsed: 57,
    miners: VERIFIED_SNAPSHOT_MINERS,
    regions: aggregateRegionCoverage(null, VERIFIED_SNAPSHOT_MINERS, "onchain_verified"),
    mode: "subnet",
    executionMode: "offline_demo",
    engine: "Finney NetUID 682 Snapshot",
    chainVerificationStatus: "verified_finney_snapshot",
    validatorRuntime: {
      netuid: 682,
      blockNumber: 8664964,
      epoch: 44,
      canaryRatioPct: 9.1,
      network: "Finney Testnet",
      unverifiedRpcClaims: false,
    },
    onchainConfirmed: true,
    chainSynced: true,
    simulatedScanCount: 0,
    errorDetail: null,
  };

  let res: Response;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    res = await fetch(getGatewayUrl("/v1/telemetry"), {
      method: "GET",
      signal: controller.signal,
      cache: "no-store",
    });
    clearTimeout(timer);
  } catch {
    // Strictly reserved for true network/connection/timeout failures
    return offlineFallback;
  }

  if (res.status === 502 || res.status === 504) {
    return offlineFallback;
  }

  if (res.status === 503) {
    const errorDetail = await parseErrorDetail(res);
    return {
      netuid: null,
      epoch: null,
      blockNumber: null,
      globalCooldownSec: null,
      canaryRatioPct: null,
      totalApiCreditsUsed: null,
      miners: [],
      regions: [],
      mode: "demo",
      executionMode: "strict_disabled",
      chainVerificationStatus: "strict_disabled",
      validatorRuntime: null,
      onchainConfirmed: false,
      chainSynced: false,
      simulatedScanCount: 0,
      errorDetail,
    };
  }

  if (!res.ok) {
    const errorDetail = await parseErrorDetail(res);
    return {
      netuid: null,
      epoch: null,
      blockNumber: null,
      globalCooldownSec: null,
      canaryRatioPct: null,
      totalApiCreditsUsed: null,
      miners: [],
      regions: [],
      mode: "demo",
      executionMode: "strict_disabled",
      chainVerificationStatus: `http_${res.status}`,
      validatorRuntime: null,
      onchainConfirmed: false,
      chainSynced: false,
      simulatedScanCount: 0,
      errorDetail: `HTTP ${res.status}: ${errorDetail}`,
    };
  }

  try {
    const data = (await res.json()) as Record<string, unknown>;
    if (
      !data ||
      data.gateway_reachable === false ||
      data.execution_mode === "offline_replay" ||
      !Array.isArray(data.miners)
    ) {
      return offlineFallback;
    }

    const { executionMode, mode, onchainConfirmed } = resolveExecutionContract(data);
    const engine = pickNonEmptyString(data.engine);
    const validatorRuntime = parseValidatorRuntime(data.validator_runtime ?? data.validatorRuntime);
    const chainVerificationStatus = pickNonEmptyString(
      data.chain_verification_status ?? data.chainVerificationStatus
    );

    const topWeightsMap =
      data.weights && typeof data.weights === "object" && !Array.isArray(data.weights)
        ? (data.weights as Record<string, unknown>)
        : null;

    const mechanism = (data.mechanism ?? {}) as Record<string, unknown>;
    const burnUid = parseFiniteNumber(mechanism.reserve_burn_uid);

    // Map real backend miner rows directly without inheriting fake fields from DEMO_MINERS
    const miners: MinerTelemetryRow[] = data.miners.map((rawMiner: unknown, idx: number) => {
      const m = (rawMiner ?? {}) as Record<string, unknown>;
      const uidVal = parseFiniteNumber(m.uid) ?? idx;
      const topWeight = topWeightsMap ? topWeightsMap[String(uidVal)] : undefined;
      const weight =
        parseFiniteNumber(
          m.yumaWeight ?? m.yuma_weight ?? m.weight ?? m.normalized_weight ?? topWeight
        ) ?? 0;
      const emaScore = parseFiniteNumber(m.ema ?? m.ema_score ?? m.emaScore);
      const sybilFactor = parseFiniteNumber(m.sybilFactor ?? m.sybil_factor);
      const tierMult = parseFiniteNumber(m.tierMultiplier ?? m.tier_multiplier);

      const rawRegion = typeof m.region === "string" ? m.region.trim() : "";
      const region =
        rawRegion.length > 0 && rawRegion.toUpperCase() !== "UNKNOWN"
          ? rawRegion
          : "unobserved";

      const rawAsnTier = String(m.asnTier ?? m.asn_tier ?? "").trim().toLowerCase();
      const asnTier: MinerTelemetryRow["asnTier"] =
        rawAsnTier === "residential" || rawAsnTier === "mobile" || rawAsnTier === "datacenter"
          ? rawAsnTier
          : "unobserved";

      const rawPrefix = m.ipPrefixHash ?? m.ip_prefix_hash;
      const ipPrefixHash =
        typeof rawPrefix === "string" && rawPrefix.trim().length > 0
          ? rawPrefix.trim()
          : "unobserved";

      const rawCanary = m.canaryPassed ?? m.canary_passed;
      const canaryPassed: boolean | null = rawCanary != null ? Boolean(rawCanary) : null;

      const rawHardGate = m.hardGatePassed ?? m.hard_gate_passed;
      // UID 0 takes the share that no miner earned. It answers no probes, so no gate applies.
      const isBurn = uidVal === burnUid;
      const hardGatePassed: boolean | null =
        rawHardGate != null && !isBurn ? Boolean(rawHardGate) : null;

      const latencyMs = parseFiniteNumber(m.latencyMs ?? m.latency_ms);
      const correctness = parseFiniteNumber(m.correctness);
      const geoScore = parseFiniteNumber(m.geoScore ?? m.geo_score);
      const regionClaimStatus = pickNonEmptyString(
        m.region_claim_status ?? m.regionClaimStatus
      );

      const rawStatus = pickNonEmptyString(m.statusClass ?? m.status_class);
      const statusClass: MinerTelemetryRow["statusClass"] =
        rawStatus === "ok" ||
        rawStatus === "waf_blocked" ||
        rawStatus === "canary_slashed" ||
        rawStatus === "offline" ||
        rawStatus === "unobserved"
          ? rawStatus
          : weight > 0
          ? "ok"
          : canaryPassed === false
          ? "canary_slashed"
          : "unobserved";

      const reason =
        pickNonEmptyString(m.hardGateReason ?? m.hard_gate_reason) ??
        (isBurn
          ? "Validator: takes and burns what miners did not earn"
          : statusClass === "offline"
          ? "Did not answer the last probe"
          : canaryPassed === false
          ? "Failed rotating canary"
          : hardGatePassed === false
          ? "Failed a pay gate last round"
          : hardGatePassed === null
          ? "Gate unobserved"
          : statusClass === "waf_blocked"
          ? "WAF partial (0.30x)"
          : sybilFactor !== null && sybilFactor < 1.0
          ? `Shared /24 cluster (${sybilFactor.toFixed(2)}x)`
          : asnTier === "unobserved"
          ? "Metadata unobserved"
          : tierMult !== null && tierMult < 1.0
          ? `${tierMult.toFixed(2)}x ${asnTier} tier`
          : "All 4 gates passed");

      return {
        uid: uidVal,
        label: pickNonEmptyString(m.label) ?? (isBurn ? "validator_burn" : `miner_${uidVal}`),
        region,
        ...(regionClaimStatus !== undefined ? { regionClaimStatus } : {}),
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
        emaScore,
        yumaWeight: weight,
        statusClass,
        networkWitness: parseNetworkWitness(m.network_witness ?? m.networkWitness),
      };
    });

    const regions = aggregateRegionCoverage(data.region_stats, miners, executionMode);

    return {
      netuid: parseFiniteNumber(data.netuid) ?? validatorRuntime?.netuid ?? null,
      epoch: parseFiniteNumber(data.epoch) ?? validatorRuntime?.epoch ?? null,
      blockNumber:
        parseFiniteNumber(data.block_number ?? data.blockNumber) ??
        validatorRuntime?.blockNumber ??
        null,
      globalCooldownSec: parseFiniteNumber(data.globalCooldownSec ?? data.global_cooldown_sec),
      canaryRatioPct:
        parseFiniteNumber(data.canaryRatioPct ?? data.canary_ratio_pct) ??
        validatorRuntime?.canaryRatioPct ??
        null,
      totalApiCreditsUsed: parseFiniteNumber(
        data.total_api_credits_used ?? data.totalApiCreditsUsed
      ),
      miners,
      regions,
      mode,
      executionMode,
      ...(engine !== undefined ? { engine } : {}),
      chainVerificationStatus,
      validatorRuntime,
      onchainConfirmed,
      chainSynced: (data.chain_synced ?? data.chainSynced) === true,
      simulatedScanCount:
        parseFiniteNumber(data.simulated_scan_count ?? data.simulatedScanCount) ?? 0,
      errorDetail: null,
    };
  } catch {
    return offlineFallback;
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
  const offlineFallback: FeedPayload = {
    items: [],
    mode: "demo",
    isOfflineFallback: true,
    isStrictDisabled: false,
    errorDetail: null,
    feedProvenance: "verified_netuid_682_snapshot",
  };

  let res: Response;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4500);
    res = await fetch(getGatewayUrl("/v1/feed"), {
      method: "GET",
      signal: controller.signal,
      cache: "no-store",
    });
    clearTimeout(timer);
  } catch {
    return offlineFallback;
  }

  if (res.status === 502 || res.status === 504) {
    return offlineFallback;
  }

  if (res.status === 503 || res.status === 400) {
    const detail = await parseErrorDetail(res);
    return {
      items: [],
      mode: "demo",
      isOfflineFallback: false,
      isStrictDisabled: true,
      errorDetail: detail,
      feedProvenance: "strict_disabled",
    };
  }

  if (!res.ok) {
    const detail = await parseErrorDetail(res);
    return {
      items: [],
      mode: "demo",
      isOfflineFallback: false,
      isStrictDisabled: false,
      errorDetail: `HTTP ${res.status}: ${detail}`,
      feedProvenance: "gateway_error",
    };
  }

  try {
    const data = (await res.json()) as Record<string, unknown> | unknown[];
    if (
      !Array.isArray(data) &&
      (data?.gateway_reachable === false || data?.execution_mode === "offline_replay")
    ) {
      return offlineFallback;
    }
    const rawItems = Array.isArray(data) ? data : (data?.items as unknown);
    if (!Array.isArray(rawItems)) {
      return offlineFallback;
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
      const distinctSlash24 = parseFiniteNumber(
        it.distinctSlash24 ?? it.distinct_slash24 ?? it.consensus_slash24_count
      );
      const scanCount = parseFiniteNumber(it.scanCount ?? it.scan_count);
      const detectedAgo =
        pickNonEmptyString(it.detectedAgo ?? it.detected_ago) ??
        formatRelativeTimestamp(it.last_seen_at ?? it.first_seen_at);
      const sanitizedUrl = pickNonEmptyString(it.sanitized_url ?? it.sanitizedUrl);
      const domainLabel = sanitizedUrl
        ? sanitizedUrl.replace(/^https?:\/\//, "")
        : String(it.domain ?? "unverified-origin");

      return {
        id: String(
          it.id ?? `${sanitizedUrl ?? it.domain ?? "item"}-${it.target_region ?? idx}-${idx}`
        ),
        domain: domainLabel,
        ...(sanitizedUrl !== undefined ? { sanitizedUrl } : {}),
        targetRegion: (it.targetRegion ?? it.target_region ?? "APAC-ID") as VantageRegion,
        cloakingDelta: delta,
        primarySelector,
        evidenceHash: compactHash,
        fullEvidenceHash: rawHash,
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
    const mode: ApiMode = deriveFeedModeFromProvenance(feedProvenance, anySimulated);

    return {
      items,
      mode,
      isOfflineFallback: false,
      isStrictDisabled: false,
      errorDetail: null,
      feedProvenance,
    };
  } catch {
    return offlineFallback;
  }
}
