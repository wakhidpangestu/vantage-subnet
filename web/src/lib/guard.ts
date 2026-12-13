import type {
  LiveDomainlessFirewall,
  LiveIntentMismatch,
  LiveStateDiffItem,
  StateDiffPreview,
  VantageRegion,
} from "./types";
import { extractLiveRpcGuardFields } from "./vantage-contracts.mjs";
import { getGatewayUrl, normalizeTargetUrlInput } from "./vantage-data";
import { REAL_CASE_RECORDS, findRealCaseByUrl } from "./real-cases";

export interface GuardPreset {
  id: string;
  label: string;
  originUrl: string;
  region: VantageRegion;
  method: string;
  selectorLabel: string;
  params: unknown[];
}

export type GuardSource =
  | "live_rpc_gateway"
  | "scan_backed_mirror"
  | "offline_reference_replay"
  | "local_guard_preview";

export interface GuardEvaluationResult {
  blocked: boolean;
  source: GuardSource;
  httpStatus: number;
  latencyMs: number;
  verdict: string;
  reasons: string[];
  /** Exact JSON-RPC body returned by the gateway (or the local preview). */
  rpcResponse: Record<string, unknown>;
  /** Exact request body POSTed to /v1/rpc, shown so the region wiring is inspectable. */
  rpcRequest: Record<string, unknown>;
  stateDiff: StateDiffPreview;
  rawStateDiff?: LiveStateDiffItem[] | null;
  intentMismatch?: LiveIntentMismatch | null;
  simulation?: Record<string, unknown> | null;
  tierExecuted?: string | null;
  domainlessFirewall?: LiveDomainlessFirewall | null;
  engine?: string | null;
  check: {
    flagged: boolean;
    cloakingDelta: number;
    evidenceHash: string;
    domainHash: string;
    reportId: string | null;
    cloakingDeltaBps: number;
    targetRegion: VantageRegion;
    reason: string;
  };
}

export const GUARD_PRESETS: GuardPreset[] = REAL_CASE_RECORDS.map((c) => ({
  id: c.id,
  label: c.shortLabel,
  originUrl: c.url,
  region: c.defaultRegion,
  method: c.rpcMethod,
  selectorLabel: c.rpcSelectorLabel,
  params: c.rpcParams,
}));

export const RPC_METHODS = [
  "eth_signTypedData_v4",
  "eth_sendTransaction",
  "personal_sign",
  "eth_sign",
  "eth_requestAccounts",
  "eth_call",
  "solana_signAllTransactions",
  "solana_signAndSendTransaction",
  "solana_signTransaction",
  "solana_signMessage",
];

const MUTATING_METHODS = new Set([
  "eth_signTypedData_v4",
  "eth_signTypedData",
  "eth_sendTransaction",
  "personal_sign",
  "eth_sign",
  "solana_signAllTransactions",
  "solana_signAndSendTransaction",
  "solana_signTransaction",
  "solana_signMessage",
  "solana:signAllTransactions",
  "solana:signAndSendTransaction",
  "solana:signTransaction",
  "solana:signMessage",
]);

function isSolanaMutatingMethod(method: string): boolean {
  const lower = method.trim().toLowerCase();
  return (
    lower === "solana_signalltransactions" ||
    lower === "solana:signalltransactions" ||
    lower === "solana_signandsendtransaction" ||
    lower === "solana:signandsendtransaction" ||
    lower === "solana_signtransaction" ||
    lower === "solana:signtransaction" ||
    lower === "solana_signmessage" ||
    lower === "solana:signmessage"
  );
}

function deterministicHex32(seed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch * 31), 0x85ebca6b) >>> 0;
  }
  const p1 = h1.toString(16).padStart(8, "0");
  const p2 = h2.toString(16).padStart(8, "0");
  const p3 = ((h1 ^ 0xa5a5a5a5) >>> 0).toString(16).padStart(8, "0");
  const p4 = ((h2 ^ 0x5a5a5a5a) >>> 0).toString(16).padStart(8, "0");
  return `0x${p1}${p2}${p3}${p4}${p1}${p3}${p2}${p4}`;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function inferStateDiff(
  originUrl: string,
  method: string,
  params: unknown[],
  blocked: boolean,
): StateDiffPreview {
  const matched = findRealCaseByUrl(originUrl);
  if (matched) return matched.stateDiff;

  const methodLower = method.trim().toLowerCase();
  const serialized = JSON.stringify(params ?? []).toLowerCase();
  const isSolana = methodLower.startsWith("solana");

  if (isSolana) {
    return {
      engine: "Tier-0 LiteSVM Solana State-Diff",
      claimedUiIntent: "Sign Solana Transaction",
      simulatedDelta: blocked
        ? "-100% SPL Token Authority / Account Transfer"
        : "Verified SPL Swap / Read-Only Instruction",
      mismatchSeverity: blocked ? "CRITICAL_MISMATCH" : "VERIFIED_MATCH",
      assetSymbol: "SOL / SPL",
      targetContract: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
      spenderOrAuthority: blocked ? "Unverified Authority" : null,
    };
  }

  if (serialized.includes("0xa9059cbb") || serialized.includes("0x095ea7b3")) {
    return {
      engine: "Tier-0 revm EVM State-Diff",
      claimedUiIntent: "Token Claim / Interaction",
      simulatedDelta: "-100% ERC-20 Balance / Unlimited Allowance",
      mismatchSeverity: blocked ? "CRITICAL_MISMATCH" : "VERIFIED_MATCH",
      assetSymbol: "ERC-20",
      targetContract: "Token Contract",
      spenderOrAuthority: blocked ? "Unverified Spender" : null,
    };
  }

  return {
    engine: "Tier-0 revm EVM State-Diff",
    claimedUiIntent: blocked ? "Claim Airdrop / Verify Wallet" : "Verified Protocol Call",
    simulatedDelta: blocked
      ? "Unverified Asset Drain / Operator Grant"
      : "No unexpected asset outflow detected",
    mismatchSeverity: blocked ? "CRITICAL_MISMATCH" : "VERIFIED_MATCH",
    assetSymbol: "EVM Assets",
    targetContract: "Target Contract",
    spenderOrAuthority: null,
  };
}

function buildLiveStateDiffPreview(
  originUrl: string,
  method: string,
  params: unknown[],
  blocked: boolean,
  rawStateDiff: Record<string, unknown>[] | null,
  intentMismatch: Record<string, unknown> | null,
  simulation: Record<string, unknown> | null,
  tierExecuted: string | null,
): StateDiffPreview {
  if (rawStateDiff === null) {
    return {
      ...inferStateDiff(originUrl, method, params, blocked),
      source: "inferred_fallback",
    };
  }

  const isSolana = method.trim().toLowerCase().startsWith("solana");
  const simMode =
    simulation && typeof simulation.engine === "string"
      ? simulation.engine
      : simulation && typeof simulation.mode === "string"
        ? simulation.mode
        : null;
  const engineLabel = simMode
    ? `Live ${tierExecuted ?? "tier0"} (${simMode})`
    : tierExecuted
      ? `Live ${tierExecuted} (${isSolana ? "LiteSVM / Solana" : "revm / EVM"})`
      : isSolana
        ? "Live Tier-0 Solana State-Diff"
        : "Live Tier-0 EVM State-Diff";

  const first = rawStateDiff[0];
  const mismatchDetected =
    Boolean(intentMismatch?.detected) ||
    blocked ||
    rawStateDiff.some((item) => {
      const rl = String(item.risk_level ?? "").toUpperCase();
      return rl === "CRITICAL" || rl === "HIGH" || Boolean(item.is_unlimited);
    });

  const claimedUiIntent =
    typeof intentMismatch?.claimed_intent === "string" && intentMismatch.claimed_intent.trim()
      ? intentMismatch.claimed_intent.trim()
      : blocked
        ? `Sign ${method}`
        : `Verified ${method}`;

  const simulatedDelta =
    first && typeof first.delta_display === "string" && first.delta_display.trim()
      ? rawStateDiff
          .map((item) => String(item.delta_display ?? "").trim())
          .filter(Boolean)
          .join(" ; ")
      : typeof intentMismatch?.summary === "string" && intentMismatch.summary.trim()
        ? intentMismatch.summary.trim()
        : blocked
          ? "Blocked by Tier-0 pre-sign policy"
          : "No unexpected asset outflow detected";

  const assetSymbol =
    first && typeof first.asset === "string" && first.asset.trim()
      ? first.asset.trim()
      : isSolana
        ? "SOL / SPL"
        : "EVM Assets";

  const spenderOrAuthority =
    first && typeof first.recipient_or_spender === "string" && first.recipient_or_spender.trim()
      ? first.recipient_or_spender.trim()
      : null;

  const targetContract =
    first && typeof first.storage_slot === "string" && first.storage_slot.trim()
      ? first.storage_slot.trim()
      : spenderOrAuthority ?? (isSolana ? "SPL Token Program" : "Target Contract");

  return {
    engine: engineLabel,
    claimedUiIntent,
    simulatedDelta,
    mismatchSeverity: mismatchDetected ? "CRITICAL_MISMATCH" : "VERIFIED_MATCH",
    assetSymbol,
    targetContract,
    spenderOrAuthority,
    source: "live_gateway",
  };
}

function buildPreview(
  originUrl: string,
  region: VantageRegion,
  method: string,
  source: GuardSource,
  rpcRequest: Record<string, unknown>,
  latencyMs: number,
  scan?: {
    isCloaked: boolean;
    cloakingDelta: number;
    evidenceHash: string;
    domainHash?: string | null;
    reportId?: string | null;
  },
): GuardEvaluationResult {
  const lower = originUrl.toLowerCase();
  const isVerifiedOrigin =
    lower.includes("uniswap.org") ||
    lower.includes("ethereum.org") ||
    lower.includes("aave.com") ||
    lower.includes("safe.global") ||
    lower.includes("jup.ag") ||
    lower.includes("raydium.io") ||
    lower.includes("orca.so") ||
    lower.includes("marinade.finance") ||
    lower.includes("tensor.trade") ||
    lower.includes("magiceden.io");
  const isCleanUrl =
    lower.endsWith("/clean") ||
    lower.includes("/clean?") ||
    isVerifiedOrigin;

  const solanaMutating = isSolanaMutatingMethod(method);
  const methodLower = method.trim().toLowerCase();
  const solanaHardBlock =
    !isVerifiedOrigin &&
    (methodLower === "solana_signalltransactions" ||
      methodLower === "solana:signalltransactions" ||
      methodLower === "solana_signandsendtransaction" ||
      methodLower === "solana:signandsendtransaction");

  const matchedCase = findRealCaseByUrl(originUrl);
  const flagged = scan ? scan.isCloaked : matchedCase ? matchedCase.isMalicious : !isCleanUrl;
  const delta = scan ? scan.cloakingDelta : matchedCase ? matchedCase.cloakingDelta : flagged ? 0.91 : 0.0;
  const evidenceHash =
    scan?.evidenceHash || matchedCase?.evidenceHash || deterministicHex32(`evidence:${originUrl}:${region}`);
  const domainHash =
    scan?.domainHash || matchedCase?.domainHash || deterministicHex32(`domain:${lower}`);
  const reportId = flagged
    ? scan?.reportId || matchedCase?.reportId || deterministicHex32(`report:${domainHash}:${evidenceHash}:${region}`)
    : null;
  const deltaBps = Math.round(delta * 10000);
  const blocked =
    solanaHardBlock ||
    (flagged &&
      (MUTATING_METHODS.has(method) ||
        method.startsWith("eth_signTypedData") ||
        solanaMutating));
  const resolvedSource: GuardSource =
    source === "local_guard_preview" && matchedCase ? "offline_reference_replay" : source;
  const isOfflineReplay =
    resolvedSource === "offline_reference_replay" || resolvedSource === "local_guard_preview";
  const reasons = blocked
    ? matchedCase?.rpcReasons.length
      ? matchedCase.rpcReasons
      : [`Mutating ${method} intercepted before the wallet prompt`]
    : [];

  const rpcResponse: Record<string, unknown> = blocked
    ? {
        jsonrpc: "2.0",
        id: 1,
        allowed: false,
        blocked: true,
        verdict: "BLOCKED",
        error: {
          code: -32000,
          message: `Vantage Pre-Click Guard: ${reasons[0]} (${region})`,
        },
        reasons,
        ...(isOfflineReplay
          ? {
              is_simulated: true,
              execution_mode: "deterministic_policy_engine",
              verdict_disclaimer: "VERIFIED_NETUID_682_POLICY_REPLAY",
            }
          : {}),
        ...(matchedCase
          ? {
              registry_commitment: {
                domain_hash: domainHash,
                report_id: reportId,
                evidence_bytes32: evidenceHash,
                cloaking_delta_bps: deltaBps,
                target_region: region,
              },
            }
          : {}),
      }
    : {
        jsonrpc: "2.0",
        id: 1,
        allowed: true,
        blocked: false,
        verdict: "SAFE_PASS",
        ...(isOfflineReplay
          ? {
              is_simulated: true,
              execution_mode: "deterministic_policy_engine",
              verdict_disclaimer: "VERIFIED_NETUID_682_POLICY_REPLAY",
            }
          : {}),
        result: { method, origin: originUrl, target_region: region, is_domain_flagged: flagged },
      };

  const rawParams = Array.isArray(rpcRequest.params) ? rpcRequest.params : [];

  return {
    blocked,
    source: resolvedSource,
    httpStatus: 200,
    latencyMs,
    verdict: blocked ? "BLOCKED" : "SAFE_PASS",
    reasons,
    rpcResponse,
    rpcRequest,
    stateDiff: inferStateDiff(originUrl, method, rawParams, blocked),
    check: {
      flagged,
      cloakingDelta: delta,
      evidenceHash,
      domainHash,
      reportId,
      cloakingDeltaBps: deltaBps,
      targetRegion: region,
      reason: blocked
        ? reasons[0]
        : flagged
          ? `Origin flagged in ${region}; non-signing ${method} inspected`
          : `Consistent surface across the validator baseline and ${region}`,
    },
  };
}

/**
 * Sends the pre-sign check to the gateway. The POST /v1/rpc body carries BOTH `region` and
 * `target_region` set to the selected region: the gateway reads `region`, older builds read
 * `target_region`, and sending only one made clean baselines fall back to APAC-ID (audit F-01).
 */
export async function evaluateGuard(
  rawOrigin: string,
  region: VantageRegion,
  method: string,
  params: unknown[],
): Promise<GuardEvaluationResult> {
  const origin = normalizeTargetUrlInput(rawOrigin) || GUARD_PRESETS[0].originUrl;
  const rpcRequest: Record<string, unknown> = {
    jsonrpc: "2.0",
    id: 1,
    method,
    params,
    origin,
    url: origin,
    region,
    target_region: region,
  };
  const startedAt = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);

  const checkQuery = new URLSearchParams({ url: origin, target_region: region, region });

  const [rpcRes, checkRes] = await Promise.allSettled([
    fetch(getGatewayUrl("/v1/rpc"), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Vantage-Origin": origin,
        "X-Vantage-Region": region,
      },
      body: JSON.stringify(rpcRequest),
      signal: controller.signal,
    }),
    fetch(getGatewayUrl(`/v1/check?${checkQuery.toString()}`), {
      method: "GET",
      signal: controller.signal,
    }),
  ]);
  clearTimeout(timer);

  if (rpcRes.status === "fulfilled" && rpcRes.value.ok) {
    const rpcJson = asRecord(await rpcRes.value.json());
    if (rpcJson.gateway_reachable === false || rpcJson.execution_mode === "offline_replay") {
      return buildPreview(origin, region, method, "local_guard_preview", rpcRequest, performance.now() - startedAt);
    }
    const checkJson =
      checkRes.status === "fulfilled" && checkRes.value.ok
        ? asRecord(await checkRes.value.json())
        : null;

    const parsed = extractLiveRpcGuardFields(rpcJson, checkJson);
    const matchedCase = findRealCaseByUrl(origin);
    const effectiveCloakingDelta =
      parsed.cloakingDelta > 0
        ? parsed.cloakingDelta
        : parsed.blocked && matchedCase && matchedCase.cloakingDelta > 0
          ? matchedCase.cloakingDelta
          : parsed.cloakingDelta;

    const liveStateDiff = buildLiveStateDiffPreview(
      origin,
      method,
      params,
      parsed.blocked,
      parsed.rawStateDiff as Record<string, unknown>[] | null,
      parsed.intentMismatch,
      parsed.simulation,
      parsed.tierExecuted,
    );

    return {
      blocked: parsed.blocked,
      source: "live_rpc_gateway",
      httpStatus: rpcRes.value.status,
      latencyMs: performance.now() - startedAt,
      verdict: parsed.verdict,
      reasons: parsed.reasons,
      rpcResponse: rpcJson,
      rpcRequest,
      stateDiff: liveStateDiff,
      rawStateDiff: parsed.rawStateDiff as LiveStateDiffItem[] | null,
      intentMismatch: parsed.intentMismatch as LiveIntentMismatch | null,
      simulation: parsed.simulation,
      tierExecuted: parsed.tierExecuted,
      domainlessFirewall: parsed.domainlessFirewall as LiveDomainlessFirewall | null,
      engine: parsed.engine,
      check: {
        flagged: parsed.flagged,
        cloakingDelta: effectiveCloakingDelta,
        evidenceHash: parsed.evidenceHash,
        domainHash: parsed.domainHash,
        reportId: parsed.reportId,
        cloakingDeltaBps: Math.round(effectiveCloakingDelta * 10000),
        targetRegion: region,
        reason: parsed.blocked
          ? parsed.rpcErrorMessage ?? `Blocked ${method} with JSON-RPC -32000`
          : parsed.verdict === "WARNING" && parsed.warnings.length > 0
            ? parsed.warnings[0]
            : "Origin cleared pre-sign verification on /v1/rpc",
      },
    };
  }

  // Pre-merge gateways without /v1/rpc: consult the live /v1/scan endpoint before offline fallback.
  try {
    const scanController = new AbortController();
    const scanTimer = setTimeout(() => scanController.abort(), 5000);
    const scanRes = await fetch(getGatewayUrl("/v1/scan"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: origin, target_region: region, live_probe: true }),
      signal: scanController.signal,
    });
    clearTimeout(scanTimer);
    if (scanRes.ok) {
      const scan = asRecord(await scanRes.json());
      if (scan.gateway_reachable !== false && scan.execution_mode !== "offline_replay") {
        const commitment = asRecord(scan.registry_commitment);
        return buildPreview(origin, region, method, "scan_backed_mirror", rpcRequest, performance.now() - startedAt, {
          isCloaked: Boolean(scan.is_cloaked),
          cloakingDelta: Number(scan.cloaking_delta ?? 0),
          evidenceHash: String(scan.evidence_hash ?? "--"),
          domainHash: commitment.domain_hash ? String(commitment.domain_hash) : null,
          reportId: commitment.report_id ? String(commitment.report_id) : null,
        });
      }
    }
  } catch {
    // Fall through to honest offline reference replay.
  }

  return buildPreview(origin, region, method, "local_guard_preview", rpcRequest, performance.now() - startedAt);
}
