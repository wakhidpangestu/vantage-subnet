import type {
  LiveDomainlessFirewall,
  LiveIntentMismatch,
  LiveStateDiffItem,
  StateDiffPreview,
  VantageRegion,
} from "./types";
import { extractLiveRpcGuardFields, hasRpcGuardDecision } from "./vantage-contracts.mjs";
import { getGatewayUrl, normalizeTargetUrlInput } from "./vantage-data";
import { liveSiteAnswer, offlineGuardAnswer } from "./offline-guard.mjs";
import { type RealCaseRecord, REAL_CASE_RECORDS, findRealCaseByUrl } from "./real-cases";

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
  /** Hand-written demo case. No site was opened. */
  | "synthetic_demo"
  /** Gateway off: only the two public phishing lists were read. */
  | "public_lists";

export interface GuardEvaluationResult {
  blocked: boolean;
  source: GuardSource;
  httpStatus: number;
  latencyMs: number;
  verdict: string;
  reasons: string[];
  /** Exact JSON-RPC body returned by the gateway, or the example body of a demo case. */
  rpcResponse: Record<string, unknown>;
  /** Exact request body POSTed to /v1/rpc, shown so the region wiring is inspectable. */
  rpcRequest: Record<string, unknown>;
  /** Null when nothing was simulated. */
  stateDiff: StateDiffPreview | null;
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

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function buildLiveStateDiffPreview(
  method: string,
  blocked: boolean,
  rawStateDiff: Record<string, unknown>[] | null,
  intentMismatch: Record<string, unknown> | null,
  simulation: Record<string, unknown> | null,
  tierExecuted: string | null,
): StateDiffPreview | null {
  if (rawStateDiff === null) return null;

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

function isMutating(method: string): boolean {
  return (
    MUTATING_METHODS.has(method) ||
    method.startsWith("eth_signTypedData") ||
    isSolanaMutatingMethod(method)
  );
}

/** Result of a hand-written demo case. Labeled synthetic everywhere it is shown. */
function buildDemoResult(
  demo: RealCaseRecord,
  region: VantageRegion,
  method: string,
  rpcRequest: Record<string, unknown>,
  latencyMs: number,
): GuardEvaluationResult {
  const blocked = demo.isMalicious && isMutating(method);
  const reasons = blocked ? demo.rpcReasons : [];
  const label = {
    is_simulated: true,
    execution_mode: "synthetic_demo",
    verdict_disclaimer: "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT",
  };
  return {
    blocked,
    source: "synthetic_demo",
    httpStatus: 200,
    latencyMs,
    verdict: blocked ? "BLOCKED" : demo.isMalicious ? "WARNING" : "SAFE_PASS",
    reasons,
    rpcResponse: blocked
      ? {
          jsonrpc: "2.0",
          id: 1,
          allowed: false,
          blocked: true,
          verdict: "BLOCKED",
          error: { code: -32000, message: `Vantage Pre-Click Guard: ${reasons.join("; ")}` },
          reasons,
          ...label,
        }
      : { jsonrpc: "2.0", id: 1, allowed: true, blocked: false, ...label },
    rpcRequest,
    stateDiff: demo.stateDiff,
    check: {
      flagged: demo.isMalicious,
      cloakingDelta: demo.cloakingDelta,
      evidenceHash: demo.evidenceHash,
      domainHash: demo.domainHash,
      reportId: demo.reportId,
      cloakingDeltaBps: Math.round(demo.cloakingDelta * 10000),
      targetRegion: region,
      reason: blocked
        ? reasons[0]
        : demo.isMalicious
          ? `This demo site is malicious, but ${method} signs nothing, so it is not blocked.`
          : "Demo of a normal page: both views match and the swap does what it says.",
    },
  };
}

/** The gateway gave no answer: a demo case replays, any other site gets the public-list answer. */
function buildOfflineResult(
  origin: string,
  region: VantageRegion,
  method: string,
  rpcRequest: Record<string, unknown>,
  rpcResponse: Record<string, unknown>,
  check: Record<string, unknown> | null,
  latencyMs: number,
): GuardEvaluationResult {
  const demo = findRealCaseByUrl(origin);
  if (demo) return buildDemoResult(demo, region, method, rpcRequest, latencyMs);
  const answer = offlineGuardAnswer(check, isMutating(method));
  return {
    blocked: answer.blocked,
    source: "public_lists",
    httpStatus: 200,
    latencyMs,
    verdict: answer.verdict,
    reasons: answer.blocked ? [answer.reason] : [],
    rpcResponse,
    rpcRequest,
    stateDiff: null,
    check: {
      flagged: answer.flagged,
      cloakingDelta: 0,
      evidenceHash: "--",
      domainHash: "--",
      reportId: null,
      cloakingDeltaBps: 0,
      targetRegion: region,
      reason: answer.reason,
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
  const checkJson =
    checkRes.status === "fulfilled" && checkRes.value.ok
      ? asRecord(await checkRes.value.json().catch(() => null))
      : null;
  const offline = (body: Record<string, unknown>) =>
    buildOfflineResult(origin, region, method, rpcRequest, body, checkJson, performance.now() - startedAt);

  if (rpcRes.status === "fulfilled" && rpcRes.value.ok) {
    const rpcJson = asRecord(await rpcRes.value.json().catch(() => null));
    if (rpcJson.gateway_reachable === false || rpcJson.execution_mode === "offline_replay") {
      return offline(rpcJson);
    }

    if (!hasRpcGuardDecision(rpcJson)) {
      return offline({ gateway_reachable: true, detail: "POST /v1/rpc returned no readable decision." });
    }

    const parsed = extractLiveRpcGuardFields(rpcJson, checkJson);
    const liveStateDiff = buildLiveStateDiffPreview(
      method,
      parsed.blocked,
      parsed.rawStateDiff as Record<string, unknown>[] | null,
      parsed.intentMismatch,
      parsed.simulation,
      parsed.tierExecuted,
    );

    // The gateway judges the transaction, `/v1/check` the site: a listed site is blocked either way,
    // and a site that no miner has opened is not shown as cleared.
    const site = parsed.blocked ? null : liveSiteAnswer(checkJson, isMutating(method));

    return {
      blocked: parsed.blocked || Boolean(site?.blocked),
      source: "live_rpc_gateway",
      httpStatus: rpcRes.value.status,
      latencyMs: performance.now() - startedAt,
      verdict: site?.verdict ?? parsed.verdict,
      reasons: site?.blocked ? [site.reason] : parsed.reasons,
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
        cloakingDelta: parsed.cloakingDelta,
        evidenceHash: parsed.evidenceHash,
        domainHash: parsed.domainHash,
        reportId: parsed.reportId,
        cloakingDeltaBps: Math.round(parsed.cloakingDelta * 10000),
        targetRegion: region,
        reason: site
          ? site.reason
          : parsed.blocked
            ? parsed.rpcErrorMessage ?? `Blocked ${method} with JSON-RPC -32000`
            : parsed.verdict === "WARNING" && parsed.warnings.length > 0
              ? parsed.warnings[0]
              : "The gateway found nothing to block in this request, and the last scan of this site was clean.",
      },
    };
  }

  return offline({ gateway_reachable: false, detail: "The gateway did not answer POST /v1/rpc." });
}
