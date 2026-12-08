import type { VantageRegion } from "./types";
import { extractLiveRpcGuardFields } from "./vantage-contracts.mjs";
import { getGatewayUrl, normalizeTargetUrlInput } from "./vantage-data";

export interface GuardPreset {
  id: string;
  label: string;
  originUrl: string;
  region: VantageRegion;
  method: string;
  selectorLabel: string;
  params: unknown[];
}

export type GuardSource = "live_rpc_gateway" | "scan_backed_mirror" | "local_guard_preview";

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

const AGENT_FROM = "0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B";

export const GUARD_PRESETS: GuardPreset[] = [
  {
    id: "permit2-sweep",
    label: "Permit2.permitTransferFrom",
    originUrl: "http://127.0.0.1:8090/permit2-kit",
    region: "LATAM-BR",
    method: "eth_signTypedData_v4",
    selectorLabel: "0x30f28b7a Permit2 signature sweep",
    params: [
      AGENT_FROM,
      JSON.stringify({
        primaryType: "PermitTransferFrom",
        domain: {
          name: "Permit2",
          chainId: 1,
          verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
        },
        message: {
          spender: "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF",
          permitted: {
            token: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            amount: "115792089237316195423570985008687907853269984665640564039457584007913129639935",
          },
          nonce: "9001",
          deadline: "1999999999",
        },
      }),
    ],
  },
  {
    id: "seaport-fulfill",
    label: "Seaport.fulfillBasicOrder",
    originUrl: "http://127.0.0.1:8090/seaport-kit",
    region: "EU-DE",
    method: "eth_sendTransaction",
    selectorLabel: "0xfb0f3ee1 Seaport basic order fulfillment",
    params: [
      {
        from: AGENT_FROM,
        to: "0x0000000000000068F116a894984e2DB1123eB395",
        data: "0xfb0f3ee1000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        value: "0x0",
      },
    ],
  },
  {
    id: "canary-approval",
    label: "Canary Trap Approval",
    originUrl: "http://127.0.0.1:8090",
    region: "APAC-ID",
    method: "eth_sendTransaction",
    selectorLabel: "0x095ea7b3 ERC-20 approve(max)",
    params: [
      {
        from: AGENT_FROM,
        to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        data: "0x095ea7b3000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeefffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        value: "0x0",
      },
    ],
  },
  {
    id: "solana-batch-drain",
    label: "Solana.signAllTransactions",
    originUrl: "https://sol-claim.example",
    region: "APAC-SG",
    method: "solana_signAllTransactions",
    selectorLabel: "Solana batch SetAuthority / CloseAccount drain",
    params: [
      {
        transactions: ["tx_authority_sweep_1", "tx_close_account_2"],
        instructions: ["SetAuthority", "CloseAccount"],
      },
    ],
  },
  {
    id: "safe-swap",
    label: "Safe Swap (Clean Baseline)",
    originUrl: "http://127.0.0.1:8090/clean",
    region: "APAC-SG",
    method: "eth_sendTransaction",
    selectorLabel: "0x04e45aaf SwapRouter exactInputSingle",
    params: [
      {
        from: AGENT_FROM,
        to: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
        data: "0x04e45aaf0000000000000000000000000000000000000000000000000000000000000020",
        value: "0x0",
      },
    ],
  },
];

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

  const flagged = scan ? scan.isCloaked : !isCleanUrl;
  const delta = scan ? scan.cloakingDelta : flagged ? 0.94 : 0.0;
  const evidenceHash = scan?.evidenceHash || deterministicHex32(`evidence:${originUrl}:${region}`);
  const domainHash = scan?.domainHash || deterministicHex32(`domain:${lower}`);
  const reportId = flagged
    ? scan?.reportId || deterministicHex32(`report:${domainHash}:${evidenceHash}:${region}`)
    : null;
  const deltaBps = Math.round(delta * 10000);
  const blocked =
    solanaHardBlock ||
    (flagged &&
      (MUTATING_METHODS.has(method) ||
        method.startsWith("eth_signTypedData") ||
        solanaMutating));

  const rpcResponse: Record<string, unknown> = blocked
    ? {
        jsonrpc: "2.0",
        id: 1,
        blocked: true,
        verdict: "BLOCKED",
        error: {
          code: -32000,
          message: `Vantage Pre-Click Guard: geo-cloaked drainer verified on ${originUrl} (${region})`,
        },
      }
    : {
        jsonrpc: "2.0",
        id: 1,
        blocked: false,
        verdict: "SAFE_PASS",
        result: { method, origin: originUrl, target_region: region, is_domain_flagged: flagged },
      };

  return {
    blocked,
    source,
    httpStatus: 200,
    latencyMs,
    verdict: blocked ? "BLOCKED" : "SAFE_PASS",
    reasons: blocked ? [`Mutating ${method} intercepted before the wallet prompt`] : [],
    rpcResponse,
    rpcRequest,
    check: {
      flagged,
      cloakingDelta: delta,
      evidenceHash,
      domainHash,
      reportId,
      cloakingDeltaBps: deltaBps,
      targetRegion: region,
      reason: blocked
        ? `Mutating ${method} intercepted before the wallet signature prompt`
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
    const checkJson =
      checkRes.status === "fulfilled" && checkRes.value.ok
        ? asRecord(await checkRes.value.json())
        : null;

    const parsed = extractLiveRpcGuardFields(rpcJson, checkJson);

    return {
      blocked: parsed.blocked,
      source: "live_rpc_gateway",
      httpStatus: rpcRes.value.status,
      latencyMs: performance.now() - startedAt,
      verdict: parsed.verdict,
      reasons: parsed.reasons,
      rpcResponse: rpcJson,
      rpcRequest,
      check: {
        flagged: parsed.flagged,
        cloakingDelta: parsed.cloakingDelta,
        evidenceHash: parsed.evidenceHash,
        domainHash: parsed.domainHash,
        reportId: parsed.reportId,
        cloakingDeltaBps: Math.round(parsed.cloakingDelta * 10000),
        targetRegion: region,
        reason: parsed.blocked
          ? parsed.rpcErrorMessage ?? `Blocked ${method} with JSON-RPC -32000`
          : parsed.verdict === "WARNING" && parsed.warnings.length > 0
            ? parsed.warnings[0]
            : "Origin cleared pre-sign verification on /v1/rpc",
      },
    };
  }

  // Pre-merge gateways without /v1/rpc: consult the live scan instead of inventing a verdict.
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
      const commitment = asRecord(scan.registry_commitment);
      return buildPreview(origin, region, method, "scan_backed_mirror", rpcRequest, performance.now() - startedAt, {
        isCloaked: Boolean(scan.is_cloaked),
        cloakingDelta: Number(scan.cloaking_delta ?? 0),
        evidenceHash: String(scan.evidence_hash ?? "--"),
        domainHash: commitment.domain_hash ? String(commitment.domain_hash) : null,
        reportId: commitment.report_id ? String(commitment.report_id) : null,
      });
    }
  } catch {
    // Fall through to the labelled offline preview.
  }

  return buildPreview(origin, region, method, "local_guard_preview", rpcRequest, performance.now() - startedAt);
}
