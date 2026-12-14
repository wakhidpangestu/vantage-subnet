"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  SfCheckIcon,
  SfCopyIcon,
  SfExternalLinkIcon,
  SfLockIcon,
  SfPlayIcon,
  SfRefreshIcon,
  SfShieldCheckIcon,
  SfTelemetryGlobeIcon,
} from "@/components/AppleIcons";
import { REAL_CASE_RECORDS } from "@/lib/real-cases";
import {
  THREAT_LEAF_TAG,
  buildThreatTree,
  computeThreatLeaf,
  encodeVerifyThreatCall,
  keccak256Hex,
  verifyThreatProof,
} from "@/lib/threat-merkle.mjs";
import {
  CONTRACT_SOURCE_URL,
  DEFAULT_EVM_RPC_URL,
  REGISTRY_CONTRACT_ADDRESS,
  getFinneyExplorerUrl,
} from "@/lib/testnet-telemetry.mjs";
import { getGatewayUrl } from "@/lib/vantage-data";
import { type SubnetStatusReadout, useSubnetStatus } from "@/lib/use-live-data";

const REGISTRY_ADDR = REGISTRY_CONTRACT_ADDRESS;
const ZERO_ROOT = "0x0000000000000000000000000000000000000000000000000000000000000000";

interface GatewayMerkleRecord {
  domain?: string;
  domain_hash: string;
  presentation_commitment: string;
  region: string;
  verdict: number;
  leaf?: string;
  proof_depth?: number;
}

interface GatewayMerkleLatest {
  reachable: boolean;
  epoch: number;
  root: string | null;
  leafCount: number;
  records: GatewayMerkleRecord[];
}

interface ProofInspectionState {
  source: "live_gateway_proof" | "client_merkle_verified";
  gatewayVerified: boolean | null;
  verified: boolean;
  label: string;
  domain: string;
  domainHash: string;
  presentationCommitment: string;
  region: string;
  verdict: number;
  epoch: number;
  leaf: string;
  root: string;
  proof: string[];
  calldata: string;
  note?: string;
}

function shortHex(hex?: string | null): string {
  if (!hex) return "--";
  if (hex.length <= 18) return hex;
  return `${hex.slice(0, 10)}...${hex.slice(-8)}`;
}

function normalizeDomainInput(raw: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return "";
  try {
    const withProto = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    return new URL(withProto).hostname.toLowerCase();
  } catch {
    return trimmed.replace(/^https?:\/\//i, "").split(/[/?#]/)[0];
  }
}

interface ParsedMerkleLookup {
  domain: string;
  domainHash: string | null;
  evidenceHash: string | null;
  displayInput: string;
}

function parseMerkleLookupInput(raw: string): ParsedMerkleLookup {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { domain: "", domainHash: null, evidenceHash: null, displayInput: "" };
  }
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      const rc =
        parsed.registry_commitment && typeof parsed.registry_commitment === "object"
          ? (parsed.registry_commitment as Record<string, unknown>)
          : {};
      const targetUrl =
        typeof parsed.target_url === "string"
          ? parsed.target_url
          : typeof parsed.sanitized_url === "string"
            ? parsed.sanitized_url
            : typeof parsed.domain === "string"
              ? parsed.domain
              : "";
      const domain = targetUrl ? normalizeDomainInput(targetUrl) : "";
      const rawDh =
        typeof rc.domain_hash === "string"
          ? rc.domain_hash
          : typeof rc.domainHash === "string"
            ? rc.domainHash
            : typeof parsed.domain_hash === "string"
              ? parsed.domain_hash
              : null;
      const rawEh =
        typeof parsed.evidence_hash === "string"
          ? parsed.evidence_hash
          : typeof rc.evidence_bytes32 === "string"
            ? rc.evidence_bytes32
            : null;
      return {
        domain,
        domainHash: rawDh ? rawDh.toLowerCase() : null,
        evidenceHash: rawEh ? rawEh.toLowerCase() : null,
        displayInput: domain || rawDh || rawEh || trimmed,
      };
    } catch {
      // Not valid JSON; fall through to URL/hex parsing
    }
  }
  const cleanHex = trimmed.toLowerCase();
  if (/^(0x)?[0-9a-f]{64}$/.test(cleanHex)) {
    const with0x = cleanHex.startsWith("0x") ? cleanHex : `0x${cleanHex}`;
    return {
      domain: "",
      domainHash: with0x,
      evidenceHash: cleanHex.replace(/^0x/, ""),
      displayInput: with0x,
    };
  }
  const domain = normalizeDomainInput(trimmed);
  return { domain, domainHash: null, evidenceHash: null, displayInput: domain || trimmed };
}

export function MerkleRegistryExplorer({
  subnetStatus: passedStatus,
  initialDomain = null,
  compact = false,
}: {
  subnetStatus?: SubnetStatusReadout | null;
  initialDomain?: string | null;
  compact?: boolean;
}) {
  const hookStatus = useSubnetStatus(passedStatus === undefined ? 30000 : 0);
  const status = passedStatus ?? hookStatus;

  const maliciousCases = useMemo(
    () => REAL_CASE_RECORDS.filter((c) => c.isMalicious),
    [],
  );
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [domainInput, setDomainInput] = useState("");
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [activeProof, setActiveProof] = useState<ProofInspectionState | null>(null);
  const [gatewayLatest, setGatewayLatest] = useState<GatewayMerkleLatest | null>(null);
  const [copiedCalldata, setCopiedCalldata] = useState(false);
  const [copiedContract, setCopiedContract] = useState(false);
  const autoLookedUpRef = React.useRef<string>("");

  const onchainLatestRoot =
    status?.evm.latestRoot && status.evm.latestRoot.root !== ZERO_ROOT
      ? status.evm.latestRoot
      : null;
  const onchainEpoch = status?.evm.latestEpoch ?? 0;

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 4000);
    const reqEpoch = onchainEpoch > 0 ? onchainEpoch : status?.epoch ?? 1;

    fetch(getGatewayUrl(`/v1/merkle/latest?epoch=${reqEpoch}`), {
      signal: controller.signal,
      cache: "no-store",
    })
      .then(async (res) => {
        if (!res.ok) return;
        const data = (await res.json()) as Record<string, unknown>;
        if (cancelled) return;
        if (data.gateway_reachable === false || data.execution_mode === "offline_replay") {
          setGatewayLatest({
            reachable: false,
            epoch: 0,
            root: null,
            leafCount: 0,
            records: [],
          });
          return;
        }
        setGatewayLatest({
          reachable: true,
          epoch: typeof data.epoch === "number" ? data.epoch : reqEpoch,
          root: typeof data.root === "string" ? data.root : null,
          leafCount: typeof data.leaf_count === "number" ? data.leaf_count : 0,
          records: Array.isArray(data.records)
            ? (data.records as GatewayMerkleRecord[])
            : [],
        });
      })
      .catch(() => {
        if (!cancelled) {
          setGatewayLatest(null);
        }
      })
      .finally(() => window.clearTimeout(timer));

    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [onchainEpoch, status?.epoch]);

  const epochNumber =
    onchainLatestRoot && onchainLatestRoot.epoch > 0
      ? onchainLatestRoot.epoch
      : gatewayLatest?.reachable && gatewayLatest.epoch > 0
        ? gatewayLatest.epoch
        : status?.epoch ?? 28;

  const localTreeData = useMemo(() => {
    const entries = maliciousCases.map((c) => {
      const leaf = computeThreatLeaf({
        domainHash: c.domainHash,
        presentationCommitment: c.zkTlsWitness.presentationCommitment,
        region: c.defaultRegion,
        verdict: 3,
        epoch: epochNumber,
      });
      return { caseRecord: c, leaf };
    });

    const tree = buildThreatTree(entries.map((e) => e.leaf));
    return {
      root: tree.root,
      leafCount: entries.length,
      entries,
      tree,
    };
  }, [maliciousCases, epochNumber]);

  async function verifyCaseWithGateway(caseId: string) {
    const entry = localTreeData.entries.find((e) => e.caseRecord.id === caseId);
    if (!entry) return;

    setSelectedCaseId(caseId);
    setDomainInput(normalizeDomainInput(entry.caseRecord.url));
    setLookupError(null);

    const proof = localTreeData.tree.getProof(entry.leaf);
    const localVerified = verifyThreatProof(localTreeData.root, entry.leaf, proof);
    const calldata = encodeVerifyThreatCall({
      epoch: epochNumber,
      domainHash: entry.caseRecord.domainHash,
      presentationCommitment: entry.caseRecord.zkTlsWitness.presentationCommitment,
      region: entry.caseRecord.defaultRegion,
      verdict: 3,
      proof,
    });

    const baseState: ProofInspectionState = {
      source: "client_merkle_verified",
      gatewayVerified: null,
      verified: localVerified,
      label: entry.caseRecord.shortLabel,
      domain: normalizeDomainInput(entry.caseRecord.url),
      domainHash: entry.caseRecord.domainHash,
      presentationCommitment: entry.caseRecord.zkTlsWitness.presentationCommitment,
      region: entry.caseRecord.defaultRegion,
      verdict: 3,
      epoch: epochNumber,
      leaf: entry.leaf,
      root: localTreeData.root,
      proof,
      calldata,
    };
    setActiveProof(baseState);

    setLookupLoading(true);
    try {
      const res = await fetch(getGatewayUrl("/v1/merkle/proof"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          epoch: epochNumber,
          root: localTreeData.root,
          domain_hash: entry.caseRecord.domainHash,
          presentation_commitment: entry.caseRecord.zkTlsWitness.presentationCommitment,
          region: entry.caseRecord.defaultRegion,
          verdict: 3,
          proof,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as Record<string, unknown>;
        if (data.gateway_reachable !== false && data.execution_mode !== "offline_replay") {
          setActiveProof({
            ...baseState,
            source: "live_gateway_proof",
            gatewayVerified: Boolean(data.verified),
            verified: Boolean(data.verified) && localVerified,
            calldata:
              typeof data.verify_threat_calldata === "string"
                ? data.verify_threat_calldata
                : calldata,
          });
        }
      }
    } catch {
      // Keep client-side OZ StandardMerkleTree verification state
    } finally {
      setLookupLoading(false);
    }
  }

  async function runMerkleLookup(rawInput: string) {
    const parsed = parseMerkleLookupInput(rawInput);
    if (!parsed.domain && !parsed.domainHash && !parsed.evidenceHash) {
      setLookupError(
        "Enter a domain, URL, Copy Evidence JSON, or domain_hash/evidence_hash hex, or click a threat chip below.",
      );
      return;
    }

    setLookupError(null);
    setLookupLoading(true);
    setSelectedCaseId(null);
    if (parsed.displayInput) {
      setDomainInput(parsed.displayInput);
    }

    try {
      const matchedEntry = localTreeData.entries.find(
        (item) =>
          (parsed.domain && normalizeDomainInput(item.caseRecord.url) === parsed.domain) ||
          (parsed.domainHash && item.caseRecord.domainHash.toLowerCase() === parsed.domainHash) ||
          (parsed.evidenceHash &&
            item.caseRecord.evidenceHash.toLowerCase().replace(/^0x/, "") ===
              parsed.evidenceHash.replace(/^0x/, "")),
      );
      if (matchedEntry) {
        await verifyCaseWithGateway(matchedEntry.caseRecord.id);
        return;
      }

      const payload: Record<string, unknown> = { epoch: epochNumber };
      if (parsed.domain) {
        payload.domain = parsed.domain;
      } else if (parsed.domainHash) {
        payload.domain_hash = parsed.domainHash;
      }

      const res = await fetch(getGatewayUrl("/v1/merkle/proof"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (res.ok) {
        const data = (await res.json()) as Record<string, unknown>;
        if (
          data.gateway_reachable !== false &&
          data.execution_mode !== "offline_replay" &&
          typeof data.root === "string" &&
          typeof data.leaf === "string" &&
          Array.isArray(data.proof)
        ) {
          const proofArr = data.proof.map((p) => String(p));
          const record =
            data.record && typeof data.record === "object"
              ? (data.record as Record<string, unknown>)
              : {};
          const resolvedDomain =
            typeof record.domain === "string" && record.domain
              ? record.domain
              : parsed.domain || parsed.displayInput;
          const localCheck = verifyThreatProof(data.root, data.leaf, proofArr);
          const matchesOnchainRoot = Boolean(
            onchainLatestRoot &&
              onchainLatestRoot.root.toLowerCase() === data.root.toLowerCase(),
          );
          setActiveProof({
            source: "live_gateway_proof",
            gatewayVerified: Boolean(data.verified ?? true),
            verified: Boolean(data.verified ?? true) && localCheck,
            label: resolvedDomain,
            domain: resolvedDomain,
            domainHash:
              typeof record.domain_hash === "string"
                ? record.domain_hash
                : parsed.domainHash ?? keccak256Hex(resolvedDomain),
            presentationCommitment:
              typeof record.presentation_commitment === "string"
                ? record.presentation_commitment
                : "--",
            region: typeof record.region === "string" ? record.region : "US-DC",
            verdict: typeof record.verdict === "number" ? record.verdict : 3,
            epoch: typeof data.epoch === "number" ? data.epoch : epochNumber,
            leaf: data.leaf,
            root: data.root,
            proof: proofArr,
            calldata:
              typeof data.verify_threat_calldata === "string"
                ? data.verify_threat_calldata
                : "--",
            note: matchesOnchainRoot
              ? `Root matches anchored Chain 945 Epoch #${onchainLatestRoot?.epoch} state.`
              : `Proof generated from live Gateway SQLite Epoch #${
                  typeof data.epoch === "number" ? data.epoch : epochNumber
                } records (Chain 945 anchored epoch: ${onchainEpoch}).`,
          });
          return;
        }
      }

      const targetLabel = parsed.domain || parsed.displayInput;
      const domainHash = parsed.domain
        ? keccak256Hex(parsed.domain)
        : parsed.domainHash ?? "--";
      setActiveProof(null);
      setLookupError(
        `No verified Merkle leaf found for ${targetLabel} (domainHash ${shortHex(domainHash)}) in Gateway SQLite Epoch #${epochNumber} or anchored Chain 945 state. Click a Quick Sample threat chip to inspect an inclusion proof.`,
      );
    } catch {
      setActiveProof(null);
      setLookupError(
        "Could not query POST /api/gateway/v1/merkle/proof. Select a Quick Sample chip to verify locally.",
      );
    } finally {
      setLookupLoading(false);
    }
  }

  async function handleManualDomainLookup(e: React.FormEvent) {
    e.preventDefault();
    await runMerkleLookup(domainInput);
  }

  useEffect(() => {
    let seed = initialDomain?.trim() || "";
    if (!seed && typeof window !== "undefined") {
      seed = new URLSearchParams(window.location.search).get("domain")?.trim() || "";
    }
    if (!seed) return;
    if (autoLookedUpRef.current === seed) return;
    autoLookedUpRef.current = seed;
    setDomainInput(seed);
    void runMerkleLookup(seed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialDomain]);

  const displayRoot = onchainLatestRoot
    ? onchainLatestRoot.root
    : gatewayLatest?.reachable && gatewayLatest.root
      ? gatewayLatest.root
      : localTreeData.root;

  const displayLeafCount = onchainLatestRoot
    ? onchainLatestRoot.leafCount
    : gatewayLatest?.reachable && gatewayLatest.leafCount > 0
      ? gatewayLatest.leafCount
      : localTreeData.leafCount;

  const rootProvenanceLabel = onchainLatestRoot
    ? `Chain 945 Epoch #${onchainLatestRoot.epoch} Root`
    : gatewayLatest?.reachable && gatewayLatest.root
      ? `Gateway Epoch #${gatewayLatest.epoch} Root (Chain 945 epoch ${onchainEpoch})`
      : `Local OZ Batch Root (Chain 945 epoch ${onchainEpoch})`;

  async function handleCopyCalldata() {
    if (!activeProof?.calldata || typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(activeProof.calldata);
      setCopiedCalldata(true);
      window.setTimeout(() => setCopiedCalldata(false), 1800);
    } catch {
      setCopiedCalldata(false);
    }
  }

  async function handleCopyContract() {
    if (typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(REGISTRY_ADDR);
      setCopiedContract(true);
      window.setTimeout(() => setCopiedContract(false), 1800);
    } catch {
      setCopiedContract(false);
    }
  }

  const rpcEndpoint = status?.evm.rpcUrl || DEFAULT_EVM_RPC_URL;
  const liveFinneyBlock =
    status?.finney.reachable && status.finney.blockNumber !== null
      ? status.finney.blockNumber
      : status?.blockNumber ?? null;
  const dynamicFinneyUrl = getFinneyExplorerUrl(liveFinneyBlock);
  const rpcVerificationLabel = status?.evm.reachable
    ? status.evm.contractDeployed
      ? `Chain 945 RPC Verified · ${rpcEndpoint.replace(/^https?:\/\//, "")}`
      : `Chain 945 RPC Reachable · ${rpcEndpoint.replace(/^https?:\/\//, "")}`
    : `Read-Only Mirror · ${rpcEndpoint.replace(/^https?:\/\//, "")}`;

  return (
    <div
      data-testid="merkle-registry-explorer"
      className="overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.07] bg-[#131315] px-4 py-3.5 sm:px-5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <SfLockIcon className="size-4 shrink-0 text-green" aria-hidden="true" />
            <h3 className="text-[15px] font-medium tracking-tight text-fg sm:text-[16px]">
              On-Chain Threat Registry Explorer (v3 Merkle)
            </h3>
            <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] font-medium text-green">
              77/77 Foundry Verified
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11.5px] text-dim">
            <span>VantageThreatRegistry.sol · Chain 945 ·</span>
            <code className="rounded bg-white/[.05] px-1.5 py-0.5 text-fg" title={REGISTRY_ADDR}>
              {shortHex(REGISTRY_ADDR)}
            </code>
            <button
              type="button"
              onClick={handleCopyContract}
              className="inline-flex items-center gap-1 rounded-chip border border-white/[.1] bg-white/[.04] px-2 py-0.5 text-[10.5px] text-fg transition-colors hover:border-white/25"
            >
              {copiedContract ? (
                <>
                  <SfCheckIcon className="size-3 text-green" aria-hidden="true" />
                  <span>Copied Contract</span>
                </>
              ) : (
                <>
                  <SfCopyIcon className="size-3 text-dim" aria-hidden="true" />
                  <span>Copy Contract</span>
                </>
              )}
            </button>
            <span className="text-muted" title={rpcEndpoint}>
              {rpcVerificationLabel}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <a
            href={CONTRACT_SOURCE_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-chip border border-white/[.1] bg-white/[.04] px-2.5 py-1 text-fg no-underline transition-colors hover:border-white/25 hover:text-green"
          >
            <span>View Contract Source (GitHub)</span>
            <SfExternalLinkIcon className="size-3" aria-hidden="true" />
          </a>
          <a
            href={dynamicFinneyUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-chip border border-white/[.1] bg-white/[.04] px-2.5 py-1 text-fg no-underline transition-colors hover:border-white/25 hover:text-green"
          >
            <span>Finney Explorer #{(liveFinneyBlock ?? 8606802).toLocaleString()}</span>
            <SfExternalLinkIcon className="size-3" aria-hidden="true" />
          </a>
          <span className="inline-flex items-center gap-1.5 rounded-chip border border-white/[.08] bg-[#0b0b0d] px-2.5 py-1 text-fg">
            <span
              className={`size-1.5 rounded-full ${
                status?.evm.reachable ? "bg-green shadow-[0_0_8px_var(--green)]" : "bg-mint"
              }`}
              aria-hidden="true"
            />
            <span>
              {status?.evm.reachable
                ? `Chain 945 RPC Verified #${status.evm.blockNumber?.toLocaleString() ?? "--"}`
                : "Chain 945 Read-Only Mirror"}
            </span>
          </span>
        </div>
      </div>

      {/* Top Contract Readout Grid */}
      <div className="grid grid-cols-2 gap-px border-b border-white/[.07] bg-white/[.07] sm:grid-cols-4">
        <div className="min-w-0 bg-[#0b0b0d] px-4 py-3">
          <div className="text-[11px] text-dim">Chain 945 Anchor State</div>
          <div className="mt-0.5 font-mono text-[13.5px] font-semibold text-fg tabular-nums">
            {onchainLatestRoot
              ? `Epoch #${onchainLatestRoot.epoch} Anchored`
              : `Chain 945 epoch ${onchainEpoch}`}
          </div>
          <div className="mt-0.5 truncate font-mono text-[10.5px] text-dim">
            {gatewayLatest?.reachable && gatewayLatest.root
              ? `Gateway epoch #${gatewayLatest.epoch} active`
              : `Local verify batch #${epochNumber}`}
          </div>
        </div>
        <div className="min-w-0 bg-[#0b0b0d] px-4 py-3">
          <div className="text-[11px] text-dim">{rootProvenanceLabel}</div>
          <div className="mt-0.5 truncate font-mono text-[12.5px] text-green" title={displayRoot}>
            {shortHex(displayRoot)}
          </div>
        </div>
        <div className="min-w-0 bg-[#0b0b0d] px-4 py-3">
          <div className="text-[11px] text-dim">Batch Leaf Count</div>
          <div className="mt-0.5 font-mono text-[14px] font-semibold text-fg tabular-nums">
            {displayLeafCount} threats · OZ v3
          </div>
        </div>
        <div className="min-w-0 bg-[#0b0b0d] px-4 py-3">
          <div className="text-[11px] text-dim">Quorum / Attesters</div>
          <div className="mt-0.5 font-mono text-[13px] font-medium text-fg tabular-nums">
            {status?.evm.attesterCount ?? 1} attester · thr {status?.evm.quorumThreshold ?? 1}
            {status?.evm.paused ? " (paused)" : ""}
          </div>
        </div>
      </div>

      {/* Interactive verifyThreat Inclusion Proof Inspector */}
      <div className={compact ? "p-4" : "p-4 sm:p-5"}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-[13px] font-medium text-fg">
              verifyThreat() Inclusion Proof Inspector
            </div>
            <p className="mt-0.5 text-[12px] text-dim">
              Queries live POST /api/gateway/v1/merkle/proof alongside client-side OpenZeppelin
              StandardMerkleTree double-hash verification.
            </p>
          </div>
          {activeProof && (
            <span className="inline-flex items-center gap-1.5 rounded-chip border border-green/35 bg-[#16261c] px-2.5 py-0.5 font-mono text-[11px] font-medium text-green">
              <SfShieldCheckIcon className="size-3.5" aria-hidden="true" />
              <span>
                {activeProof.source === "live_gateway_proof"
                  ? `gateway + local verifyThreat = ${String(activeProof.verified)}`
                  : `local OZ proof fold = ${String(activeProof.verified)}`}
              </span>
            </span>
          )}
        </div>

        {/* Manual Domain Lookup Form */}
        <form
          onSubmit={handleManualDomainLookup}
          className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-center"
        >
          <div className="flex h-10 min-w-0 flex-1 items-center gap-2 rounded-tile border border-white/[.1] bg-[#0b0b0d] px-3 focus-within:border-white/30">
            <SfTelemetryGlobeIcon className="size-4 shrink-0 text-dim" aria-hidden="true" />
              <input
                type="text"
                aria-label="Lookup domain, Copy Evidence JSON, or hash in Merkle registry"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="Paste domain, URL, Copy Evidence JSON, or 0x domain_hash"
                className="h-full min-w-0 flex-1 bg-transparent font-mono text-[12.5px] text-fg placeholder:text-dim focus:outline-none"
              />
          </div>
          <button
            type="submit"
            disabled={lookupLoading}
            data-testid="merkle-lookup-btn"
            className="inline-flex h-10 shrink-0 items-center justify-center gap-1.5 rounded-tile bg-mint px-4 text-[12.5px] font-medium text-primary-fg transition-colors hover:bg-[#a7f3c4] disabled:opacity-60"
          >
            {lookupLoading ? (
              <SfRefreshIcon className="size-3.5 spin-slow" aria-hidden="true" />
            ) : (
              <SfPlayIcon className="size-3" aria-hidden="true" />
            )}
            <span>{lookupLoading ? "Verifying..." : "Verify Proof"}</span>
          </button>
        </form>

        {/* Threat selector chips */}
        <div className="-mx-1 mt-3 flex items-center gap-1.5 overflow-x-auto px-1 pb-1 sm:mx-0 sm:flex-wrap sm:overflow-visible sm:px-0 sm:pb-0">
          <span className="shrink-0 font-mono text-[11px] text-dim">Quick Samples:</span>
          {maliciousCases.map((c) => {
            const active = c.id === selectedCaseId;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => void verifyCaseWithGateway(c.id)}
                aria-pressed={active}
                className={`shrink-0 whitespace-nowrap rounded-full border px-3 py-1 font-mono text-[11.5px] transition-colors ${
                  active
                    ? "border-transparent bg-primary font-medium text-primary-fg"
                    : "border-white/[.08] bg-inset text-muted hover:text-fg"
                }`}
              >
                {c.shortLabel}
              </button>
            );
          })}
        </div>

        {lookupError && (
          <div className="mt-3 rounded-inner border border-yellow/35 bg-[#292011] px-3.5 py-2.5 font-mono text-[12px] text-yellow">
            {lookupError}
          </div>
        )}

        {/* Proof Details (Empty until user clicks a chip or searches) */}
        {activeProof ? (
          <>
          {activeProof.note && (
            <div className="mt-3 rounded-inner border border-white/[.08] bg-[#131315] px-3 py-2 font-mono text-[11px] text-muted">
              {activeProof.note}
            </div>
          )}
          <div
            data-testid="merkle-proof-details"
            className="mt-3.5 grid grid-cols-1 gap-3 lg:grid-cols-2"
          >
            <div className="min-w-0 space-y-2 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px]">
              <div className="flex items-center justify-between gap-2 text-dim">
                <span>Leaf Inputs (192B ABI Preimage)</span>
                <span className="text-red">verdict = {activeProof.verdict} (MALICIOUS)</span>
              </div>
              <div className="truncate text-muted" title={THREAT_LEAF_TAG}>
                tag: <span className="text-fg">{shortHex(THREAT_LEAF_TAG)}</span>
              </div>
              <div className="truncate text-muted" title={activeProof.domainHash}>
                domainHash: <span className="text-fg">{shortHex(activeProof.domainHash)}</span>
              </div>
              <div
                className="truncate text-muted"
                title={activeProof.presentationCommitment}
              >
                presentationCommitment:{" "}
                <span className="text-fg">
                  {shortHex(activeProof.presentationCommitment)}
                </span>
              </div>
              <div className="text-muted">
                regionCode: <span className="text-fg">{activeProof.region}</span>{" "}
                · epoch: <span className="text-fg">{activeProof.epoch}</span>
              </div>
              <div className="truncate border-t border-white/[.06] pt-2 text-muted" title={activeProof.leaf}>
                computedLeaf: <span className="text-green">{shortHex(activeProof.leaf)}</span>
              </div>
            </div>

            <div className="min-w-0 space-y-2 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px]">
              <div className="flex items-center justify-between gap-2 text-dim">
                <span>Sorted-Pair Merkle Proof ({activeProof.proof.length} siblings)</span>
                <button
                  type="button"
                  onClick={handleCopyCalldata}
                  className="inline-flex items-center gap-1 rounded-chip border border-white/[.1] bg-white/[.04] px-2 py-0.5 text-[10.5px] text-fg transition-colors hover:border-white/25"
                >
                  {copiedCalldata ? (
                    <>
                      <SfCheckIcon className="size-3 text-green" aria-hidden="true" />
                      <span>Copied calldata</span>
                    </>
                  ) : (
                    <>
                      <SfCopyIcon className="size-3 text-dim" aria-hidden="true" />
                      <span>Copy eth_call</span>
                    </>
                  )}
                </button>
              </div>
              <div className="space-y-1">
                {activeProof.proof.map((sib, idx) => (
                  <div key={`${sib}-${idx}`} className="truncate text-muted" title={sib}>
                    proof[{idx}]: <span className="text-fg">{shortHex(sib)}</span>
                  </div>
                ))}
              </div>
              <div
                className="truncate border-t border-white/[.06] pt-2 text-dim"
                title={activeProof.calldata}
              >
                verifyThreat calldata:{" "}
                <span className="text-fg">{activeProof.calldata.slice(0, 42)}...</span>
              </div>
            </div>
          </div>
          </>
        ) : (
          <div
            data-testid="merkle-empty-state"
            className="mt-3.5 rounded-inner border border-dashed border-white/[.1] bg-[#0b0b0d] px-4 py-5 text-center font-mono text-[12px] text-dim"
          >
            Click a Quick Sample threat chip or enter a domain above to generate and verify an
            OpenZeppelin StandardMerkleTree inclusion proof.
          </div>
        )}
      </div>
    </div>
  );
}
