"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  SfCheckIcon,
  SfCopyIcon,
  SfExternalLinkIcon,
  SfLockIcon,
  SfPlayIcon,
  SfRefreshIcon,
  SfShieldCheckIcon,
  SfTelemetryGlobeIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import { REAL_CASE_RECORDS } from "@/lib/real-cases";
import {
  normalizeDomainInput,
  parseMerkleLookupInput,
} from "@/lib/input-validation.mjs";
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
  const [pasteHint, setPasteHint] = useState<string | null>(null);
  const autoLookedUpRef = useRef<string>("");
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(180, Math.max(64, el.scrollHeight))}px`;
  }, [domainInput]);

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
    if (!parsed.ok || (!parsed.domain && !parsed.domainHash && !parsed.evidenceHash)) {
      setActiveProof(null);
      setSelectedCaseId(null);
      setLookupError(
        parsed.error ??
          "Enter a valid domain (e.g. exodue.com), URL, 0x... hash, or Copy Evidence JSON.",
      );
      return;
    }

    setLookupError(null);
    setLookupLoading(true);
    setSelectedCaseId(null);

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
        `No verified Merkle leaf found for ${targetLabel} (domainHash ${shortHex(domainHash)}) in Gateway SQLite Epoch #${epochNumber} or anchored Chain 945 state. Click a demo leaf to see how an inclusion proof is checked.`,
      );
    } catch {
      setActiveProof(null);
      setLookupError(
        "Could not query POST /api/gateway/v1/merkle/proof. Select a demo leaf to verify locally.",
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

  // Epoch 1 on Chain 945 holds 14 benign DeFi sites (artifacts/roots/epoch-1.json, verdict 1).
  const batchLabel = onchainLatestRoot?.epoch === 1 ? "clean sites, 0 threats" : "sites";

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

  async function handlePasteFromClipboard() {
    if (typeof navigator === "undefined" || !navigator.clipboard?.readText) {
      textareaRef.current?.focus();
      setPasteHint("Clipboard paste unavailable in this browser; press Ctrl+V / Cmd+V in the box.");
      window.setTimeout(() => setPasteHint(null), 2600);
      return;
    }
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setDomainInput(text);
        setLookupError(null);
        setPasteHint(null);
        textareaRef.current?.focus();
      }
    } catch {
      textareaRef.current?.focus();
      setPasteHint("Browser blocked clipboard read; paste directly into the input box.");
      window.setTimeout(() => setPasteHint(null), 2600);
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
      className="min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft"
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.07] bg-[#131315] px-4 py-3.5 sm:px-5">
        <div className="min-w-0 max-w-full">
          <div className="flex flex-wrap items-center gap-2">
            <SfLockIcon className="size-4 shrink-0 text-green" aria-hidden="true" />
            <h3 className="min-w-0 break-words text-[15px] font-medium tracking-tight text-fg sm:text-[16px]">
              On-Chain Threat Registry Explorer (v3 Merkle)
            </h3>
            <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] font-medium text-green">
              77/77 Foundry Verified
            </span>
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[11.5px] text-dim [overflow-wrap:anywhere]">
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
            <span className="min-w-0 break-words text-muted [overflow-wrap:anywhere]" title={rpcEndpoint}>
              {rpcVerificationLabel}
            </span>
          </div>
        </div>

        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2 font-mono text-[11px]">
          <a
            href={CONTRACT_SOURCE_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex max-w-full items-center gap-1.5 rounded-chip border border-white/[.1] bg-white/[.04] px-2.5 py-1 text-fg no-underline transition-colors hover:border-white/25 hover:text-green"
          >
            <span>View Contract Source (GitHub)</span>
            <SfExternalLinkIcon className="size-3 shrink-0" aria-hidden="true" />
          </a>
          <a
            href={dynamicFinneyUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex max-w-full items-center gap-1.5 rounded-chip border border-white/[.1] bg-white/[.04] px-2.5 py-1 text-fg no-underline transition-colors hover:border-white/25 hover:text-green"
          >
            <span>
              {liveFinneyBlock
                ? `Finney Explorer #${liveFinneyBlock.toLocaleString()}`
                : "Finney Explorer (NetUID 682)"}
            </span>
            <SfExternalLinkIcon className="size-3 shrink-0" aria-hidden="true" />
          </a>
          <span className="inline-flex max-w-full items-center gap-1.5 rounded-chip border border-white/[.08] bg-[#0b0b0d] px-2.5 py-1 text-fg">
            <span
              className={`size-1.5 shrink-0 rounded-full ${
                status?.evm.reachable ? "bg-green shadow-[0_0_8px_var(--green)]" : "bg-mint"
              }`}
              aria-hidden="true"
            />
            <span className="min-w-0 break-words [overflow-wrap:anywhere]">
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
          <div className="mt-0.5 truncate font-mono text-[13px] font-semibold text-fg tabular-nums sm:text-[13.5px]">
            {displayLeafCount} {batchLabel} · OZ v3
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
      <div className={compact ? "min-w-0 p-4" : "min-w-0 p-4 sm:p-5"}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-[13.5px] font-medium text-fg">
              verifyThreat() Inclusion Proof Inspector
            </div>
            <p className="mt-0.5 break-words text-[12px] leading-relaxed text-dim">
              Queries live POST /api/gateway/v1/merkle/proof alongside client-side OpenZeppelin
              StandardMerkleTree double-hash verification.
            </p>
          </div>
          {activeProof && (
            <span className="inline-flex max-w-full items-center gap-1.5 rounded-chip border border-green/35 bg-[#16261c] px-2.5 py-0.5 font-mono text-[11px] font-medium text-green [overflow-wrap:anywhere]">
              <SfShieldCheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
              <span>
                {activeProof.source === "live_gateway_proof"
                  ? `gateway + local verifyThreat = ${String(activeProof.verified)}`
                  : `local OZ proof fold = ${String(activeProof.verified)}`}
              </span>
            </span>
          )}
        </div>

        {/* Manual Domain / Copy Evidence JSON / Hash Lookup Form */}
        <form onSubmit={handleManualDomainLookup} className="mt-3.5 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor="merkle-lookup-input"
              className="text-[12px] font-medium text-text"
            >
              Domain, URL, 0x... hash, or Copy Evidence JSON
            </label>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void handlePasteFromClipboard()}
                className="inline-flex h-7 items-center gap-1 rounded-full border border-white/[.1] bg-white/[.04] px-2.5 font-mono text-[11px] text-muted transition-colors hover:border-white/25 hover:text-fg"
              >
                <SfCopyIcon className="size-3" aria-hidden="true" />
                <span>Paste</span>
              </button>
              {domainInput.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setDomainInput("");
                    setLookupError(null);
                    setSelectedCaseId(null);
                    textareaRef.current?.focus();
                  }}
                  aria-label="Clear Merkle lookup input"
                  className="inline-flex h-7 items-center gap-1 rounded-full border border-white/[.1] bg-white/[.04] px-2.5 font-mono text-[11px] text-muted transition-colors hover:border-white/25 hover:text-fg"
                >
                  <SfXIcon className="size-3" aria-hidden="true" />
                  <span>Clear</span>
                </button>
              )}
            </div>
          </div>

          <div className="flex w-full min-w-0 items-start gap-2.5 rounded-tile border border-white/[.12] bg-[#0b0b0d] px-3.5 py-2.5 transition-colors focus-within:border-white/35 focus-within:ring-2 focus-within:ring-white/10">
            <SfTelemetryGlobeIcon className="mt-1 size-4 shrink-0 text-dim" aria-hidden="true" />
            <textarea
              ref={textareaRef}
              id="merkle-lookup-input"
              rows={2}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              aria-label="Lookup domain, Copy Evidence JSON, or hash in Merkle registry"
              value={domainInput}
              onChange={(e) => {
                setDomainInput(e.target.value);
                if (lookupError) setLookupError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  const trimmed = domainInput.trim();
                  if (e.metaKey || e.ctrlKey || !trimmed.startsWith("{")) {
                    e.preventDefault();
                    void runMerkleLookup(domainInput);
                  }
                }
              }}
              placeholder="Paste domain (exodue.com), full URL, 0x... domain_hash, or multi-line Copy Evidence JSON..."
              className="min-h-[64px] max-h-[180px] w-full min-w-0 flex-1 resize-y bg-transparent font-mono text-[16px] leading-relaxed text-fg placeholder:text-dim focus:outline-none sm:text-[13px]"
            />
          </div>

          {pasteHint && (
            <div className="font-mono text-[11px] text-dim">{pasteHint}</div>
          )}

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <span className="font-mono text-[11px] text-dim">
              Supports multi-line Copy Evidence JSON, 32-byte 0x hashes, full URLs, or hostnames.
            </span>
            <button
              type="submit"
              disabled={lookupLoading}
              data-testid="merkle-lookup-btn"
              className="inline-flex h-12 w-full shrink-0 items-center justify-center gap-2 rounded-full bg-mint px-6 text-[13.5px] font-medium text-primary-fg shadow-[0_10px_28px_-8px_rgba(134,239,172,.35)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60 sm:h-11 sm:w-auto sm:text-[13px]"
            >
              {lookupLoading ? (
                <SfRefreshIcon className="size-3.5 spin-slow" aria-hidden="true" />
              ) : (
                <SfPlayIcon className="size-3.5" aria-hidden="true" />
              )}
              <span>{lookupLoading ? "Verifying..." : "Verify Proof"}</span>
            </button>
          </div>
        </form>

        {/* Threat selector chips */}
        <div
          data-testid="merkle-quick-samples"
          className="mt-3.5 flex flex-wrap items-center gap-2 border-t border-white/[.07] pt-3.5"
        >
          <span className="w-full font-mono text-[11px] text-dim sm:w-auto">Demo leaves (synthetic, not anchored):</span>
          {maliciousCases.map((c) => {
            const active = c.id === selectedCaseId;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => void verifyCaseWithGateway(c.id)}
                aria-pressed={active}
                className={`max-w-full rounded-full border px-3.5 py-1.5 font-mono text-[11.5px] leading-snug transition-colors ${
                  active
                    ? "border-transparent bg-primary font-medium text-primary-fg"
                    : "border-white/[.08] bg-inset text-muted hover:border-white/[.16] hover:text-fg"
                }`}
              >
                {c.shortLabel}
              </button>
            );
          })}
        </div>

        {lookupError && (
          <div
            role="alert"
            data-testid="merkle-lookup-error"
            className="mt-3 min-w-0 max-w-full overflow-hidden rounded-inner border border-yellow/35 bg-[#292011] px-3.5 py-3 font-mono text-[12px] leading-relaxed text-yellow break-words [overflow-wrap:anywhere]"
          >
            {lookupError}
          </div>
        )}

        {/* Proof Details (Empty until user clicks a chip or searches) */}
        {activeProof ? (
          <>
          {activeProof.note && (
            <div className="mt-3 min-w-0 max-w-full overflow-hidden rounded-inner border border-white/[.08] bg-[#131315] px-3.5 py-2.5 font-mono text-[11.5px] leading-relaxed text-muted break-words [overflow-wrap:anywhere]">
              {activeProof.note}
            </div>
          )}
          <div
            data-testid="merkle-proof-details"
            className="mt-3.5 grid min-w-0 grid-cols-1 gap-3 lg:grid-cols-2"
          >
            <div className="min-w-0 max-w-full space-y-2 overflow-hidden rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px]">
              <div className="flex flex-wrap items-center justify-between gap-2 text-dim">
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
              <div className="break-words text-muted">
                regionCode: <span className="text-fg">{activeProof.region}</span>{" "}
                · epoch: <span className="text-fg">{activeProof.epoch}</span>
              </div>
              <div className="truncate border-t border-white/[.06] pt-2 text-muted" title={activeProof.leaf}>
                computedLeaf: <span className="text-green">{shortHex(activeProof.leaf)}</span>
              </div>
            </div>

            <div className="min-w-0 max-w-full space-y-2 overflow-hidden rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px]">
              <div className="flex flex-wrap items-center justify-between gap-2 text-dim">
                <span>Sorted-Pair Merkle Proof ({activeProof.proof.length} siblings)</span>
                <button
                  type="button"
                  onClick={handleCopyCalldata}
                  className="inline-flex shrink-0 items-center gap-1 rounded-chip border border-white/[.1] bg-white/[.04] px-2 py-0.5 text-[10.5px] text-fg transition-colors hover:border-white/25"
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
            className="mt-3.5 min-w-0 max-w-full overflow-hidden rounded-inner border border-dashed border-white/[.1] bg-[#0b0b0d] px-4 py-5 text-center font-mono text-[12px] leading-relaxed text-dim break-words"
          >
            Click a demo leaf or enter a domain above to generate and verify an
            OpenZeppelin StandardMerkleTree inclusion proof.
          </div>
        )}
      </div>
    </div>
  );
}
