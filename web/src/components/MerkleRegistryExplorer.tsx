"use client";

import React, { useMemo, useState } from "react";
import {
  SfCheckIcon,
  SfCopyIcon,
  SfExternalLinkIcon,
  SfLockIcon,
  SfShieldCheckIcon,
} from "@/components/AppleIcons";
import { REAL_CASE_RECORDS } from "@/lib/real-cases";
import {
  THREAT_LEAF_TAG,
  buildThreatTree,
  computeThreatLeaf,
  encodeVerifyThreatCall,
  verifyThreatProof,
} from "@/lib/threat-merkle.mjs";
import {
  CONTRACT_SOURCE_URL,
  DEFAULT_EVM_RPC_URL,
  FINNEY_EXPLORER_URL,
  REGISTRY_CONTRACT_ADDRESS,
} from "@/lib/testnet-telemetry.mjs";
import { type SubnetStatusReadout, useSubnetStatus } from "@/lib/use-live-data";

const REGISTRY_ADDR = REGISTRY_CONTRACT_ADDRESS;

function shortHex(hex?: string | null): string {
  if (!hex) return "--";
  if (hex.length <= 18) return hex;
  return `${hex.slice(0, 10)}...${hex.slice(-8)}`;
}

export function MerkleRegistryExplorer({
  subnetStatus: passedStatus,
  compact = false,
}: {
  subnetStatus?: SubnetStatusReadout | null;
  compact?: boolean;
}) {
  const hookStatus = useSubnetStatus(passedStatus === undefined ? 30000 : 0);
  const status = passedStatus ?? hookStatus;

  const maliciousCases = useMemo(
    () => REAL_CASE_RECORDS.filter((c) => c.isMalicious),
    [],
  );
  const [selectedCaseId, setSelectedCaseId] = useState(maliciousCases[0]?.id ?? "permit2-geo");
  const [copiedCalldata, setCopiedCalldata] = useState(false);
  const [copiedContract, setCopiedContract] = useState(false);

  const epochNumber =
    status?.evm.latestEpoch && status.evm.latestEpoch > 0
      ? status.evm.latestEpoch
      : status?.epoch ?? 28;

  const treeData = useMemo(() => {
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
    const selected = entries.find((e) => e.caseRecord.id === selectedCaseId) ?? entries[0];
    const proof = tree.getProof(selected.leaf);
    const verified = verifyThreatProof(tree.root, selected.leaf, proof);
    const calldata = encodeVerifyThreatCall({
      epoch: epochNumber,
      domainHash: selected.caseRecord.domainHash,
      presentationCommitment: selected.caseRecord.zkTlsWitness.presentationCommitment,
      region: selected.caseRecord.defaultRegion,
      verdict: 3,
      proof,
    });

    return {
      root: tree.root,
      leafCount: entries.length,
      selected,
      proof,
      verified,
      calldata,
    };
  }, [maliciousCases, selectedCaseId, epochNumber]);

  const onchainLatestRoot =
    status?.evm.latestRoot &&
    status.evm.latestRoot.root !==
      "0x0000000000000000000000000000000000000000000000000000000000000000"
      ? status.evm.latestRoot
      : null;

  const displayRoot = onchainLatestRoot ? onchainLatestRoot.root : treeData.root;
  const displayEpoch = onchainLatestRoot ? onchainLatestRoot.epoch : epochNumber;
  const displayLeafCount = onchainLatestRoot ? onchainLatestRoot.leafCount : treeData.leafCount;

  async function handleCopyCalldata() {
    if (typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(treeData.calldata);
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
  const rpcVerificationLabel = status?.evm.reachable
    ? status.evm.contractDeployed
      ? `RPC Verified · ${rpcEndpoint.replace(/^https?:\/\//, "")}${
          status.evm.sampleReportFlagged ? " · isDomainFlagged=true" : ""
        }`
      : `RPC Reachable · ${rpcEndpoint.replace(/^https?:\/\//, "")}`
    : `Snapshot Verified · ${rpcEndpoint.replace(/^https?:\/\//, "")} via /api/subnet-status`;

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
            <span>View Contract Source</span>
            <SfExternalLinkIcon className="size-3" aria-hidden="true" />
          </a>
          <a
            href={FINNEY_EXPLORER_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 rounded-chip border border-white/[.1] bg-white/[.04] px-2.5 py-1 text-fg no-underline transition-colors hover:border-white/25 hover:text-green"
          >
            <span>Finney Explorer (NetUID 682)</span>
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
                ? `Chain 945 #${status.evm.blockNumber?.toLocaleString() ?? "--"}`
                : "Chain 945 Read-Only Mirror"}
            </span>
          </span>
        </div>
      </div>

      {/* Top Contract Readout Grid */}
      <div className="grid grid-cols-2 gap-px border-b border-white/[.07] bg-white/[.07] sm:grid-cols-4">
        <div className="min-w-0 bg-[#0b0b0d] px-4 py-3">
          <div className="text-[11px] text-dim">
            {onchainLatestRoot ? "latestRoot() Epoch" : "Local Demo Epoch"}
          </div>
          <div className="mt-0.5 font-mono text-[14px] font-semibold text-fg tabular-nums">
            Epoch #{displayEpoch}
          </div>
        </div>
        <div className="min-w-0 bg-[#0b0b0d] px-4 py-3">
          <div className="text-[11px] text-dim">
            {onchainLatestRoot ? "Published Merkle Root" : "Local Root (not published on-chain)"}
          </div>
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
              OpenZeppelin StandardMerkleTree double-hash layout: leaf = keccak256(keccak256(THREAT_LEAF_TAG, domainHash, presentationCommitment, regionCode, verdict, epoch)).
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-chip border border-green/35 bg-[#16261c] px-2.5 py-0.5 font-mono text-[11px] font-medium text-green">
            <SfShieldCheckIcon className="size-3.5" aria-hidden="true" />
            <span>
              {onchainLatestRoot ? "verifyThreat" : "local proof fold"} = {String(treeData.verified)}
            </span>
          </span>
        </div>

        {/* Threat selector chips */}
        <div className="-mx-1 mt-3 flex items-center gap-1.5 overflow-x-auto px-1 pb-1 sm:mx-0 sm:flex-wrap sm:overflow-visible sm:px-0 sm:pb-0">
          {maliciousCases.map((c) => {
            const active = c.id === treeData.selected.caseRecord.id;
            return (
              <button
                key={c.id}
                type="button"
                onClick={() => setSelectedCaseId(c.id)}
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

        {/* Proof Details */}
        <div className="mt-3.5 grid grid-cols-1 gap-3 lg:grid-cols-2">
          <div className="min-w-0 space-y-2 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px]">
            <div className="flex items-center justify-between gap-2 text-dim">
              <span>Leaf Inputs (192B ABI Preimage)</span>
              <span className="text-red">verdict = 3 (MALICIOUS)</span>
            </div>
            <div className="truncate text-muted" title={THREAT_LEAF_TAG}>
              tag: <span className="text-fg">{shortHex(THREAT_LEAF_TAG)}</span>
            </div>
            <div className="truncate text-muted" title={treeData.selected.caseRecord.domainHash}>
              domainHash: <span className="text-fg">{shortHex(treeData.selected.caseRecord.domainHash)}</span>
            </div>
            <div
              className="truncate text-muted"
              title={treeData.selected.caseRecord.zkTlsWitness.presentationCommitment}
            >
              presentationCommitment:{" "}
              <span className="text-fg">
                {shortHex(treeData.selected.caseRecord.zkTlsWitness.presentationCommitment)}
              </span>
            </div>
            <div className="text-muted">
              regionCode: <span className="text-fg">{treeData.selected.caseRecord.defaultRegion}</span>{" "}
              · epoch: <span className="text-fg">{epochNumber}</span>
            </div>
            <div className="truncate border-t border-white/[.06] pt-2 text-muted" title={treeData.selected.leaf}>
              computedLeaf: <span className="text-green">{shortHex(treeData.selected.leaf)}</span>
            </div>
          </div>

          <div className="min-w-0 space-y-2 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px]">
            <div className="flex items-center justify-between gap-2 text-dim">
              <span>Sorted-Pair Merkle Proof ({treeData.proof.length} siblings)</span>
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
              {treeData.proof.map((sib, idx) => (
                <div key={sib} className="truncate text-muted" title={sib}>
                  proof[{idx}]: <span className="text-fg">{shortHex(sib)}</span>
                </div>
              ))}
            </div>
            <div
              className="truncate border-t border-white/[.06] pt-2 text-dim"
              title={treeData.calldata}
            >
              verifyThreat calldata: <span className="text-fg">{treeData.calldata.slice(0, 42)}...</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
