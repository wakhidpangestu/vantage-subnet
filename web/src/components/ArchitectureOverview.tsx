import React from "react";
import { Blocks, Cpu, Layers, Scale } from "lucide-react";

const PROFILES = [
  {
    code: "Profile A",
    title: "Validator Datacenter Baseline",
    desc: "Protocol baseline fetches the target URL from a standard datacenter IP without a wallet provider to capture the clean decoy surface (single-host HTTP fetch in local MVP).",
  },
  {
    code: "Profile B",
    title: "Geo-Miner Regional Probe",
    desc: "Designed for regional residential miners (APAC-ID, APAC-SG, LATAM-BR, EU-DE) probing from local ASNs without wallet hooks (simulated cohort or single-host canary in local MVP).",
  },
  {
    code: "Profile C",
    title: "Geo-Miner Payload Analysis",
    desc: "Static HTML/JS parser decodes Permit2, setApprovalForAll, eth_sendTransaction, and cloaking triggers (Playwright browser hooks planned for Phase 2).",
  },
];

export function ArchitectureOverview() {
  return (
    <section id="architecture" className="scroll-mt-20 py-8 sm:py-12">
      <div className="mb-6">
        <span className="font-mono text-[11px] font-semibold tracking-widest text-[#F97316] uppercase">
          Protocol Architecture, Incentive Math &amp; On-Chain Anchor
        </span>
        <h2 className="mt-1 font-serif text-3xl tracking-tight text-[#111113] sm:text-4xl">
          Built for Adversarial Geo-Verification
        </h2>
      </div>

      {/* 3-Profile Differential Probing */}
      <div className="rounded-3xl border border-[#111113]/12 bg-white/80 p-6 shadow-[0_8px_28px_rgba(17,17,19,0.04)] sm:p-8">
        <div className="flex items-center gap-2.5">
          <Layers className="h-4 w-4 text-[#F97316]" />
          <h3 className="text-[16px] font-bold tracking-tight text-[#111113]">
            3-Profile Differential Probing
          </h3>
        </div>

        <div className="mt-5 grid gap-4 md:grid-cols-3">
          {PROFILES.map((item) => (
            <div
              key={item.code}
              className="rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4"
            >
              <span className="inline-block rounded-full bg-[#111113] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#FF8A3D]">
                {item.code}
              </span>
              <h4 className="mt-2.5 text-[15px] font-semibold text-[#111113]">
                {item.title}
              </h4>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-[#111113]/75">
                {item.desc}
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* Incentive Math + VantageThreatRegistry.sol */}
      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        {/* Hard Gate + 5-Factor Formula */}
        <div className="rounded-3xl border border-[#111113]/12 bg-white/85 p-6 shadow-[0_8px_28px_rgba(17,17,19,0.04)] sm:p-7">
          <div className="flex items-center gap-2.5">
            <Scale className="h-4 w-4 text-[#F97316]" />
            <h3 className="text-[16px] font-bold tracking-tight text-[#111113]">
              Hard Gate + 5-Factor Incentive Formula
            </h3>
          </div>

          <p className="mt-3 text-[13.5px] leading-relaxed text-[#111113]/75">
            Any miner failing hotkey signature binding, rotating validator canaries,{" "}
            <code className="font-mono text-[12px] text-[#111113]">geo_score &gt;= 0.70</code>, or
            latency bounds receives <strong className="text-[#111113]">0.000000</strong> immediately.
          </p>

          <pre className="mt-4 overflow-x-auto rounded-2xl bg-[#111113] p-4 font-mono text-[11.5px] leading-relaxed text-[#FAF7F2]">
            <code>{`S_i = (
  0.35 * correctness
+ 0.25 * geo_score
+ 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty)
+ 0.10 * evidence_quality
+ 0.10 * speed_score   // L_floor = 800ms
) * tier_multiplier    // 1.0x Residential | 0.25x Datacenter
  * sybil_factor       // 1/k inside shared /24 cluster`}</code>
          </pre>

          <div className="mt-4 grid grid-cols-2 gap-3 text-[12px]">
            <div className="rounded-xl border border-[#111113]/10 bg-[#FAF7F2] p-3">
              <div className="font-mono font-semibold text-[#111113]">EMA + ^1.5 Sharpening</div>
              <div className="mt-1 text-[#111113]/70">
                alpha = 0.20 smooths transient jitter while canary traps reset EMA to 0.0.
              </div>
            </div>
            <div className="rounded-xl border border-[#111113]/10 bg-[#FAF7F2] p-3">
              <div className="font-mono font-semibold text-[#111113]">Zero-Total Safety</div>
              <div className="mt-1 text-[#111113]/70">
                If every miner fails Hard Gate, normalize_weights emits 0.0 across all UIDs.
              </div>
            </div>
          </div>
        </div>

        {/* VantageThreatRegistry.sol */}
        <div className="rounded-3xl border border-[#111113]/12 bg-white/85 p-6 shadow-[0_8px_28px_rgba(17,17,19,0.04)] sm:p-7">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Blocks className="h-4 w-4 text-[#F97316]" />
              <h3 className="text-[16px] font-bold tracking-tight text-[#111113]">
                VantageThreatRegistry.sol Attestation
              </h3>
            </div>
            <span className="rounded-full bg-[#FF8A3D]/20 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]">
              Optional EVM Anchor
            </span>
          </div>

          <p className="mt-3 text-[13.5px] leading-relaxed text-[#111113]/75">
            Once distinct <code className="font-mono text-[12px]">/24</code> residential miners
            confirm a cloaked drainer, validators produce a deterministic evidence digest that can
            be optionally anchored in <code className="font-mono text-[12px]">VantageThreatRegistry.sol</code>{" "}
            for pre-click blocklist verification. Local gateway scans currently emit off-chain
            digests unless an EVM attester submits a transaction.
          </p>

          <pre className="mt-4 overflow-x-auto rounded-2xl bg-[#111113] p-4 font-mono text-[11.5px] leading-relaxed text-[#FAF7F2]">
            <code>{`struct ThreatReport {
  bytes32 domainHash;      // keccak256(normalizedOrigin)
  bytes32 evidenceHash;    // sha256(sanitized_url + target_region + domHashes + signals)
  uint16  cloakingDeltaBps;// basis points (0..10_000)
  uint40  timestamp;       // block timestamp anchored
  address attester;        // authorized validator/relayer
  bool    revoked;         // false-positive delisting guard
  string  targetRegion;    // e.g. "APAC-ID" / "LATAM-BR"
}`}</code>
          </pre>

          <div className="mt-4 flex flex-wrap items-center gap-2.5 text-[12px]">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#111113]/15 bg-[#FAF7F2] px-3 py-1 font-mono text-[#111113]">
              <Cpu className="h-3.5 w-3.5 text-[#F97316]" />
              Deterministic Evidence Digest
            </span>
            <span className="rounded-full border border-[#111113]/15 bg-[#FAF7F2] px-3 py-1 font-mono text-[#111113]">
              JSON Threat Feed (/v1/feed)
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
