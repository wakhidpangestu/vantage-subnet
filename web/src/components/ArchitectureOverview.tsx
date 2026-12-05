import React from "react";
import { Blocks, Cpu, Layers, Scale, ShieldCheck, Zap } from "lucide-react";

const PROFILES = [
  {
    code: "Profile A",
    title: "Validator Datacenter Baseline",
    desc: "Validator baseline fetches the target URL from a datacenter egress via vantage-rs or http_prober.py (DNS pre-resolution, IP pinning, manual redirect validation, and zero wallet hooks) to capture the benign decoy surface.",
  },
  {
    code: "Profile B",
    title: "Geo-Miner Residential Probe",
    desc: "Regional miners across APAC-ID, APAC-SG, LATAM-BR, and EU-DE probe from ASN-classified residential and mobile networks (1.0x tier vs 0.25x datacenter cap), verified by rotating cryptographic canary beacons and /24 prefix clustering.",
  },
  {
    code: "Profile C",
    title: "Read-Only EIP-6963 Browser Prober",
    desc: "browser_prober.py runs isolated Playwright Chromium with a read-only EIP-6963 / window.ethereum honeypot (0x000000000000000000000000000000000000dEaD), IPv4/IPv6 anti-SSRF route firewall, and drainer_parser.py selector decoding (Permit2, Seaport, setApprovalForAll).",
  },
];

export function ArchitectureOverview() {
  return (
    <section id="architecture" className="scroll-mt-24 py-8 sm:py-12">
      <div className="mb-6">
        <span className="font-mono text-[11px] font-semibold tracking-widest text-[#F97316] uppercase">
          Protocol Architecture, Incentive Math &amp; On-Chain Anchor
        </span>
        <h2 className="mt-1 font-serif text-3xl tracking-tight text-[#111113] sm:text-4xl">
          Built for Adversarial Geo-Verification
        </h2>
      </div>

      {/* 3-Profile Differential Probing */}
      <div className="rounded-3xl border border-[#111113]/12 bg-white/85 p-6 shadow-[0_8px_28px_rgba(17,17,19,0.04)] sm:p-8">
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

      {/* Option A Hybrid Rust-First Runtime */}
      <div className="mt-6 rounded-3xl border border-[#111113]/12 bg-white/85 p-6 shadow-[0_8px_28px_rgba(17,17,19,0.04)] sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Zap className="h-4 w-4 text-[#F97316]" />
            <h3 className="text-[16px] font-bold tracking-tight text-[#111113]">
              Option A Hybrid Rust-First Runtime
            </h3>
          </div>
          <span className="rounded-full bg-[#111113] px-3 py-1 font-mono text-[11px] font-semibold text-[#FF8A3D]">
            vantage-rs (Tokio / Axum) + Python CRv3 &amp; Playwright Bridge
          </span>
        </div>

        <div className="mt-5 grid gap-4 md:grid-cols-2">
          <div className="rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4">
            <span className="inline-block rounded-full bg-[#111113] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#FF8A3D]">
              Hot Path: vantage-rs
            </span>
            <h4 className="mt-2.5 text-[15px] font-semibold text-[#111113]">
              Rust / Tokio / Axum Gateway (:8080)
            </h4>
            <p className="mt-1.5 text-[13.5px] leading-relaxed text-[#111113]/75">
              Serves <code className="font-mono text-[12px]">/v1/scan</code>,{" "}
              <code className="font-mono text-[12px]">/v1/telemetry</code>,{" "}
              <code className="font-mono text-[12px]">/v1/feed</code>,{" "}
              <code className="font-mono text-[12px]">/v1/simulate</code>,{" "}
              <code className="font-mono text-[12px]">/v1/rpc</code>, and{" "}
              <code className="font-mono text-[12px]">/v1/check</code> with{" "}
              <code className="font-mono text-[12px]">engine: &quot;vantage-rs&quot;</code>,
              lock-free async HTTP probing, SSRF IP pinning, DOM diffing, EVM selector decoding,
              and sub-millisecond Yuma incentive scoring.
            </p>
          </div>

          <div className="rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4">
            <span className="inline-block rounded-full border border-[#111113]/20 bg-white px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]">
              Thin Python Bridge
            </span>
            <h4 className="mt-2.5 text-[15px] font-semibold text-[#111113]">
              Bittensor v11 CRv3 &amp; Playwright Browser Sandbox
            </h4>
            <p className="mt-1.5 text-[13.5px] leading-relaxed text-[#111113]/75">
              Keeps Bittensor v11 subtensor/metagraph RPC, Commit-Reveal v3 (CRv3) weight
              submissions, and <code className="font-mono text-[12px]">BaseValidator</code> state
              persistence decoupled from the hot path, while running isolated Playwright Chromium
              sandboxes (<code className="font-mono text-[12px]">browser_prober.py</code>) and
              preserving <code className="font-mono text-[12px]">api/server.py</code> (
              <code className="font-mono text-[12px]">python-fastapi</code>) as a compatible
              fallback gateway.
            </p>
          </div>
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
            Any miner failing hotkey or HMAC challenge binding, rotating validator canaries,{" "}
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
              <div className="font-mono font-semibold text-[#111113]">u16 + Zero-Total Safety</div>
              <div className="mt-1 text-[#111113]/70">
                Normalizes over 1,000,000 units and 65,535 u16 without promoting ~0 weights.
              </div>
            </div>
          </div>
        </div>

        {/* VantageThreatRegistry.sol + Pre-Click Wedge */}
        <div className="rounded-3xl border border-[#111113]/12 bg-white/85 p-6 shadow-[0_8px_28px_rgba(17,17,19,0.04)] sm:p-7">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Blocks className="h-4 w-4 text-[#F97316]" />
              <h3 className="text-[16px] font-bold tracking-tight text-[#111113]">
                VantageThreatRegistry.sol &amp; Wallet Guard
              </h3>
            </div>
            <span className="rounded-full bg-[#FF8A3D]/20 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]">
              EVM Anchor + MV3 Guard
            </span>
          </div>

          <p className="mt-3 text-[13.5px] leading-relaxed text-[#111113]/75">
            Corroborated <code className="font-mono text-[12px]">/24</code> detections emit
            deterministic commitments for{" "}
            <code className="font-mono text-[12px]">VantageThreatRegistry.sol</code> (
            <code className="font-mono text-[12px]">anchorReport</code>,{" "}
            <code className="font-mono text-[12px]">isDomainFlagged</code>) and power pre-click
            blocking across <code className="font-mono text-[12px]">POST /v1/rpc</code>,{" "}
            <code className="font-mono text-[12px]">GET /v1/check</code>, and the Manifest V3{" "}
            <code className="font-mono text-[12px]">extension/</code> wallet guard.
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
}
function isDomainFlagged(bytes32 domainHash) external view returns (bool);`}</code>
          </pre>

          <div className="mt-4 flex flex-wrap items-center gap-2 text-[12px]">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#111113]/15 bg-[#FAF7F2] px-3 py-1 font-mono text-[#111113]">
              <Cpu className="h-3.5 w-3.5 text-[#F97316]" />
              Playwright EIP-6963 RO
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#111113]/15 bg-[#FAF7F2] px-3 py-1 font-mono text-[#111113]">
              <ShieldCheck className="h-3.5 w-3.5 text-[#F97316]" />
              JSON-RPC -32000 Guard (/v1/rpc)
            </span>
            <span className="rounded-full border border-[#111113]/15 bg-[#FAF7F2] px-3 py-1 font-mono text-[#111113]">
              Threat Feed (/v1/feed)
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
