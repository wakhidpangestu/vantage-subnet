"use client";

import React, { useState } from "react";
import { Activity, Eye, ShieldAlert, Waypoints } from "lucide-react";

interface LayerSpec {
  num: string;
  title: string;
  summary: string;
  detail: string;
  leftPills: string[];
  rightPills: string[];
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
}

const LAYERS: LayerSpec[] = [
  {
    num: "1",
    title: "Capture both ASNs",
    summary: "Fetch from US-DC baseline and regional residential exit nodes.",
    detail:
      "Validator pins DNS A/AAAA records and records TLS leaf SHA-256 certificates to stop DNS rebinding while isolating headless Chromium probes under UID 10001.",
    leftPills: ["POST /v1/scan", "SSRF DNS Pin"],
    rightPills: ["TLS + DOM Diff"],
    icon: Activity,
  },
  {
    num: "2",
    title: "Bound RTT & PQC",
    summary: "Enforce 200 km/ms relativistic fiber physics and ML-DSA-65 signatures.",
    detail:
      "Multi-anchor RTT challenges (/rtt-challenge/init + /complete) slash superluminal proxy relays while pure-Rust FIPS 204 fips204 keys sign every witness probe.",
    leftPills: ["200 km/ms RTT", "FIPS 204 PQC"],
    rightPills: ["geo_score >= 0.7", "4-leaf Merkle"],
    icon: Eye,
  },
  {
    num: "3",
    title: "Score & CRv3 Commit",
    summary: "Apply 1/k /24 Sybil decay and submit Commit-Reveal v3 weights.",
    detail:
      "Reward math in vantage-core caps datacenter ASNs at 0.25x vs 1.0x residential nodes and commits encrypted u16 weight vectors summing to 65535 on NetUID 682.",
    leftPills: ["1/k /24 Sybil", "0.25x DC Cap", "Canary Trap"],
    rightPills: ["Yuma NetUID 682"],
    icon: Waypoints,
  },
  {
    num: "4",
    title: "Quarantine & Triage",
    summary: "Enforce -32000 pre-click RPC blocks across wallets and APIs.",
    detail:
      "Corroborated /24 detections commit compact 32-byte keccak256 hashes while blocking Permit2, Seaport fulfillBasicOrder, and setApprovalForAll sub-millisecond.",
    leftPills: ["Rust Parser 6.6x", "Keccak 553x", "Yuma CRv3 13.3x"],
    rightPills: ["Block -32000", "EVM 32B Proof"],
    icon: ShieldAlert,
  },
];

export function FourLayersSection() {
  const [stepIdx, setStepIdx] = useState(0);
  const current = LAYERS[stepIdx];
  const Icon = current.icon;

  return (
    <section id="how-it-works" className="scroll-mt-24 py-20 md:py-28">
      <div className="mx-auto grid max-w-[1320px] grid-cols-1 items-center gap-10 px-4 lg:grid-cols-[minmax(0,320px)_minmax(0,1fr)] lg:gap-12 lg:px-8">
        {/* Left Step Controller Column */}
        <div>
          <p className="flex items-center gap-2 text-[13px] text-text">
            <span className="size-1.5 rounded-full bg-white" />
            <span>How vantage works</span>
          </p>

          <h2 className="mt-4 text-[clamp(30px,3.2vw,44px)] leading-[1.06] font-medium tracking-[-0.025em] text-fg">
            Four layers,
            <br />
            <span className="text-white/45">one subnet verdict.</span>
          </h2>

          <div className="mt-6 flex items-end gap-3 lg:mt-8">
            <span className="flex text-[72px] leading-none font-light tracking-[-0.06em] lg:text-[128px]">
              <span className="lp-how-num">0</span>
              <span className="lp-how-num">{current.num}</span>
            </span>
            <span className="mb-2 font-mono text-[12.5px] text-dim lg:mb-3">/ 04</span>
          </div>

          <div className="mt-4 min-h-[126px]">
            <h3 className="flex items-center gap-2.5 text-[18px] leading-tight tracking-[-0.01em] text-fg lg:text-[22px]">
              <Icon className="size-[18px] text-muted" strokeWidth={1.6} aria-hidden="true" />
              <span>{current.title}</span>
            </h3>
            <p className="mt-2.5 text-[14px] leading-relaxed text-body lg:text-[15px]">
              {current.summary} <span className="text-muted">{current.detail}</span>
            </p>
          </div>

          {/* 1 — 2 — 3 — 4 Circular Stepper Buttons */}
          <div className="mt-6 flex items-center gap-0">
            {LAYERS.map((layer, idx) => {
              const active = idx === stepIdx;
              return (
                <React.Fragment key={layer.num}>
                  <button
                    type="button"
                    onClick={() => setStepIdx(idx)}
                    aria-label={`Layer ${layer.num}: ${layer.title}`}
                    aria-pressed={active}
                    className={`grid size-8 flex-none place-items-center rounded-full border font-mono text-[12px] transition-colors ${
                      active
                        ? "border-transparent bg-primary font-medium text-primary-fg"
                        : "border-white/[.14] bg-transparent text-dim hover:border-white/30 hover:text-fg"
                    }`}
                  >
                    {layer.num}
                  </button>
                  {idx < LAYERS.length - 1 && (
                    <span
                      aria-hidden="true"
                      className="h-px w-10 bg-white/[.1] sm:w-12"
                    />
                  )}
                </React.Fragment>
              );
            })}
          </div>
        </div>

        {/* Right Flanked Dot-Grid Showcase with Left Fan-In & Right Fan-Out Pills */}
        <div className="grid grid-cols-1 items-center gap-4 md:grid-cols-[auto_minmax(0,1fr)_auto] md:gap-0">
          {/* Left IO Pills + SVG Fan-In Wires */}
          <div className="flex flex-wrap items-center justify-center gap-2 md:flex-nowrap md:gap-0">
            <div className="flex flex-wrap justify-center gap-2 md:flex-col md:items-end">
              {current.leftPills.map((pill) => (
                <span
                  key={pill}
                  className="inline-flex h-8 items-center rounded-full border border-white/[.09] bg-raised px-3 font-mono text-[11.5px] text-fg shadow-soft"
                >
                  {pill}
                </span>
              ))}
            </div>
            <svg
              aria-hidden="true"
              viewBox="0 0 64 120"
              className="hidden h-[120px] w-14 shrink-0 text-white/25 md:block"
              fill="none"
            >
              {current.leftPills.map((_, i) => {
                const startY =
                  current.leftPills.length === 1
                    ? 60
                    : 24 + (i / (current.leftPills.length - 1)) * 72;
                return (
                  <g key={i}>
                    <circle cx="4" cy={startY} r="2.2" fill="currentColor" />
                    <path
                      d={`M4 ${startY} C 32 ${startY}, 32 60, 64 60`}
                      stroke="currentColor"
                      strokeWidth="1.2"
                    />
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Center Framed Dot-Grid Interactive Stage */}
          <div className="relative overflow-hidden rounded-[22px] border border-white/[.08] bg-[#0b0b0d] dot-grid p-5 shadow-[0_30px_80px_-20px_rgba(0,0,0,.85)] sm:p-7">
            <div className="pointer-events-none absolute inset-x-10 top-0 h-px bg-gradient-to-r from-transparent via-white/75 to-transparent" />

            {stepIdx === 0 && (
              <div className="rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
                <div className="flex items-center justify-between border-b border-white/[.06] pb-2.5">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="size-2 rounded-full bg-white/15" />
                    <span className="size-2 rounded-full bg-white/15" />
                    <span className="size-2 rounded-full bg-white/15" />
                  </span>
                  <span className="rounded-md bg-white/[.06] px-2.5 py-0.5 font-mono text-[11px] text-fg">
                    dual-asn probe
                  </span>
                  <span className="font-mono text-[11px] text-dim">4 regions</span>
                </div>
                <div className="mt-3 space-y-2 font-mono text-[12px]">
                  {[
                    { name: "US-DC · AS16509 Baseline", tag: "Decoy 200", ok: true },
                    { name: "APAC-ID · AS7713 Telkom", tag: "Cloak Delta 94%", ok: false },
                    { name: "APAC-SG · AS9506 Singtel", tag: "Match Quorum", ok: false },
                    { name: "LATAM-BR · AS28573 Claro", tag: "Permit2 Hook", ok: false },
                    { name: "EU-DE · AS3320 Deutsche Telekom", tag: "Seaport Hook", ok: false },
                  ].map((r) => (
                    <div
                      key={r.name}
                      className="flex items-center justify-between rounded-tile px-2.5 py-1.5 hover:bg-white/[.03]"
                    >
                      <span className="flex items-center gap-2 text-fg">
                        <span
                          className={`size-1.5 rounded-full ${r.ok ? "bg-green" : "bg-red"}`}
                        />
                        {r.name}
                      </span>
                      <span className="text-[11px] text-dim">{r.tag}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {stepIdx === 1 && (
              <div className="rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
                <div className="flex items-center justify-between border-b border-white/[.06] pb-2.5 font-mono text-[11.5px]">
                  <span className="text-fg">pbqc_rtt_verify + ml_dsa_65</span>
                  <span className="text-green">3.17 ms sign+verify</span>
                </div>
                <div className="mt-3 space-y-2.5 font-mono text-[12px]">
                  <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
                    <div className="text-blue">POST /rtt-challenge/init -&gt; challenge_nonce</div>
                    <div className="mt-1 text-dim">fiber speed 200 km/ms · meander factor 1.35x</div>
                  </div>
                  <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
                    <div className="text-green">NIST FIPS 204 ML-DSA-65 + Ed25519</div>
                    <div className="mt-1 text-dim">4-leaf TranscriptMerkle(tls, http, dom, ctx)</div>
                  </div>
                </div>
              </div>
            )}

            {stepIdx === 2 && (
              <div className="rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
                <div className="flex items-center justify-between border-b border-white/[.06] pb-2.5 font-mono text-[11.5px]">
                  <span className="text-fg">yuma_crv3_epoch</span>
                  <span className="text-fg">block 8606802</span>
                </div>
                <pre className="mt-3 overflow-x-auto font-mono text-[11.5px] leading-relaxed text-body">
{`S_i = (
  0.35*correctness + 0.25*geo_score +
  0.20*(0.60*consensus + 0.40*novelty) +
  0.10*evidence + 0.10*speed // floor 800ms
) * tier_mult * sybil_1_over_k;`}
                </pre>
                <div className="mt-2 font-mono text-[11px] text-green">
                  reveal_round 34607588 committed on NetUID 682
                </div>
              </div>
            )}

            {stepIdx === 3 && (
              <div className="space-y-3">
                <div className="rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
                  <div className="flex items-center justify-between text-[12.5px]">
                    <span className="font-medium text-fg">Verified Rust Hot Path Speedups</span>
                    <span className="font-mono text-[11px] text-dim">vantage.exe bench</span>
                  </div>
                  <div className="mt-3 space-y-2 font-mono text-[12px]">
                    {[
                      { label: "Keccak-256 Registry ABI", ratio: "553x faster", pct: "96%" },
                      { label: "Yuma CRv3 Weight Math", ratio: "13.3x faster", pct: "74%" },
                      { label: "HTML Drainer Parser", ratio: "6.6x faster", pct: "56%" },
                    ].map((row) => (
                      <div key={row.label}>
                        <div className="flex justify-between text-[11.5px] text-text">
                          <span>{row.label}</span>
                          <span className="text-green">{row.ratio}</span>
                        </div>
                        <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-[#0b0b0d]">
                          <div className="h-full rounded-full bg-fg" style={{ width: row.pct }} />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Right SVG Fan-Out Wires + Output Pills */}
          <div className="flex flex-wrap items-center justify-center gap-2 md:flex-nowrap md:gap-0">
            <svg
              aria-hidden="true"
              viewBox="0 0 64 120"
              className="hidden h-[120px] w-14 shrink-0 text-white/25 md:block"
              fill="none"
            >
              {current.rightPills.map((_, i) => {
                const endY =
                  current.rightPills.length === 1
                    ? 60
                    : 32 + (i / (current.rightPills.length - 1)) * 56;
                return (
                  <g key={i}>
                    <path
                      d={`M0 60 C 32 60, 32 ${endY}, 60 ${endY}`}
                      stroke="currentColor"
                      strokeWidth="1.2"
                    />
                    <circle cx="60" cy={endY} r="2.2" fill="currentColor" />
                  </g>
                );
              })}
            </svg>
            <div className="flex flex-wrap justify-center gap-2 md:flex-col md:items-start">
              {current.rightPills.map((pill) => (
                <span
                  key={pill}
                  className="inline-flex h-8 items-center gap-2 rounded-full border border-white/[.09] bg-raised px-3 font-mono text-[11.5px] text-fg shadow-soft"
                >
                  <span className="size-1.5 rounded-full bg-green" />
                  {pill}
                </span>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
