"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, ChevronRight, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import { VantageLogo } from "@/components/brand/VantageLogo";

const PREVIEW_TABS = [
  {
    id: "inspector",
    label: "Inspector",
    route: "/workbench?tab=inspector",
    breadcrumb: "/workbench · Inspector",
    windowTitle: "Differential Probe",
    caption: "Compare US-DC datacenter decoys against regional residential witnesses in APAC-ID, APAC-SG, LATAM-BR, and EU-DE.",
  },
  {
    id: "telemetry",
    label: "Telemetry",
    route: "/workbench?tab=telemetry",
    breadcrumb: "/workbench · Telemetry",
    windowTitle: "Miner Quorum & NetworkWitness",
    caption: "Audit 1/k /24 Sybil decay, 0.25x datacenter caps, and PQC ML-DSA-65 signed probes live from GET /v1/telemetry.",
  },
  {
    id: "globe",
    label: "Globe",
    route: "/workbench?tab=telemetry",
    breadcrumb: "/workbench · Signal Globe",
    windowTitle: "3D Signal Arcs",
    caption: "Trace great-circle verification hops constrained by 200 km/ms fiber optics speed bounds.",
  },
  {
    id: "simulator",
    label: "Simulator",
    route: "/workbench?tab=simulator",
    breadcrumb: "/workbench · Simulator",
    windowTitle: "Yuma CRv3 Scorer",
    caption: "Stress-test Sybil /24 clone division, rotating canary slashing, and u16 weight summation to 65535.",
  },
  {
    id: "guard",
    label: "RPC Guard",
    route: "/workbench?tab=guard",
    breadcrumb: "/workbench · RPC Guard",
    windowTitle: "Pre-Click -32000 Gate",
    caption: "Reject Permit2 and Seaport wallet calls upstream inside chrome MV3 extensions and JSON-RPC middleware.",
  },
] as const;

export function ProductHubSection() {
  const [activeTabIdx, setActiveTabIdx] = useState(0);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) return;
    const timer = window.setInterval(() => {
      setActiveTabIdx((prev) => (prev + 1) % PREVIEW_TABS.length);
    }, 5500);
    return () => window.clearInterval(timer);
  }, [paused]);

  const currentTab = PREVIEW_TABS[activeTabIdx];

  return (
    <>
      {/* SECTION 2: Radial Packet Hub & 5-Tab Live Frame */}
      <section id="product" className="relative overflow-hidden py-24 md:py-32">
        <div className="mx-auto max-w-[1240px] px-4 text-center md:px-6">
          <h2 className="text-[clamp(30px,4vw,50px)] leading-[1.04] font-medium tracking-[-0.03em] text-fg">
            Start from real residential edges,
            <br />
            <span className="text-white/45">not a cloud blocklist.</span>
          </h2>
        </div>

        {/* 3-Arm Animated Hub Diagram (matching desktop_vp_01_y800.png) */}
        <div className="relative mx-auto mt-14 max-w-[960px] px-4">
          <div className="lp-hub-bg absolute -inset-x-6 -inset-y-12" aria-hidden="true" />

          <div className="relative flex flex-col items-center justify-center gap-8 py-6 md:grid md:grid-cols-[1fr_auto_1fr] md:items-center md:gap-0">
            {/* Left Medallion + Animated Horizontal Wire */}
            <div className="flex items-center justify-center md:justify-end">
              <Link
                href="/architecture#runtime"
                className="group flex flex-col items-center gap-2.5 no-underline"
              >
                <span className="lp-mark">
                  <svg viewBox="0 0 32 32" className="size-9" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                    <circle cx="16" cy="16" r="10" strokeDasharray="3 2" />
                    <path d="M12 21V11h5a3.2 3.2 0 0 1 0 6.4H12M16.5 17.4L20 21" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
                <span className="whitespace-nowrap text-[13px] text-dim transition-colors group-hover:text-muted">
                  Rust Engine
                </span>
              </Link>
              <div
                aria-hidden="true"
                className="relative mx-3 hidden h-px w-24 overflow-hidden bg-gradient-to-r from-white/15 to-white/35 md:block lg:w-36"
              >
                <span className="lp-packet-run absolute inset-y-0 left-0 w-10 bg-gradient-to-r from-transparent via-white to-transparent" />
              </div>
            </div>

            {/* Central Luminous Capsule */}
            <div className="flex flex-col items-center">
              <div className="lp-hub-core h-14 px-6">
                <VantageLogo size={22} />
              </div>

              {/* Downward Wire + Bottom Medallion */}
              <div
                aria-hidden="true"
                className="hidden h-20 w-px bg-gradient-to-b from-white/35 to-white/10 md:block"
              />
              <Link
                href="/architecture#math-registry"
                className="group mt-6 flex flex-col items-center gap-2.5 no-underline md:mt-0"
              >
                <span className="lp-mark">
                  <svg viewBox="0 0 24 24" className="size-7" fill="currentColor" aria-hidden="true">
                    <path d="M4.409 6.608L7.981.255l3.572 6.353H4.409zM8.411 0l3.569 6.348L15.552 0H8.411zm4.036 17.392l3.572 6.354 3.575-6.354h-7.147zm-.608-10.284h-7.43l3.715 6.607h7.43l-3.715-6.607zM12.592 24l3.569-6.348L19.733 24h-7.141z" />
                  </svg>
                </span>
                <span className="whitespace-nowrap text-[13px] text-dim transition-colors group-hover:text-muted">
                  Solidity Registry
                </span>
              </Link>
            </div>

            {/* Right Animated Wire + Bittensor Medallion */}
            <div className="flex items-center justify-center md:justify-start">
              <div
                aria-hidden="true"
                className="relative mx-3 hidden h-px w-24 overflow-hidden bg-gradient-to-l from-white/15 to-white/35 md:block lg:w-36"
              >
                <span
                  className="lp-packet-run absolute inset-y-0 left-0 w-10 bg-gradient-to-r from-transparent via-white to-transparent"
                  style={{ animationDelay: "-1.5s" }}
                />
              </div>
              <Link
                href="/architecture#security"
                className="group flex flex-col items-center gap-2.5 no-underline"
              >
                <span className="lp-mark">
                  <span className="font-mono text-[28px] font-medium leading-none">τ</span>
                </span>
                <span className="whitespace-nowrap text-[13px] text-dim transition-colors group-hover:text-muted">
                  NetUID 682
                </span>
              </Link>
            </div>
          </div>
        </div>

        {/* 5-Tab Auto-Cycling App Preview Window (matching desktop_vp_04_y3200.png) */}
        <div className="mx-auto mt-16 max-w-[1160px] px-4 md:px-6">
          <div className="flex flex-col items-center">
            <div
              role="tablist"
              aria-label="Vantage workbench views"
              onMouseEnter={() => setPaused(true)}
              onMouseLeave={() => setPaused(false)}
              className="mb-6 flex max-w-full gap-0.5 overflow-x-auto rounded-full border border-white/[.08] bg-[#0b0b0c]/90 p-1"
            >
              {PREVIEW_TABS.map((tab, idx) => {
                const selected = idx === activeTabIdx;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => {
                      setPaused(true);
                      setActiveTabIdx(idx);
                    }}
                    className={`relative overflow-hidden whitespace-nowrap rounded-full px-4 py-1.5 text-[13px] transition-colors ${
                      selected
                        ? "bg-white/[.09] text-fg"
                        : "text-muted hover:text-fg"
                    }`}
                  >
                    {tab.label}
                    {selected && (
                      <span
                        key={`${tab.id}-${paused ? "paused" : "play"}`}
                        aria-hidden="true"
                        className="lp-progress absolute inset-x-3 bottom-0.5 h-px bg-white/50"
                        style={{
                          "--t": "5500ms",
                          animationPlayState: paused ? "paused" : "running",
                        } as React.CSSProperties}
                      />
                    )}
                  </button>
                );
              })}
            </div>

            <div className="w-full overflow-hidden rounded-card border border-white/[.09] bg-[#0d0d0f] shadow-[0_30px_80px_-20px_rgba(0,0,0,.9)]">
              {/* macOS Window Top Chrome */}
              <div className="flex items-center gap-2 border-b border-white/[.06] px-4 py-2.5">
                <span aria-hidden="true" className="flex gap-1.5">
                  <span className="size-2.5 rounded-full bg-white/[.12]" />
                  <span className="size-2.5 rounded-full bg-white/[.12]" />
                  <span className="size-2.5 rounded-full bg-white/[.12]" />
                </span>
                <span className="ml-3 truncate rounded-md bg-white/[.06] px-2.5 py-1 text-[12px] text-text">
                  {currentTab.label}
                </span>
                <span className="ml-auto hidden truncate pl-3 font-mono text-[11.5px] text-dim sm:block">
                  {currentTab.breadcrumb}
                </span>
              </div>

              {/* Preview Stage Body */}
              <div className="dot-grid p-5 sm:p-8">
                <div className="flex flex-col justify-between gap-4 border-b border-white/[.07] pb-5 sm:flex-row sm:items-center">
                  <div className="text-left">
                    <div className="font-mono text-[11.5px] text-dim">{currentTab.windowTitle}</div>
                    <p className="mt-1 max-w-[60ch] text-[14px] text-body">{currentTab.caption}</p>
                  </div>
                  <Link
                    href={currentTab.route}
                    className="hdr-pill sm shrink-0 self-start no-underline sm:self-center"
                  >
                    <span>Open view</span>
                    <ChevronRight className="size-3 text-dim" aria-hidden="true" />
                  </Link>
                </div>

                {/* Tactile Preview Grid per Tab */}
                {currentTab.id === "inspector" && (
                  <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-2">
                    <div className="lab-card">
                      <div className="lab-card-head">
                        <span className="kdot" />
                        <b>Baseline · US-DC</b>
                        <span className="lab-badge ok">
                          <i />
                          200 OK
                        </span>
                      </div>
                      <div className="lab-body">
                        <div className="lab-inner space-y-2 text-left">
                          <div className="flex justify-between font-mono text-[12px]">
                            <span className="text-muted">AS16509 Datacenter</span>
                            <span className="text-fg">184 ms</span>
                          </div>
                          <div className="rounded-tile border border-white/[.06] bg-[#0b0b0d] p-3 font-mono text-[11.5px] text-muted">
                            &lt;h1&gt;Governance &amp; Staking Docs&lt;/h1&gt;
                          </div>
                          <div className="font-mono text-[11.5px] text-dim">0 drainer hooks observed</div>
                        </div>
                      </div>
                    </div>

                    <div className="lab-card">
                      <div className="lab-card-head">
                        <span className="kdot" />
                        <b>Witness · LATAM-BR</b>
                        <span className="lab-badge revert">
                          <i />
                          Delta 92%
                        </span>
                      </div>
                      <div className="lab-body run-revert">
                        <div className="lab-inner space-y-2 text-left">
                          <div className="flex justify-between font-mono text-[12px]">
                            <span className="text-muted">AS28573 Residential</span>
                            <span className="text-red">0x30f28b7a</span>
                          </div>
                          <div className="rounded-tile border border-white/[.06] bg-[#0b0b0d] p-3 font-mono text-[11.5px] text-red">
                            Permit2.permitTransferFrom(spender, amount)
                          </div>
                          <div className="font-mono text-[11.5px] text-green">
                            QUARANTINED · error -32000 active
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {currentTab.id === "telemetry" && (
                  <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-3">
                    {[
                      { uid: "#1 APAC-ID", tier: "1.00x residential", rtt: "1,400 ms", weight: "0.3712", ok: true },
                      { uid: "#3 LATAM-BR", tier: "0.50x /24 sybil", rtt: "1,200 ms", weight: "0.1150", ok: true },
                      { uid: "#7 APAC-SG", tier: "Canary slash", rtt: "900 ms", weight: "0.0000", ok: false },
                    ].map((row) => (
                      <div key={row.uid} className="lab-card">
                        <div className={`lab-body ${row.ok ? "run-pass" : "run-revert"}`}>
                          <div className="lab-inner space-y-2 text-left font-mono text-[12px]">
                            <div className="flex items-center justify-between text-fg">
                              <span>{row.uid}</span>
                              <span className={row.ok ? "text-green" : "text-red"}>
                                {row.ok ? "PASS" : "SLASH"}
                              </span>
                            </div>
                            <div className="text-muted">{row.tier}</div>
                            <div className="flex justify-between pt-1 text-dim">
                              <span>{row.rtt}</span>
                              <span className="text-fg">w={row.weight}</span>
                            </div>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {currentTab.id === "globe" && (
                  <div className="mt-6 rounded-card border border-white/[.07] bg-inner-grad p-5 text-left">
                    <div className="grid grid-cols-2 gap-3 font-mono text-[12px] sm:grid-cols-4">
                      {[
                        { reg: "APAC-ID", city: "Jakarta", bound: "200 km/ms verified", ms: "1,420 ms" },
                        { reg: "APAC-SG", city: "Singapore", bound: "200 km/ms verified", ms: "1,180 ms" },
                        { reg: "LATAM-BR", city: "Sao Paulo", bound: "200 km/ms verified", ms: "1,690 ms" },
                        { reg: "EU-DE", city: "Frankfurt", bound: "200 km/ms verified", ms: "980 ms" },
                      ].map((node) => (
                        <div key={node.reg} className="rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5">
                          <div className="flex items-center gap-2 text-fg">
                            <span className="size-1.5 rounded-full bg-green" />
                            <span>{node.reg}</span>
                          </div>
                          <div className="mt-1 text-muted">{node.city}</div>
                          <div className="mt-2 text-[11px] text-dim">{node.ms} · {node.bound}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {currentTab.id === "simulator" && (
                  <div className="mt-6 rounded-card border border-white/[.07] bg-inner-grad p-5 text-left font-mono text-[12px]">
                    <div className="flex items-center justify-between border-b border-white/[.06] pb-3 text-muted">
                      <span>POST /v1/simulate · reward.rs</span>
                      <span className="text-fg">u16 sum: 65535</span>
                    </div>
                    <div className="mt-3 space-y-2.5">
                      {[
                        { name: "UID #1 honest_res_id", pct: 46, color: "bg-green" },
                        { name: "UID #2 honest_res_sg", pct: 40, color: "bg-green" },
                        { name: "UID #3 sybil_slash24", pct: 14, color: "bg-yellow" },
                      ].map((bar) => (
                        <div key={bar.name}>
                          <div className="flex justify-between text-[11.5px] text-text">
                            <span>{bar.name}</span>
                            <span>{bar.pct}.00%</span>
                          </div>
                          <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-[#0b0b0d]">
                            <div className={`h-full rounded-full ${bar.color}`} style={{ width: `${bar.pct}%` }} />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {currentTab.id === "guard" && (
                  <div className="mt-6 rounded-card border border-white/[.07] bg-[#0b0b0d] p-5 text-left font-mono text-[12px]">
                    <div className="flex items-center justify-between text-red">
                      <span className="inline-flex items-center gap-2">
                        <ShieldAlert className="size-4" aria-hidden="true" />
                        POST /v1/rpc -&gt; JSON-RPC error -32000
                      </span>
                      <span>PRE-SIGN BLOCK</span>
                    </div>
                    <pre className="mt-3 overflow-x-auto text-body">
{`{
  "jsonrpc": "2.0",
  "error": { "code": -32000, "message": "Vantage Guard blocked Permit2.permitTransferFrom" },
  "blocked": true
}`}
                    </pre>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 3: One-Click Statement + 4 Corner Vignette Cards (matching desktop_vp_05_y4000.png) */}
      <section className="relative mx-auto max-w-[1240px] px-4 py-24 md:px-6 md:py-36">
        <div className="relative flex min-h-[340px] items-center justify-center">
          {/* Subtle floating corner node cards on desktop (pointer-events-none decorative context) */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-0 left-2 hidden w-[210px] -rotate-6 rounded-card border border-white/[.07] bg-card-grad p-3 opacity-80 shadow-soft lg:block"
          >
            <div className="mb-1.5 flex items-center gap-1.5 text-[11.5px] text-fg">
              <span className="size-1.5 rounded-full bg-fg" />
              <span>Origin · airdrop</span>
            </div>
            <div className="rounded-inner border border-white/[.06] bg-inset p-2 font-mono text-[10.5px] text-muted">
              region LATAM-BR
            </div>
          </div>

          <div
            aria-hidden="true"
            className="pointer-events-none absolute top-2 right-2 hidden w-[220px] rotate-6 rounded-card border border-red/40 bg-card-grad p-3 opacity-80 shadow-soft lg:block"
          >
            <div className="mb-1.5 flex items-center justify-between text-[11.5px] text-fg">
              <span>Call POST /v1/scan</span>
              <span className="font-mono text-[10px] text-red">92%</span>
            </div>
            <div className="rounded-inner border border-white/[.06] bg-inset p-2 font-mono text-[10.5px] text-red">
              0x30f28b7a Permit2
            </div>
          </div>

          <div
            aria-hidden="true"
            className="pointer-events-none absolute bottom-0 left-6 hidden w-[210px] rotate-3 rounded-card border border-green/35 bg-card-grad p-3 opacity-80 shadow-soft lg:block"
          >
            <div className="mb-1.5 flex items-center gap-1.5 text-[11.5px] text-fg">
              <span className="size-1.5 rounded-full bg-green" />
              <span>Expect -32000</span>
            </div>
            <div className="rounded-inner border border-white/[.06] bg-inset p-2 font-mono text-[10.5px] text-green">
              held · blocked
            </div>
          </div>

          <div
            aria-hidden="true"
            className="pointer-events-none absolute right-6 bottom-2 hidden w-[210px] -rotate-3 rounded-card border border-green/35 bg-card-grad p-3 opacity-80 shadow-soft lg:block"
          >
            <div className="mb-1.5 flex items-center gap-1.5 text-[11.5px] text-fg">
              <span className="size-1.5 rounded-full bg-green" />
              <span>Witness PQC</span>
            </div>
            <div className="rounded-inner border border-white/[.06] bg-inset p-2 font-mono text-[10.5px] text-body">
              ML-DSA-65 verified
            </div>
          </div>

          {/* Center Statement */}
          <p className="relative z-10 max-w-[900px] text-center text-[clamp(34px,5.4vw,72px)] leading-[1.15] font-light tracking-[-0.035em] text-fg">
            You can{" "}
            <Link
              href="/workbench?tab=inspector"
              className="inline-flex translate-y-[-0.1em] items-center gap-[0.28em] rounded-[0.32em] bg-mint px-[0.42em] py-[0.1em] align-middle text-[0.62em] font-normal text-primary-fg no-underline shadow-[0_10px_40px_-8px_rgba(134,239,172,.45)] transition-transform hover:-translate-y-[0.14em]"
            >
              <Play className="size-[0.7em] fill-current" aria-hidden="true" />
              <span>Probe</span>
            </Link>{" "}
            any origin
            <br />
            <span className="text-white/45">with one click.</span>
          </p>
        </div>
      </section>
    </>
  );
}
