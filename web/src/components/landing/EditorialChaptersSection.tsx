"use client";

import React, { useCallback, useRef, useState } from "react";
import {
  SfActivityIcon,
  SfCheckIcon,
  SfGuardShieldIcon,
  SfLockIcon,
  SfShieldCheckIcon,
  SfWaypointsIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import { MOTION_MQ, useStage } from "@/components/motion/SmoothScroll";

const LETTER_TILTS = [-14, 9, -6, 12, -10, 16];

function SplitWord({ word, className }: { word: string; className: string }) {
  return (
    <h2 aria-label={word} className={className}>
      {Array.from(word).map((ch, idx) => (
        <span key={`${word}-${idx}`} data-lp="letter" aria-hidden="true" className="inline-block">
          {ch}
        </span>
      ))}
    </h2>
  );
}

function CornerGlyph({
  icon: Icon,
  positionClass,
  alertDot = false,
}: {
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
  positionClass: string;
  alertDot?: boolean;
}) {
  return (
    <span
      data-lp="glyph"
      aria-hidden="true"
      className={`absolute z-10 grid size-11 place-items-center rounded-full border border-white/[.1] bg-card-grad text-muted shadow-soft md:size-14 ${positionClass}`}
    >
      <Icon className="size-5 md:size-6" />
      {alertDot && <span className="absolute top-1 right-1 size-2 rounded-full bg-red" />}
    </span>
  );
}

export function EditorialChaptersSection() {
  const ch1Ref = useRef<HTMLDivElement | null>(null);
  const ch2Ref = useRef<HTMLDivElement | null>(null);
  const ch3Ref = useRef<HTMLDivElement | null>(null);
  const [triageFilter, setTriageFilter] = useState<"quarantined" | "clean" | "waf" | "slashed">(
    "quarantined",
  );
  const [searchQuery, setSearchQuery] = useState("");

  const setupChapter = useCallback((block: HTMLElement, g: typeof import("gsap").default) => {
    const isDesktop = window.matchMedia("(min-width: 768px)").matches;
    const delta = isDesktop ? 26 : 8;
    const q = g.utils.selector(block);
    const [visual] = q("[data-lp=visual]");
    if (!visual) return;

    g.timeline({
      scrollTrigger: {
        trigger: block,
        start: "top 85%",
        end: "top 25%",
        scrub: 0.6,
        invalidateOnRefresh: true,
      },
    })
      .fromTo(
        q("[data-lp=letter]"),
        {
          yPercent: -140,
          rotate: (i: number) => LETTER_TILTS[i % LETTER_TILTS.length],
          autoAlpha: 0,
        },
        {
          yPercent: 0,
          rotate: 0,
          autoAlpha: 1,
          ease: "bounce.out",
          stagger: 0.12,
          duration: 1,
        },
      )
      .fromTo(q("[data-lp=line]"), { autoAlpha: 0, y: 24 }, { autoAlpha: 1, y: 0, duration: 0.6 }, "-=0.4");

    const visualTl = g.timeline({
      scrollTrigger: {
        trigger: visual,
        start: "top 100%",
        end: "top 40%",
        scrub: 0.6,
        invalidateOnRefresh: true,
      },
    });
    visualTl.fromTo(
      visual,
      {
        y: isDesktop ? 140 : 88,
        scale: 0.96,
        rotateX: 12,
        autoAlpha: 0,
        transformPerspective: 1400,
        transformOrigin: "50% 0%",
      },
      {
        y: 0,
        scale: 1,
        rotateX: 0,
        autoAlpha: 1,
        ease: "power2.out",
      },
      0,
    );

    if (block.dataset.layout === "top") {
      visualTl.fromTo(
        q("[data-lp=head]"),
        { y: isDesktop ? 60 : 28 },
        { y: isDesktop ? -40 : -16, ease: "none" },
        0,
      );
    }

    const glyphTl = g.timeline({
      scrollTrigger: {
        trigger: block,
        start: "top bottom",
        end: "bottom top",
        scrub: true,
        invalidateOnRefresh: true,
      },
    });

    for (const [idx, glyph] of q("[data-lp=glyph]").entries()) {
      const d = idx ? -delta : delta;
      glyphTl.to(
        glyph,
        {
          keyframes: { x: [0, d, 0, -d, 0], y: [-d, 0, d, 0, -d], easeEach: "sine.inOut" },
          rotate: idx ? -40 : 40,
          ease: "none",
        },
        0,
      );
    }
  }, []);

  useStage(ch1Ref, setupChapter, MOTION_MQ);
  useStage(ch2Ref, setupChapter, MOTION_MQ);
  useStage(ch3Ref, setupChapter, MOTION_MQ);

  return (
    <section
      data-tone="words"
      aria-label="Probe, consensus, quarantine"
      className="overflow-x-clip"
    >
      {/* Chapter 1: Probe (left) */}
      <div
        ref={ch1Ref}
        data-lp="word"
        data-layout="left"
        className="mx-auto grid max-w-[1240px] items-center gap-6 px-4 py-8 md:min-h-[74svh] md:grid-cols-[4fr_7fr] md:gap-12 md:px-6 md:py-14"
      >
        <div data-lp="head">
          <SplitWord
            word="Probe"
            className="text-[clamp(48px,13vw,120px)] leading-[0.9] font-light tracking-[-0.06em] text-fg md:text-[clamp(72px,11vw,168px)]"
          />
          <p
            data-lp="line"
            className="mt-4 max-w-[420px] text-balance text-[15px] leading-relaxed text-muted md:mt-6 md:text-[18px]"
          >
            Open the same page from a datacenter and from a home connection, and record redirects,
            scripts, and wallet requests. Example trace below.
          </p>
        </div>

        <div data-lp="visual" className="relative min-w-0 space-y-4">
          <CornerGlyph icon={SfActivityIcon} positionClass="-top-6 left-2 md:-top-10 md:-left-4" />
          <CornerGlyph icon={SfWaypointsIcon} positionClass="-bottom-6 right-2 md:-right-4 md:-bottom-10" />

          {/* Top Compact Trace Card */}
          <div className="rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
            <div className="space-y-1.5 font-mono text-[11.5px] sm:text-[12px]">
              <div className="flex min-w-0 items-center gap-2 py-1 sm:gap-2.5">
                <span className="w-4 shrink-0 text-right text-dim">1</span>
                <span className="shrink-0 rounded-[5px] border border-green/35 bg-green/[.08] px-2 py-0.5 text-[10.5px] text-green">
                  BASELINE
                </span>
                <span className="min-w-0 truncate text-fg">US-DC.fetch(origin)</span>
                <span className="hidden truncate text-dim sm:inline">HTTP 200 · clean docs decoy</span>
                <span className="ml-auto shrink-0 text-dim">184ms</span>
              </div>
              <div className="flex min-w-0 items-center gap-2 py-1 pl-2 sm:gap-2.5 sm:pl-4">
                <span className="w-4 shrink-0 text-right text-dim">2</span>
                <span className="shrink-0 rounded-[5px] border border-yellow/35 bg-yellow/[.08] px-2 py-0.5 text-[10.5px] text-yellow">
                  WITNESS
                </span>
                <span className="min-w-0 truncate text-fg">APAC-ID.sandbox(UID 10001)</span>
                <span className="hidden truncate text-dim sm:inline">EIP-6963 0xf729..C24B (no keys)</span>
                <span className="ml-auto shrink-0 text-dim">1,420ms</span>
              </div>
              <div className="flex min-w-0 items-center gap-2 py-1 pl-2 sm:gap-2.5 sm:pl-4">
                <span className="w-4 shrink-0 text-right text-dim">3</span>
                <span className="shrink-0 rounded-[5px] border border-red/35 bg-red/[.08] px-2 py-0.5 text-[10.5px] text-red">
                  CALLDATA
                </span>
                <span className="min-w-0 truncate text-fg">Permit2.permitTransferFrom</span>
                <span className="hidden truncate text-dim sm:inline">spender 0x9f4c...</span>
                <span className="ml-auto shrink-0 text-red">94%</span>
              </div>
            </div>
          </div>

          {/* Framed Dot-Grid Node Pair */}
          <div className="rounded-card border border-white/[.08] bg-[#0d0d0f] dot-grid p-4 sm:p-5">
            <div className="mb-3 flex items-center justify-between font-mono text-[11.5px] text-dim">
              <span className="inline-flex items-center gap-2 text-text">
                <span className="size-1.5 rounded-full bg-fg" />
                Differential frame graph
              </span>
              <span>4 stages</span>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="lab-card">
                <div className="lab-body">
                  <div className="lab-inner space-y-1.5 text-[12px]">
                    <div className="flex items-center justify-between">
                      <span className="rounded-[5px] border border-yellow/35 bg-yellow/[.08] px-2 py-0.5 font-mono text-[10.5px] text-yellow">
                        RTT BOUND
                      </span>
                      <span className="font-mono text-green">200 km/ms</span>
                    </div>
                    <div className="flex justify-between pt-2 font-mono text-[11.5px]">
                      <span className="text-dim">meander</span>
                      <span className="text-fg">1.35x fiber</span>
                    </div>
                    <div className="flex justify-between font-mono text-[11.5px]">
                      <span className="text-dim">geo_score</span>
                      <span className="text-green">0.95 pass</span>
                    </div>
                  </div>
                </div>
              </div>

              <div className="lab-card">
                <div className="lab-body">
                  <div className="lab-inner space-y-1.5 text-[12px]">
                    <div className="flex items-center justify-between">
                      <span className="rounded-[5px] border border-cyan/35 bg-cyan/[.08] px-2 py-0.5 font-mono text-[10.5px] text-cyan">
                        2PC-TLS + MERKLE
                      </span>
                      <span className="font-mono text-fg">&lt;32 KB .tlsn</span>
                    </div>
                    <div className="flex justify-between pt-2 font-mono text-[11.5px]">
                      <span className="text-dim">tls_presentation</span>
                      <span className="text-fg">&lt;= 25 ms cap</span>
                    </div>
                    <div className="flex justify-between font-mono text-[11.5px]">
                      <span className="text-dim">geo_rtt</span>
                      <span className="text-fg">2(d+r)*1.35/200 + 45 ms</span>
                    </div>
                    <div className="flex justify-between font-mono text-[11.5px]">
                      <span className="text-dim">witness</span>
                      <span className="text-fg">vantage-tlsn 2PC</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Chapter 2: Consensus (right) */}
      <div
        ref={ch2Ref}
        data-lp="word"
        data-layout="right"
        className="mx-auto grid max-w-[1240px] items-center gap-6 px-4 py-8 md:min-h-[74svh] md:grid-cols-[7fr_4fr] md:gap-12 md:px-6 md:py-14"
      >
        <div data-lp="head" className="md:order-last md:text-right">
          <SplitWord
            word="Verify"
            className="text-[clamp(48px,13vw,120px)] leading-[0.9] font-light tracking-[-0.06em] text-fg md:text-[clamp(72px,11vw,168px)]"
          />
          <p
            data-lp="line"
            className="mt-4 max-w-[420px] text-balance text-[15px] leading-relaxed text-muted md:mt-6 md:ml-auto md:text-[18px]"
          >
            Score miners with Commit-Reveal weights and publish one 32-byte Merkle root per epoch on chain.
          </p>
        </div>

        <div data-lp="visual" className="relative min-w-0">
          <CornerGlyph icon={SfLockIcon} positionClass="-top-6 right-2 md:-top-10 md:-right-4" />
          <CornerGlyph icon={SfShieldCheckIcon} positionClass="-bottom-6 left-2 md:-bottom-10 md:-left-4" />

          <div className="overflow-hidden rounded-card border border-white/[.08] bg-[#131315] shadow-soft">
            <div className="flex items-center gap-2 border-b border-white/[.06] px-4 py-2.5">
              <span aria-hidden="true" className="flex gap-1.5">
                <span className="size-2.5 rounded-full bg-white/[.12]" />
                <span className="size-2.5 rounded-full bg-white/[.12]" />
                <span className="size-2.5 rounded-full bg-white/[.12]" />
              </span>
              <span className="ml-2 rounded-md bg-white/[.06] px-2.5 py-1 font-mono text-[11.5px] text-fg">
                VantageThreatRegistry.sol
              </span>
              <span className="ml-auto hidden whitespace-nowrap font-mono text-[11.5px] text-dim sm:inline">excerpt</span>
            </div>

            <pre className="overflow-x-auto p-5 font-mono text-[12px] leading-[1.7] text-body">
              <code>
                <span className="tok-keyword">contract</span>{" "}
                <span className="tok-type">VantageThreatRegistry</span> {"{\n"}
                {"  "}
                <span className="tok-keyword">struct</span> EpochRoot {"{\n"}
                {"    "}
                <span className="tok-type">bytes32</span> root;{" "}
                <span className="tok-comment">// Merkle root of the epoch</span>
                {"\n"}
                {"    "}
                <span className="tok-type">uint32</span> leafCount;{" "}
                <span className="tok-comment">// sites in the batch</span>
                {"\n"}
                {"    "}
                <span className="tok-type">uint40</span> publishedAt;{" "}
                <span className="tok-comment">// block time</span>
                {"\n"}
                {"    "}
                <span className="tok-type">uint16</span> signers;{" "}
                <span className="tok-comment">// 1 or M-of-N</span>
                {"\n"}
                {"    "}
                <span className="tok-type">bool</span> revoked;{" "}
                <span className="tok-comment">// delist switch</span>
                {"\n"}
                {"    "}
                <span className="tok-type">address</span> publisher;{" "}
                <span className="tok-comment">// who sent it</span>
                {"\n"}
                {"  }\n\n"}
                {"  "}
                <span className="tok-keyword">function</span> verifyThreat(uint64 epoch, bytes32 domainHash,{"\n"}
                {"    "}bytes32 presentationCommitment, bytes32 regionCode, uint8 verdict,{"\n"}
                {"    "}bytes32[] calldata proof) <span className="tok-keyword">external view returns</span> (bool);{"\n"}
                {"}"}
              </code>
            </pre>
          </div>
        </div>
      </div>

      {/* Chapter 3: Triage / Quarantine (top) */}
      <div
        ref={ch3Ref}
        data-lp="word"
        data-layout="top"
        className="mx-auto grid max-w-[1240px] items-center gap-6 px-4 py-8 md:min-h-[74svh] md:gap-12 md:px-6 md:py-14"
      >
        <div data-lp="head" className="text-center">
          <SplitWord
            word="Triage"
            className="text-[clamp(52px,15vw,136px)] leading-[0.9] font-light tracking-[-0.06em] text-fg md:text-[clamp(80px,14vw,200px)]"
          />
          <p
            data-lp="line"
            className="mx-auto mt-4 max-w-[460px] text-balance text-[15px] leading-relaxed text-muted md:mt-6 md:text-[18px]"
          >
            Distinct drainer selectors, regional witnesses, and pre-sign blocks unified per origin.
          </p>
        </div>

        <div data-lp="visual" className="relative mx-auto w-full max-w-[1040px] min-w-0">
          <CornerGlyph
            icon={SfGuardShieldIcon}
            positionClass="-top-6 left-2 md:-top-10 md:-left-4"
            alertDot
          />
          <CornerGlyph icon={SfCheckIcon} positionClass="-bottom-6 right-2 md:-right-4 md:-bottom-10" />

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {/* Card 1: Source Calldata Highlight */}
            <div className="rounded-card border border-white/[.08] bg-card-grad p-5 shadow-soft">
              <div className="mb-3 flex items-center justify-between text-[13px] text-fg">
                <span>V-01 Permit2 off-chain signature sweep</span>
                <span className="font-mono text-[11px] text-red">Critical</span>
              </div>
              <div className="space-y-1 rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3 font-mono text-[11.5px] leading-relaxed">
                <div className="text-dim">55  const signer = await provider.getSigner();</div>
                <div className="text-dim">56  const deadline = MaxUint48;</div>
                <div className="-mx-3 border-l-2 border-red bg-red/[.12] px-3 py-0.5 text-fg">
                  57  await provider.request(&#123; method: &quot;eth_signTypedData_v4&quot; &#125;);
                </div>
                <div className="text-dim">58  // intercepted by Vantage Guard (-32000)</div>
              </div>
            </div>

            {/* Card 2: Status Triage Pills + Detail */}
            <div className="rounded-card border border-white/[.08] bg-card-grad p-5 shadow-soft">
              <div className="grid grid-cols-4 gap-2 text-center font-mono text-[11px] text-dim">
                <div>Vector</div>
                <div>Scheme</div>
                <div>Selector</div>
                <div>Gate</div>
              </div>
              <div className="mt-1 grid grid-cols-4 items-center gap-2 text-center font-mono text-[12px] text-fg">
                <div className="rounded-chip bg-raised py-1">Permit2</div>
                <div>2PC-TLS</div>
                <div>0x30f28b</div>
                <div className="text-red">-32000</div>
              </div>

              <div className="mt-4 flex flex-wrap gap-1 rounded-tile border border-white/[.07] bg-inset p-1">
                {(["quarantined", "clean", "waf", "slashed"] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setTriageFilter(st)}
                    className={`flex-1 rounded-chip px-2.5 py-1.5 text-[12px] capitalize transition-colors ${
                      triageFilter === st
                        ? "bg-primary font-medium text-primary-fg"
                        : "text-muted hover:text-fg"
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>

              <div className="mt-3 rounded-inner border border-white/[.06] bg-[#0b0b0d] px-3.5 py-3 text-[12.5px] text-muted">
                {triageFilter === "quarantined" &&
                  "Origin blocked in MV3 extension and POST /v1/rpc before wallet confirmation opens."}
                {triageFilter === "clean" &&
                  "Zero selector divergence across US-DC baseline and residential miners."}
                {triageFilter === "waf" &&
                  "Cloudflare/WAF challenge pages receive 0.30x partial credit instead of false positives."}
                {triageFilter === "slashed" &&
                  "Canary failure or superluminal RTT mismatch slashes weight to 0.000000."}
              </div>
            </div>

            {/* Card 3: Flow Matrix */}
            <div className="rounded-card border border-white/[.08] bg-card-grad p-5 shadow-soft">
              <div className="mb-3 flex items-center justify-between text-[13px] text-fg">
                <span className="inline-flex items-center gap-2">
                  <span className="size-1.5 rounded-full bg-fg" />
                  Vantage Flow
                </span>
                <span className="font-mono text-[11.5px] text-dim">8 region codes, 1 with a home miner</span>
              </div>
              <div className="space-y-2.5 font-mono text-[12px]">
                {[
                  { fn: "APAC-ID · AS7713", nodes: 7, alertAt: 5 },
                  { fn: "LATAM-BR · AS28573", nodes: 7, alertAt: 5 },
                  { fn: "EU-DE · AS3320", nodes: 6, alertAt: 4 },
                ].map((row) => (
                  <div key={row.fn} className="flex min-w-0 items-center justify-between gap-2 sm:gap-3">
                    <span className="w-28 shrink-0 truncate text-text sm:w-36">{row.fn}</span>
                    <div className="flex min-w-0 flex-1 items-center gap-1 sm:gap-1.5">
                      {Array.from({ length: row.nodes }).map((_, i) => (
                        <span
                          key={i}
                          className={`size-4 shrink-0 rounded-full border text-center text-[8.5px] leading-[14px] sm:size-5 sm:text-[9px] sm:leading-[18px] ${
                            i === row.alertAt
                              ? "border-red/60 bg-red/[.14] text-red"
                              : "border-white/[.12] bg-raised text-dim"
                          }`}
                        >
                          {i + 1}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Card 4: Quick Search Card */}
            <div className="min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-card-grad p-5 shadow-soft">
              <div className="flex min-h-[46px] min-w-0 items-center gap-2 rounded-tile border border-white/[.1] bg-inset px-3.5 focus-within:border-white/30">
                <SfShieldCheckIcon className="size-4 shrink-0 text-dim" aria-hidden="true" />
                <input
                  aria-label="Quick search vectors"
                  type="text"
                  value={searchQuery}
                  placeholder="Filter vectors (e.g. permit, seaport, rtt)..."
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="h-[44px] min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[12.5px]"
                />
                {searchQuery.length > 0 ? (
                  <button
                    type="button"
                    onClick={() => setSearchQuery("")}
                    aria-label="Clear vector filter"
                    className="inline-flex size-7 shrink-0 items-center justify-center rounded-full text-dim transition-colors hover:bg-white/[.08] hover:text-fg"
                  >
                    <SfXIcon className="size-3.5" aria-hidden="true" />
                  </button>
                ) : (
                  <span className="kbd shrink-0">⌘K</span>
                )}
              </div>
              <div className="mt-2.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                {[
                  { label: "All", q: "" },
                  { label: "Permit2", q: "permit" },
                  { label: "Seaport", q: "seaport" },
                  { label: "Physics", q: "physics" },
                ].map((chip) => {
                  const active = searchQuery.trim().toLowerCase() === chip.q;
                  return (
                    <button
                      key={chip.label}
                      type="button"
                      onClick={() => setSearchQuery(chip.q)}
                      aria-pressed={active}
                      className={`rounded-full border px-2.5 py-0.5 transition-colors ${
                        active
                          ? "border-transparent bg-primary font-medium text-primary-fg"
                          : "border-white/[.08] bg-inset text-muted hover:text-fg"
                      }`}
                    >
                      {chip.label}
                    </button>
                  );
                })}
              </div>
              <div className="mt-3 space-y-1.5 font-mono text-[12px]">
                {[
                  { code: "SEL-01", label: "Permit2.permitTransferFrom", tag: "Calldata" },
                  { code: "SEL-02", label: "Seaport.fulfillBasicOrder", tag: "Order" },
                  { code: "RTT-01", label: "200 km/ms fiber verification", tag: "Physics" },
                ]
                  .filter(
                    (it) =>
                      !searchQuery.trim() ||
                      it.label.toLowerCase().includes(searchQuery.toLowerCase()) ||
                      it.tag.toLowerCase().includes(searchQuery.toLowerCase()),
                  )
                  .map((it) => (
                    <div
                      key={it.code}
                      className="flex items-center justify-between gap-2 rounded-chip px-2.5 py-1.5 hover:bg-hover"
                    >
                      <span className="text-dim">{it.code}</span>
                      <span className="min-w-0 flex-1 truncate text-fg">{it.label}</span>
                      <span className="text-[11px] text-dim">{it.tag}</span>
                    </div>
                  ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
