"use client";

import React, { useCallback, useRef, useState } from "react";
import {
  SfActivityIcon,
  SfEyeIcon,
  SfGuardShieldIcon,
  SfWaypointsIcon,
} from "@/components/AppleIcons";
import { MOTION_MQ, Reveal, scrollToY, useStage } from "@/components/motion/SmoothScroll";

interface IoPill {
  t: string;
  code?: boolean;
  tone?: "ok" | "bad" | "warn";
}

interface LayerSpec {
  num: string;
  title: string;
  summary: string;
  detail: string;
  leftPills: IoPill[];
  rightPills: IoPill[];
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
}

const LAYERS: LayerSpec[] = [
  {
    num: "1",
    title: "Tier-0/1 Pre-Sign & Sandbox",
    summary: "Simulate EVM (revm 43.0.3) / Solana (LiteSVM 0.18.4) state-diffs and rquickjs 0.15 (2 MiB) honey-wallets.",
    detail:
      "Validator pins DNS A/AAAA records, injects a zero-key EIP-6963 honey-wallet, and evaluates tract-onnx 0.23 origin classifiers before escalating to UID 10001 Playwright BrowserPool (Lightpanda CDP-compatible).",
    leftPills: [
      { t: "revm 43 / LiteSVM", code: true },
      { t: "rquickjs 2 MiB", code: true },
    ],
    rightPills: [{ t: "State-Diff + DOM" }],
    icon: SfActivityIcon,
  },
  {
    num: "2",
    title: "vantage-tlsn & PBQC RTT",
    summary: "Enforce 200 km/ms PBQC RTT physics (redacted TLS presentation cap <= 25 ms; geo-RTT 2(d+r)*1.35/200 + 45 ms jitter budget) and vantage-tlsn (2PC-TLS) proofs.",
    detail:
      "Designed for one US datacenter view against 7 home regions. One home region (APAC-ID) has run so far. TLSNotary proofs (tlsn 0.1.0-beta.1) are optional and not used on NetUID 682 yet.",
    leftPills: [
      { t: "vantage-tlsn 2PC", code: true },
      { t: "200 km/ms RTT", code: true },
    ],
    rightPills: [
      { t: "<32 KB .tlsn", tone: "ok" },
      { t: "1-vs-7 design" },
    ],
    icon: SfEyeIcon,
  },
  {
    num: "3",
    title: "Score & CRv3 Commit",
    summary: "Apply 1/k /24 Sybil decay and submit Commit-Reveal v3 weights.",
    detail:
      "Reward math in vantage-core caps datacenter ASNs at 0.25x vs 1.0x residential nodes and commits encrypted u16 weight vectors summing to 65535 on NetUID 682.",
    leftPills: [
      { t: "1/k /24 Sybil" },
      { t: "0.25x DC Cap", tone: "warn" },
      { t: "Canary Trap", tone: "bad" },
    ],
    rightPills: [{ t: "Yuma NetUID 682", tone: "ok" }],
    icon: SfWaypointsIcon,
  },
  {
    num: "4",
    title: "Quarantine & Merkle v3",
    summary: "Enforce -32000 pre-click RPC blocks and verify per-epoch Merkle roots.",
    detail:
      "Corroborated /24 detections block Permit2, Seaport BulkOrder, ERC20.transfer, and Solana signAllTransactions while anchoring OZ StandardMerkleTree roots (77/77 Foundry tests).",
    leftPills: [
      { t: "30.68 us Rust", code: true },
      { t: "77/77 Foundry", code: true },
      { t: "95.86 us Yuma", code: true },
    ],
    rightPills: [
      { t: "Block -32000", tone: "bad" },
      { t: "v3 verifyThreat", tone: "ok" },
    ],
    icon: SfGuardShieldIcon,
  },
];

const STEP_DUR = 2.4;
const TOTAL_DUR = STEP_DUR * LAYERS.length + 0.9;
const stepAt = (i: number) => STEP_DUR * i;

const CLIP_BOTTOM = "inset(100% 0% 0% 0%)";
const CLIP_OPEN = "inset(0% 0% 0% 0%)";
const CLIP_LEFT = "inset(0% 100% 0% 0%)";
const ioY = (i: number, n: number) => 100 + (i - (n - 1) / 2) * 56;

function IoPillChip({ io }: { io: IoPill }) {
  const dotColor =
    io.tone === "bad"
      ? "bg-red"
      : io.tone === "warn"
        ? "bg-yellow"
        : io.tone === "ok"
          ? "bg-green"
          : null;

  return (
    <span
      className={`inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-full border border-white/[.09] bg-raised px-3 text-[11.5px] text-fg shadow-soft ${
        io.code ? "font-mono" : ""
      }`}
    >
      {dotColor && <span className={`size-1.5 rounded-full ${dotColor}`} />}
      <span>{io.t}</span>
    </span>
  );
}

function IoWireBank({ items, side }: { items: IoPill[]; side: "in" | "out" }) {
  const isIn = side === "in";
  const paths = items
    .map((_, idx) => {
      const y = ioY(idx, items.length);
      const [y1, y2] = isIn ? [y, 100] : [100, y];
      return `M0 ${y1}C24 ${y1} 24 ${y2} 48 ${y2}`;
    })
    .join("");

  return (
    <div
      data-lp={side}
      className={`lp-how-io absolute inset-0 flex ${isIn ? "" : "flex-row-reverse"}`}
    >
      <div className="relative flex-1">
        {items.map((pill, idx) => (
          <span
            key={pill.t}
            className={`absolute -translate-y-1/2 ${isIn ? "right-0" : "left-0"}`}
            style={{ top: ioY(idx, items.length) }}
          >
            <IoPillChip io={pill} />
          </span>
        ))}
      </div>
      <svg
        aria-hidden="true"
        data-lp="wire"
        width={48}
        height={200}
        viewBox="0 0 48 200"
        className="flex-none overflow-visible"
        fill="none"
      >
        <path d={paths} stroke="var(--wire)" strokeWidth="1" />
        {items.map((pill, idx) => (
          <circle
            key={pill.t}
            cx={isIn ? 0 : 48}
            cy={ioY(idx, items.length)}
            r="2.5"
            fill="var(--wire-on)"
          />
        ))}
      </svg>
    </div>
  );
}

function StepWidget({ idx }: { idx: number }) {
  if (idx === 0) {
    return (
      <div className="w-full max-w-[600px] rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
        <div className="flex items-center justify-between border-b border-white/[.06] pb-2.5">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-white/15" />
            <span className="size-2 rounded-full bg-white/15" />
            <span className="size-2 rounded-full bg-white/15" />
          </span>
          <span className="rounded-md bg-white/[.06] px-2.5 py-0.5 font-mono text-[11px] text-fg">
            dual-asn probe
          </span>
          <span className="font-mono text-[11px] text-dim">example</span>
        </div>
        <div className="mt-3 space-y-2 font-mono text-[12px]">
          {[
            { name: "US-DC · AS16509 Baseline", tag: "Decoy 200", ok: true },
            { name: "APAC-ID · AS7713 Telkom", tag: "Cloak Delta 94%", ok: false },
            { name: "APAC-SG / APAC-VN · Residential", tag: "CGNAT Relay", ok: false },
            { name: "LATAM-BR · AS28573 Claro", tag: "Permit2 Hook", ok: false },
            { name: "EU-DE / EU-GB / US-EAST", tag: "Seaport Hook", ok: false },
          ].map((r) => (
            <div
              key={r.name}
              className="flex min-w-0 items-center justify-between gap-2 rounded-tile px-2.5 py-1.5 hover:bg-white/[.03]"
            >
              <span className="flex min-w-0 items-center gap-2 text-fg">
                <span className={`size-1.5 shrink-0 rounded-full ${r.ok ? "bg-green" : "bg-red"}`} />
                <span className="truncate">{r.name}</span>
              </span>
              <span className="shrink-0 text-[11px] text-dim">{r.tag}</span>
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (idx === 1) {
    return (
      <div className="w-full max-w-[600px] rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
        <div className="flex items-center justify-between border-b border-white/[.06] pb-2.5 font-mono text-[11.5px]">
          <span className="text-fg">tlsn_2pc_witness + pbqc_rtt</span>
          <span className="text-green">8 region codes · &lt;32 KB .tlsn</span>
        </div>
        <div className="mt-3 space-y-2.5 font-mono text-[12px]">
          <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
            <div className="text-blue">POST /rtt-challenge/init -&gt; RTT &lt;= 2(d+r) x 1.35 / 200 + 45 ms</div>
            <div className="mt-1 text-dim">fiber speed 200 km/ms · 1-vs-7 regions by design, 1 home region so far</div>
          </div>
          <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
            <div className="text-green">vantage-tlsn (2PC-TLS .presentation.tlsn)</div>
            <div className="mt-1 text-dim">Redacted TLS 1.2 witness (tlsn 0.1.0-beta.1), optional, not used on NetUID 682 yet</div>
          </div>
        </div>
      </div>
    );
  }

  if (idx === 2) {
    return (
      <div className="w-full max-w-[600px] rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
        <div className="flex items-center justify-between border-b border-white/[.06] pb-2.5 font-mono text-[11.5px]">
          <span className="text-fg">yuma_crv3_epoch</span>
          <span className="text-fg">block 8,664,964 · 8 UIDs</span>
        </div>
        <pre className="mt-3 overflow-x-auto font-mono text-[11.5px] leading-relaxed text-body">
{`S_i = (
  0.35*correctness + 0.25*geo_score +
  0.20*(0.60*consensus + 0.40*novelty) +
  0.10*evidence + 0.10*speed // floor 800ms
) * tier_mult * sybil_1_over_k;`}
        </pre>
        <div className="mt-2 font-mono text-[11px] text-green">
          NetUID 682 CRv3 · last_step 8,664,943 · UID 4 (0.8281, 1.0x) &amp; UID 0 burn (0.0852)
        </div>
      </div>
    );
  }

  return (
    <div className="w-full max-w-[600px] rounded-card border border-white/[.08] bg-[#131315] p-4 shadow-soft">
      <div className="flex items-center justify-between text-[12.5px]">
        <span className="font-medium text-fg">Rust hot path, measured on Linux CI</span>
        <span className="font-mono text-[11px] text-dim">vantage.exe bench</span>
      </div>
      <div className="mt-3 space-y-2 font-mono text-[12px]">
        {[
          { label: "Keccak-256 report ID", ratio: "2.37 us", pct: "3%" },
          { label: "HTML drainer parser", ratio: "30.68 us", pct: "32%" },
          { label: "4-epoch Yuma weight math", ratio: "95.86 us", pct: "100%" },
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
  );
}

export function FourLayersSection() {
  const howRef = useRef<HTMLElement | null>(null);
  const stRef = useRef<import("gsap/ScrollTrigger").ScrollTrigger | null>(null);
  const [stepIdx, setStepIdx] = useState(0);

  const setupHowItWorks = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    const q = g.utils.selector(el);
    const [stage] = q("[data-lp=stage]");
    if (!stage) return;

    const notes = q("[data-lp=note]");
    const widgets = q("[data-lp=widget]");
    const edges = q("[data-lp=edge]");
    const bodies = q("[data-lp=body]");
    const ins = q("[data-lp=in]");
    const outs = q("[data-lp=out]");
    const links = q("[data-lp=link]");
    const ioSvgs = (i: number) =>
      [ins[i]?.querySelector("svg"), outs[i]?.querySelector("svg")].filter(Boolean);

    const sweepEdge = (
      tl: gsap.core.Timeline,
      i: number,
      pos: number,
      dur: number,
    ) => {
      if (!edges[i]) return;
      tl.fromTo(edges[i], { yPercent: 100 }, { yPercent: 0, duration: dur }, pos)
        .fromTo(edges[i], { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.2 * dur, ease: "none" }, pos)
        .to(edges[i], { autoAlpha: 0, duration: 0.3 * dur, ease: "none" }, pos + 0.7 * dur);
    };

    const approach = g.timeline({
      defaults: { ease: "power2.out" },
      scrollTrigger: {
        trigger: stage,
        start: "top 85%",
        end: "top top",
        scrub: true,
      },
    });

    approach
      .fromTo(q("[data-lp=board]"), { y: 140, scale: 0.94, autoAlpha: 0 }, { y: 0, scale: 1, autoAlpha: 1, duration: 1 }, 0)
      .fromTo(widgets[0], { clipPath: CLIP_BOTTOM }, { clipPath: CLIP_OPEN, duration: 0.7, ease: "power2.inOut" }, 0.3)
      .fromTo(notes[0], { clipPath: CLIP_BOTTOM, y: 32 }, { clipPath: CLIP_OPEN, y: 0, duration: 0.6 }, 0.4)
      .fromTo(ioSvgs(0), { clipPath: CLIP_LEFT }, { clipPath: CLIP_OPEN, duration: 0.5 }, 0.5)
      .fromTo([ins[0], outs[0]], { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.4 }, 0.5);
    sweepEdge(approach, 0, 0.3, 0.7);

    let lastActive = 0;
    const pinned = g.timeline({
      defaults: { ease: "power2.inOut" },
      scrollTrigger: {
        trigger: stage,
        start: "top top",
        end: "+=220%",
        pin: true,
        scrub: 0.6,
        invalidateOnRefresh: true,
        onUpdate: (self) => {
          const t = self.progress * TOTAL_DUR;
          let active = 0;
          while (active < LAYERS.length - 1 && t >= stepAt(active + 1)) {
            active += 1;
          }
          if (active !== lastActive) {
            lastActive = active;
            setStepIdx(active);
          }
        },
      },
    });

    stRef.current = pinned.scrollTrigger ?? null;

    LAYERS.forEach((_, idx) => {
      if (links[idx]) {
        pinned.fromTo(links[idx], { scaleX: 0 }, { scaleX: 1, duration: STEP_DUR, ease: "none" }, stepAt(idx));
      }
      if (idx === 0) return;
      const t = stepAt(idx) - 0.5;
      pinned
        .to(bodies[idx - 1], { scale: 0.92, y: -40, duration: 1 }, t)
        .to(widgets[idx - 1], { autoAlpha: 0, duration: 0.4 }, t + 0.6)
        .fromTo(widgets[idx], { clipPath: CLIP_BOTTOM, autoAlpha: 1 }, { clipPath: CLIP_OPEN, autoAlpha: 1, duration: 1 }, t)
        .to(notes[idx - 1], { y: -28, autoAlpha: 0, duration: 0.6 }, t)
        .fromTo(notes[idx], { clipPath: CLIP_BOTTOM, y: 32, autoAlpha: 1 }, { clipPath: CLIP_OPEN, autoAlpha: 1, y: 0, duration: 0.7 }, t + 0.3)
        .to(ins[idx - 1], { autoAlpha: 0, x: -24, duration: 0.5 }, t)
        .to(outs[idx - 1], { autoAlpha: 0, x: 24, duration: 0.5 }, t)
        .fromTo([ins[idx], outs[idx]], { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.4 }, t + 0.4)
        .fromTo(ioSvgs(idx), { clipPath: CLIP_LEFT }, { clipPath: CLIP_OPEN, duration: 0.6 }, t + 0.4)
        .to(q("[data-lp=digits]"), { yPercent: (-100 * idx) / LAYERS.length, duration: 1 }, t);
      sweepEdge(pinned, idx, t, 1);
    });

    pinned.to(
      q("[data-lp=scene]"),
      { scale: 0.95, y: -30, autoAlpha: 0.35, duration: 0.9, ease: "power1.in" },
      stepAt(LAYERS.length),
    );

    return () => {
      stRef.current = null;
    };
  }, []);

  useStage(howRef, setupHowItWorks, MOTION_MQ);

  function jumpToStep(idx: number) {
    setStepIdx(idx);
    const st = stRef.current;
    if (!st) return;
    const targetY = st.start + ((st.end - st.start) * stepAt(idx)) / TOTAL_DUR;
    scrollToY(targetY);
  }

  return (
    <section ref={howRef} id="how-it-works" data-tone="how" className="scroll-mt-24">
      {/* Pinned Interactive Stage (prefers-reduced-motion: no-preference) */}
      <div data-lp="stage" className="lp-how-stage overflow-hidden">
        <div
          data-lp="scene"
          className="mx-auto flex h-full max-w-[1320px] flex-col justify-center px-4 pt-5 pb-[88px] md:py-8 lg:px-8"
        >
          <div className="grid grid-cols-1 items-center gap-4 md:gap-6 lg:grid-cols-[minmax(0,320px)_minmax(0,1fr)] lg:gap-12">
            {/* Left Step Controller Column */}
            <div>
              <p className="flex items-center gap-2 text-[12.5px] text-text md:text-[13px]">
                <span className="size-1.5 rounded-full bg-white" />
                <span>How vantage works</span>
              </p>

              <h2 className="mt-2 text-[clamp(24px,3.2vw,44px)] leading-[1.06] font-medium tracking-[-0.025em] text-fg md:mt-3 lg:mt-4">
                Four layers,
                <br />
                <span className="text-white/45">one subnet verdict.</span>
              </h2>

              <div className="mt-2.5 flex items-end gap-3 md:mt-4 lg:mt-8">
                <span className="flex text-[48px] leading-none font-light tracking-[-0.06em] md:text-[64px] lg:text-[128px]">
                  <span className="lp-how-num">0</span>
                  <span className="block h-[1em] overflow-hidden">
                    <span data-lp="digits" className="block">
                      {LAYERS.map((layer) => (
                        <span key={layer.num} className="lp-how-num block h-[1em]">
                          {layer.num}
                        </span>
                      ))}
                    </span>
                  </span>
                </span>
                <span className="mb-1 font-mono text-[12px] text-dim md:mb-1.5 md:text-[12.5px] lg:mb-3">/ 04</span>
              </div>

              <div className="relative mt-2.5 min-h-[124px] md:mt-3 md:min-h-[118px] lg:mt-4 lg:min-h-[138px]">
                {LAYERS.map((layer, idx) => {
                  const Icon = layer.icon;
                  return (
                    <div
                      key={layer.num}
                      data-lp="note"
                      className={`lp-how-note ${idx === 0 ? "relative" : "absolute inset-0"}`}
                    >
                      <h3 className="flex items-center gap-2 text-[16px] leading-tight tracking-[-0.01em] text-fg md:gap-2.5 md:text-[18px] lg:text-[22px]">
                        <Icon className="size-[16px] shrink-0 text-muted md:size-[18px]" aria-hidden="true" />
                        <span>{layer.title}</span>
                      </h3>
                      <p className="mt-1.5 text-[12.5px] leading-[1.45] text-body md:mt-2 md:text-[13.5px] md:leading-relaxed lg:mt-2.5 lg:text-[15px]">
                        {layer.summary} <span className="text-muted">{layer.detail}</span>
                      </p>
                    </div>
                  );
                })}
              </div>

              {/* 1 to 4 Circular Stepper Buttons + Scrubbed Progress Links */}
              <div className="mt-3 flex items-center gap-0 md:mt-5 lg:mt-6">
                {LAYERS.map((layer, idx) => {
                  const active = idx === stepIdx;
                  return (
                    <React.Fragment key={layer.num}>
                      <button
                        type="button"
                        onClick={() => jumpToStep(idx)}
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
                          className="relative h-px w-10 overflow-hidden bg-white/[.1] sm:w-12"
                        >
                          <span
                            data-lp="link"
                            className="absolute inset-0 origin-left bg-white/80"
                            style={{ transform: "scaleX(0)" }}
                          />
                        </span>
                      )}
                    </React.Fragment>
                  );
                })}
              </div>
            </div>

            {/* Right Flanked Dot-Grid Showcase with Left Fan-In & Right Fan-Out Pills */}
            <div
              data-lp="board"
              className="grid min-h-0 grid-cols-[minmax(0,1fr)] items-center lg:h-[78vh] lg:max-h-[700px] lg:grid-cols-[176px_minmax(0,1fr)_176px]"
            >
              {/* Left IO Pills + SVG Fan-In Wires */}
              <div className="relative hidden lg:block" style={{ height: 200 }}>
                {LAYERS.map((layer) => (
                  <IoWireBank key={layer.num} items={layer.leftPills} side="in" />
                ))}
              </div>

              {/* Center Framed Dot-Grid Interactive Stage */}
              <div className="relative h-[268px] rounded-[24px] border border-white/[.07] bg-white/[.025] p-2 shadow-[0_40px_90px_-30px_rgba(0,0,0,.9)] sm:h-[340px] sm:rounded-[30px] sm:p-2.5 lg:h-full">
                <span
                  aria-hidden="true"
                  className="absolute top-1/2 -left-[3px] size-1.5 -translate-y-1/2 rounded-full bg-wire-on"
                />
                <span
                  aria-hidden="true"
                  className="absolute top-1/2 -right-[3px] size-1.5 -translate-y-1/2 rounded-full bg-wire-on"
                />
                <div className="dot-grid relative size-full overflow-hidden rounded-[22px] border border-white/[.05]">
                  {LAYERS.map((layer, idx) => (
                    <div
                      key={layer.num}
                      data-lp="widget"
                      inert={idx !== stepIdx}
                      className="lp-how-widget dot-grid absolute inset-0"
                    >
                      <div
                        data-lp="body"
                        className="lp-how-body flex size-full items-center justify-center p-3 lg:p-6"
                      >
                        <StepWidget idx={idx} />
                      </div>
                    </div>
                  ))}
                  {LAYERS.map((layer) => (
                    <div
                      key={layer.num}
                      data-lp="edge"
                      aria-hidden="true"
                      className="lp-how-edge pointer-events-none absolute inset-0"
                    />
                  ))}
                </div>
              </div>

              {/* Right SVG Fan-Out Wires + Output Pills */}
              <div className="relative hidden lg:block" style={{ height: 200 }}>
                {LAYERS.map((layer) => (
                  <IoWireBank key={layer.num} items={layer.rightPills} side="out" />
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Reduced-Motion Fallback: Compact Stacked Reveal Cards */}
      <div className="lp-how-static mx-auto max-w-[640px] px-4 py-8 md:py-12">
        <p className="flex items-center gap-2 text-[13px] text-text">
          <span className="size-1.5 rounded-full bg-white" />
          <span>How vantage works</span>
        </p>
        <h2 className="mt-3 text-[clamp(26px,3.2vw,42px)] leading-[1.06] font-medium tracking-[-0.025em] text-fg">
          Four layers,
          <br />
          <span className="text-white/45">one subnet verdict.</span>
        </h2>

        <ol className="mt-6 flex flex-col gap-7 md:mt-10 md:gap-12">
          {LAYERS.map((layer, idx) => (
            <li key={layer.num}>
              <Reveal>
                <p className="flex items-baseline gap-3 text-fg">
                  <span className="text-[40px] leading-none font-light tracking-[-0.04em] text-white/30">
                    0{layer.num}
                  </span>
                  <span className="text-[19px]">{layer.title}</span>
                </p>
                <p className="mt-3 text-[15px] leading-relaxed text-body">
                  {layer.summary} <span className="text-muted">{layer.detail}</span>
                </p>
                <p className="mt-4 flex flex-wrap items-center gap-1.5">
                  {layer.leftPills.map((pill) => (
                    <IoPillChip key={pill.t} io={pill} />
                  ))}
                  <span aria-hidden="true" className="px-1 text-dim">
                    →
                  </span>
                  {layer.rightPills.map((pill) => (
                    <IoPillChip key={pill.t} io={pill} />
                  ))}
                </p>
                <div className="mt-6 flex justify-center">
                  <StepWidget idx={idx} />
                </div>
              </Reveal>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}
