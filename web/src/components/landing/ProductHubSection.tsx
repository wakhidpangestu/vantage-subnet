"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { ChevronRight, Play, ShieldAlert } from "lucide-react";
import { VantageLogo } from "@/components/brand/VantageLogo";
import { MOTION_MQ, useStage } from "@/components/motion/SmoothScroll";

const PREVIEW_TABS = [
  {
    id: "inspector",
    label: "Inspector",
    route: "/workbench?tab=inspector",
    breadcrumb: "/workbench · Inspector",
    windowTitle: "Differential Probe",
    caption:
      "Compare US-DC datacenter decoys against regional residential witnesses in APAC-ID, APAC-SG, LATAM-BR, and EU-DE.",
  },
  {
    id: "telemetry",
    label: "Telemetry",
    route: "/workbench?tab=telemetry",
    breadcrumb: "/workbench · Telemetry",
    windowTitle: "Miner Quorum & NetworkWitness",
    caption:
      "Audit 1/k /24 Sybil decay, 0.25x datacenter caps, and PQC ML-DSA-65 signed probes live from GET /v1/telemetry.",
  },
  {
    id: "globe",
    label: "Globe",
    route: "/workbench?tab=telemetry",
    breadcrumb: "/workbench · Signal Globe",
    windowTitle: "3D Signal Arcs",
    caption:
      "Trace great-circle verification hops constrained by 200 km/ms fiber optics speed bounds.",
  },
  {
    id: "simulator",
    label: "Simulator",
    route: "/workbench?tab=simulator",
    breadcrumb: "/workbench · Simulator",
    windowTitle: "Yuma CRv3 Scorer",
    caption:
      "Stress-test Sybil /24 clone division, rotating canary slashing, and u16 weight summation to 65535.",
  },
  {
    id: "guard",
    label: "RPC Guard",
    route: "/workbench?tab=guard",
    breadcrumb: "/workbench · RPC Guard",
    windowTitle: "Pre-Click -32000 Gate",
    caption:
      "Reject Permit2 and Seaport wallet calls upstream inside chrome MV3 extensions and JSON-RPC middleware.",
  },
] as const;

const HUB_MARKS = [
  {
    title: "Rust Engine",
    href: "/architecture#runtime",
    node: (
      <svg
        viewBox="0 0 32 32"
        className="size-8"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        aria-hidden="true"
      >
        <circle cx="16" cy="16" r="10" strokeDasharray="3 2" />
        <path
          d="M12 21V11h5a3.2 3.2 0 0 1 0 6.4H12M16.5 17.4L20 21"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    ),
  },
  {
    title: "Solidity Registry",
    href: "/architecture#math-registry",
    node: (
      <svg viewBox="0 0 24 24" className="size-7" fill="currentColor" aria-hidden="true">
        <path d="M4.409 6.608L7.981.255l3.572 6.353H4.409zM8.411 0l3.569 6.348L15.552 0H8.411zm4.036 17.392l3.572 6.354 3.575-6.354h-7.147zm-.608-10.284h-7.43l3.715 6.607h7.43l-3.715-6.607zM12.592 24l3.569-6.348L19.733 24h-7.141z" />
      </svg>
    ),
  },
  {
    title: "NetUID 682",
    href: "/architecture#security",
    node: <span className="font-mono text-[28px] font-medium leading-none">τ</span>,
  },
] as const;

const HUB_WIRES: [string, string][] = [
  ["180deg", "var(--hx)"],
  ["90deg", "var(--hy)"],
  ["0deg", "var(--hx)"],
];

const SCATTER_OFFSETS = [
  { x: -200, y: -230, r: -16 },
  { x: 150, y: 50, r: 10 },
  { x: 190, y: -60, r: 14 },
];

const RUN_SCATTER_OFFSETS = [
  { x: -620, y: -250, r: -9 },
  { x: 600, y: -280, r: 7 },
  { x: -560, y: 300, r: 6 },
  { x: 640, y: 260, r: -8 },
];

export function ProductHubSection() {
  const sgRef = useRef<HTMLElement | null>(null);
  const tabsRef = useRef<HTMLDivElement | null>(null);
  const runRef = useRef<HTMLElement | null>(null);
  const graphWrapRef = useRef<HTMLDivElement | null>(null);

  const [activeTabIdx, setActiveTabIdx] = useState(0);
  const [hovered, setHovered] = useState(false);
  const [inView, setInView] = useState(false);
  const [allowAuto, setAllowAuto] = useState(false);
  const [cycleEpoch, setCycleEpoch] = useState(0);
  const [graphScale, setGraphScale] = useState(0.9);

  // Enable live packet animation on ScatterGrow only when visible
  useEffect(() => {
    const el = sgRef.current;
    if (!el) return;
    const io = new IntersectionObserver(([entry]) => {
      el.toggleAttribute("data-live", entry.isIntersecting);
    });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  // Track tablist visibility & reduced-motion for auto-cycling tabs
  useEffect(() => {
    setAllowAuto(!window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    const parent = tabsRef.current?.parentElement;
    if (!parent) return;
    const io = new IntersectionObserver(([entry]) => {
      setInView(entry.isIntersecting);
    });
    io.observe(parent);
    return () => io.disconnect();
  }, []);

  const paused = hovered || !inView;

  useEffect(() => {
    if (!allowAuto || paused) return;
    const id = window.setTimeout(() => {
      if (tabsRef.current && getComputedStyle(tabsRef.current).visibility === "hidden") {
        setActiveTabIdx(0);
        setCycleEpoch((c) => c + 1);
      } else {
        setActiveTabIdx((prev) => (prev + 1) % PREVIEW_TABS.length);
      }
    }, 6000);
    return () => window.clearTimeout(id);
  }, [activeTabIdx, cycleEpoch, allowAuto, paused]);

  // Measure RunSentence container to keep 960x460 graph scaled cleanly
  useEffect(() => {
    const wrap = graphWrapRef.current;
    if (!wrap) return;
    const update = () => {
      setGraphScale(Math.min(0.9, wrap.clientWidth / 960));
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(wrap);
    return () => ro.disconnect();
  }, []);

  // Section 2: ScatterGrow pinned GSAP timeline
  const setupScatterGrow = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    const q = g.utils.selector(el);
    const marks = q("[data-lp=mark]");
    const core = q("[data-lp=core]");
    const frame = q("[data-lp=frame]")[0];
    const shotInner = frame?.firstElementChild as HTMLElement | undefined;
    const square = q("[data-lp=square]");
    const sqEl = square[0];
    if (!frame || !shotInner || !sqEl || !core[0]) return;

    const kVal = Math.min(1.15, window.innerWidth / 1440);
    const vh = window.innerHeight;
    const frameW = frame.offsetWidth;
    const frameH = frame.offsetHeight;
    const sqRect = sqEl.getBoundingClientRect();
    const toCenter = (target: HTMLElement) => {
      const r = (target.querySelector(".lp-mark") ?? target).getBoundingClientRect();
      return {
        x: sqRect.left + sqRect.width / 2 - (r.left + r.width / 2),
        y: sqRect.top + sqRect.height / 2 + 0.12 * vh - (r.top + r.height / 2),
      };
    };

    const markDeltas = marks.map(toCenter);
    const coreDelta = toCenter(core[0]);

    const sqTop = sqEl.querySelector<HTMLElement>("[data-sq=top]");
    const sqBot = sqEl.querySelector<HTMLElement>("[data-sq=bot]");
    const sqLeft = sqEl.querySelector<HTMLElement>("[data-sq=left]");
    const sqRight = sqEl.querySelector<HTMLElement>("[data-sq=right]");
    const sqTl = sqEl.querySelector<HTMLElement>("[data-sq=tl]");
    const sqTr = sqEl.querySelector<HTMLElement>("[data-sq=tr]");
    const sqBl = sqEl.querySelector<HTMLElement>("[data-sq=bl]");
    const sqBr = sqEl.querySelector<HTMLElement>("[data-sq=br]");
    const sqGlow = sqEl.querySelector<HTMLElement>("[data-sq=glow]");

    const sqState = { w: 56, h: 56 };
    const applySquare = () => {
      const hw = sqState.w / 2;
      const hh = sqState.h / 2;
      const spanX = Math.max(0, sqState.w - 32);
      const spanY = Math.max(0, sqState.h - 32);
      if (sqTop) {
        sqTop.style.transform = `translate3d(${(-hw + 16).toFixed(2)}px, ${(-hh).toFixed(2)}px, 0) scaleX(${spanX.toFixed(2)})`;
      }
      if (sqBot) {
        sqBot.style.transform = `translate3d(${(-hw + 16).toFixed(2)}px, ${(hh - 1.5).toFixed(2)}px, 0) scaleX(${spanX.toFixed(2)})`;
      }
      if (sqLeft) {
        sqLeft.style.transform = `translate3d(${(-hw).toFixed(2)}px, ${(-hh + 16).toFixed(2)}px, 0) scaleY(${spanY.toFixed(2)})`;
      }
      if (sqRight) {
        sqRight.style.transform = `translate3d(${(hw - 1.5).toFixed(2)}px, ${(-hh + 16).toFixed(2)}px, 0) scaleY(${spanY.toFixed(2)})`;
      }
      if (sqTl) sqTl.style.transform = `translate3d(${(-hw).toFixed(2)}px, ${(-hh).toFixed(2)}px, 0)`;
      if (sqTr) sqTr.style.transform = `translate3d(${(hw - 18).toFixed(2)}px, ${(-hh).toFixed(2)}px, 0)`;
      if (sqBl) sqBl.style.transform = `translate3d(${(-hw).toFixed(2)}px, ${(hh - 18).toFixed(2)}px, 0)`;
      if (sqBr) sqBr.style.transform = `translate3d(${(hw - 18).toFixed(2)}px, ${(hh - 18).toFixed(2)}px, 0)`;
      if (sqGlow) {
        sqGlow.style.transform = `scale(${(sqState.w / 56).toFixed(3)}, ${(sqState.h / 56).toFixed(3)})`;
      }
    };
    applySquare();

    const startEh = Math.max(0, frameH / 2 - 28);
    const startEw = Math.max(0, frameW / 2 - 28);

    g.timeline({
      defaults: { ease: "power2.inOut" },
      scrollTrigger: {
        trigger: el,
        start: "top top",
        end: "+=260%",
        pin: true,
        anticipatePin: 1,
        scrub: 0.6,
        invalidateOnRefresh: true,
      },
    })
      .fromTo(q("[data-lp=wire]"), { autoAlpha: 1 }, { autoAlpha: 0, duration: 0.9 }, 0)
      .fromTo(
        marks,
        { x: 0, y: 0, rotate: 0, scale: 1, autoAlpha: 1 },
        {
          x: (i: number) => SCATTER_OFFSETS[i].x * kVal,
          y: (i: number) => SCATTER_OFFSETS[i].y * kVal,
          rotate: (i: number) => SCATTER_OFFSETS[i].r,
          duration: 3,
        },
        0,
      )
      .to(marks, {
        x: (i: number) => markDeltas[i].x,
        y: (i: number) => markDeltas[i].y,
        rotate: 0,
        scale: 0.3,
        autoAlpha: 0,
        duration: 1.4,
        ease: "power2.in",
      })
      .fromTo(
        core,
        { x: 0, y: 0, rotate: 0 },
        { x: coreDelta.x, y: coreDelta.y, rotate: -4, duration: 1.4 },
        "<",
      )
      .fromTo(q("[data-lp=head]"), { y: 0, autoAlpha: 1 }, { y: -60, autoAlpha: 0, duration: 1.2 }, "<")
      .fromTo(
        square,
        { autoAlpha: 0, scale: 0.85 },
        { autoAlpha: 1, scale: 1, duration: 0.6, ease: "back.out(2)" },
        "-=0.4",
      )
      .fromTo(core, { autoAlpha: 1 }, { autoAlpha: 0, duration: 0.5 }, "<")
      .addLabel("grow")
      .fromTo(
        shotInner,
        {
          clipPath: `inset(${startEh}px ${startEw}px ${startEh}px ${startEw}px round 14px)`,
          autoAlpha: 0,
        },
        {
          clipPath: "inset(0px 0px 0px 0px round 18px)",
          autoAlpha: 1,
          duration: 3.4,
        },
        "grow",
      )
      .fromTo(
        sqState,
        { w: 56, h: 56 },
        { w: frameW, h: frameH, duration: 3.4, onUpdate: applySquare },
        "grow",
      )
      .fromTo(
        frame,
        { rotateX: 22, rotateZ: -4, y: 0.12 * vh },
        { rotateX: 0, rotateZ: 0, y: 0, duration: 3.4 },
        "grow",
      )
      .fromTo(q("[data-lp=bg]"), { autoAlpha: 1 }, { autoAlpha: 0.35, duration: 3.4 }, "grow")
      .to(square, { autoAlpha: 0, duration: 0.5 }, "grow+=2.9")
      .fromTo(q("[data-lp=tabs]"), { autoAlpha: 0, y: 24 }, { autoAlpha: 1, y: 0, duration: 0.8 }, "grow+=2.5")
      .to({}, { duration: 1.2 });
  }, []);

  useStage(sgRef, setupScatterGrow, MOTION_MQ);

  // Section 3: RunSentence pinned GSAP timeline
  const setupRunSentence = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    const q = g.utils.selector(el);
    const graph = q("[data-lp=graph]")[0];
    if (!graph) return;
    const w = Number(graph.dataset.w) || 960;
    const h = Number(graph.dataset.h) || 460;
    const cards = q(".lab-card");

    const offsets = cards.map((card, i) => {
      const target = RUN_SCATTER_OFFSETS[Math.min(i, RUN_SCATTER_OFFSETS.length - 1)];
      const cx = card.offsetLeft + card.offsetWidth / 2 - w / 2;
      const cy = card.offsetTop + card.offsetHeight / 2 - h / 2;
      return { x: target.x - cx, y: target.y - cy, r: target.r };
    });

    const vh = window.innerHeight;
    g.set(cards, {
      x: (i: number) => offsets[i].x,
      y: (i: number) => offsets[i].y,
      rotate: (i: number) => offsets[i].r,
    });
    g.set(q(".lab-wires, .badge.st"), { autoAlpha: 0 });

    g.timeline({
      defaults: { ease: "power2.inOut" },
      scrollTrigger: {
        trigger: el,
        start: "top top",
        end: "+=220%",
        pin: true,
        anticipatePin: 1,
        scrub: 0.6,
        invalidateOnRefresh: true,
      },
    })
      .to(cards, { y: (i: number) => offsets[i].y - 40, duration: 1.2, ease: "none" })
      .to(q("[data-lp=run]"), { scale: 0.92, duration: 0.25, ease: "power1.in" }, "-=0.3")
      .to(q("[data-lp=run]"), { scale: 1, duration: 0.35, ease: "back.out(3)" })
      .addLabel("settle")
      .fromTo(
        q("[data-lp=sentence]"),
        { y: 0, scale: 1 },
        { y: -(vh / 2 - 120), scale: 0.62, duration: 2 },
        "settle",
      )
      .to(cards, { x: 0, y: 0, rotate: 0, duration: 2, stagger: 0.08 }, "settle")
      .fromTo(graph, { y: 0 }, { y: 50, duration: 2 }, "settle")
      .to(q(".lab-wires"), { autoAlpha: 1, duration: 0.6 }, "settle+=1.9")
      .to(q(".badge.st"), { autoAlpha: 1, duration: 0.4, stagger: 0.15 }, ">-0.2")
      .to({}, { duration: 1 });
  }, []);

  useStage(runRef, setupRunSentence, MOTION_MQ);

  const currentTab = PREVIEW_TABS[activeTabIdx];

  return (
    <>
      {/* SECTION 2: ScatterGrow Radial Hub & 5-Tab Live Frame */}
      <section ref={sgRef} id="product" data-tone="product" className="lp-sg overflow-hidden">
        <div data-lp="head" className="lp-sg-head px-4 text-center">
          <h2 className="text-[clamp(30px,4vw,50px)] leading-[1.04] font-medium tracking-[-0.03em] text-fg">
            Start from real residential edges,
            <br />
            <span className="text-white/45">not a cloud blocklist.</span>
          </h2>
        </div>

        <div className="lp-hub">
          <div aria-hidden="true" data-lp="bg" className="lp-hub-bg" />
          <div className="lp-hub-o">
            <span aria-hidden="true" data-lp="wire" className="lp-hub-axis" />
            {HUB_WIRES.map(([angle, arm], idx) => (
              <span
                key={angle}
                aria-hidden="true"
                data-lp="wire"
                className="lp-hub-wire"
                style={{ "--a": angle, "--arm": arm } as React.CSSProperties}
              >
                <i style={{ animationDelay: `${-1.1 * idx}s` }} />
              </span>
            ))}
            <div data-lp="core" className="lp-hub-core">
              <VantageLogo size={20} />
            </div>
            <ul aria-label="Systems Vantage connects" className="lp-hub-marks">
              {HUB_MARKS.map((mark) => (
                <li key={mark.title} data-lp="mark">
                  <Link
                    href={mark.href}
                    className="group flex flex-col items-center gap-2.5 no-underline"
                  >
                    <span aria-hidden="true" className="lp-mark">{mark.node}</span>
                    <span className="whitespace-nowrap text-[13px] text-dim transition-colors group-hover:text-muted">
                      {mark.title}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="lp-sg-product flex flex-col items-center">
          <div
            ref={tabsRef}
            role="tablist"
            aria-label="Vantage workbench views"
            data-lp="tabs"
            onMouseEnter={() => setHovered(true)}
            onMouseLeave={() => setHovered(false)}
            onFocus={() => setHovered(true)}
            onBlur={() => setHovered(false)}
            className="relative z-10 mb-6 flex max-w-full gap-0.5 overflow-x-auto rounded-full border border-white/[.08] bg-[#0b0b0c]/90 p-1"
          >
            {PREVIEW_TABS.map((tab, idx) => {
              const selected = idx === activeTabIdx;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  aria-controls="lp-shot"
                  onClick={() => setActiveTabIdx(idx)}
                  className={`relative overflow-hidden whitespace-nowrap rounded-full px-4 py-1.5 text-[13px] transition-colors ${
                    selected ? "bg-white/[.09] text-fg" : "text-muted hover:text-fg"
                  }`}
                >
                  {tab.label}
                  {selected && allowAuto && (
                    <span
                      key={`${tab.id}-${paused ? "paused" : "play"}-${cycleEpoch}`}
                      aria-hidden="true"
                      className="lp-progress absolute inset-x-3 bottom-0.5 h-px bg-white/50"
                      style={
                        {
                          "--t": "6000ms",
                          animationPlayState: paused ? "paused" : "running",
                        } as React.CSSProperties
                      }
                    />
                  )}
                </button>
              );
            })}
          </div>

          <div
            id="lp-shot"
            role="tabpanel"
            data-lp="frame"
            aria-label={`${currentTab.label}: live Vantage workbench preview`}
            className="lp-shot pointer-events-none relative h-[440px] w-full max-w-[1180px] select-none md:h-[620px]"
          >
            <div className="pointer-events-auto flex h-full w-full flex-col overflow-hidden rounded-card border border-white/[.09] bg-[#0d0d0f] text-left shadow-[0_30px_80px_-20px_rgba(0,0,0,.9)]">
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
              <div className="dot-grid flex-1 overflow-y-auto p-5 sm:p-8">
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
                          <div className="font-mono text-[11.5px] text-dim">
                            0 drainer hooks observed
                          </div>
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
                      {
                        uid: "#1 APAC-ID",
                        tier: "1.00x residential",
                        rtt: "1,400 ms",
                        weight: "0.3712",
                        ok: true,
                      },
                      {
                        uid: "#3 LATAM-BR",
                        tier: "0.50x /24 sybil",
                        rtt: "1,200 ms",
                        weight: "0.1150",
                        ok: true,
                      },
                      {
                        uid: "#7 APAC-SG",
                        tier: "Canary slash",
                        rtt: "900 ms",
                        weight: "0.0000",
                        ok: false,
                      },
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
                        <div
                          key={node.reg}
                          className="rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5"
                        >
                          <div className="flex items-center gap-2 text-fg">
                            <span className="size-1.5 rounded-full bg-green" />
                            <span>{node.reg}</span>
                          </div>
                          <div className="mt-1 text-muted">{node.city}</div>
                          <div className="mt-2 text-[11px] text-dim">
                            {node.ms} · {node.bound}
                          </div>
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
                            <div
                              className={`h-full rounded-full ${bar.color}`}
                              style={{ width: `${bar.pct}%` }}
                            />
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

            <div aria-hidden="true" data-lp="square" className="lp-square">
              <span data-sq="glow" className="lp-square-glow" />
              <span data-sq="top" className="lp-square-edge lp-square-h" />
              <span data-sq="bot" className="lp-square-edge lp-square-h" />
              <span data-sq="left" className="lp-square-edge lp-square-v" />
              <span data-sq="right" className="lp-square-edge lp-square-v" />
              <svg data-sq="tl" viewBox="0 0 18 18" className="lp-square-corner">
                <path d="M0.75 18V16A15.25 15.25 0 0 1 16 0.75H18" fill="none" stroke="rgba(255,255,255,0.55)" strokeWidth="1.5" />
              </svg>
              <svg data-sq="tr" viewBox="0 0 18 18" className="lp-square-corner">
                <path d="M0 0.75H2A15.25 15.25 0 0 1 17.25 16V18" fill="none" stroke="rgba(255,255,255,0.55)" strokeWidth="1.5" />
              </svg>
              <svg data-sq="bl" viewBox="0 0 18 18" className="lp-square-corner">
                <path d="M0.75 0V2A15.25 15.25 0 0 0 16 17.25H18" fill="none" stroke="rgba(255,255,255,0.55)" strokeWidth="1.5" />
              </svg>
              <svg data-sq="br" viewBox="0 0 18 18" className="lp-square-corner">
                <path d="M0 17.25H2A15.25 15.25 0 0 0 17.25 2V0" fill="none" stroke="rgba(255,255,255,0.55)" strokeWidth="1.5" />
              </svg>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 3: RunSentence Pinned Scatter-to-Graph Choreography */}
      <section ref={runRef} data-tone="run" className="lp-run overflow-hidden">
        <p
          data-lp="sentence"
          className="lp-run-sentence relative z-10 mx-auto max-w-[900px] px-4 text-center text-[clamp(34px,5.4vw,72px)] leading-[1.15] font-light tracking-[-0.035em] text-fg"
        >
          You can{" "}
          <Link
            href="/workbench?tab=inspector"
            data-lp="run"
            className="inline-flex translate-y-[-0.12em] items-center gap-[0.3em] rounded-[0.32em] bg-mint px-[0.42em] py-[0.12em] align-middle text-[0.62em] font-normal text-primary-fg no-underline shadow-[0_10px_40px_-8px_rgba(134,239,172,.45)]"
          >
            <Play className="size-[0.7em] fill-current" aria-hidden="true" />
            <span>Probe</span>
          </Link>{" "}
          any origin
          <br />
          <span className="text-white/45">with one click.</span>
        </p>

        <div ref={graphWrapRef} className="lp-run-graph mx-auto flex justify-center">
          <div
            data-lp="graph"
            data-w="960"
            data-h="460"
            className="relative"
            style={{ width: 960 * graphScale, height: 460 * graphScale }}
          >
            <div
              className="absolute top-0 left-0 origin-top-left"
              style={{ width: 960, height: 460, transform: `scale(${graphScale})` }}
            >
              {/* Connecting Graph Wires */}
              <svg
                aria-hidden="true"
                viewBox="0 0 960 460"
                className="lab-wires pointer-events-none absolute inset-0 size-full overflow-visible"
                fill="none"
              >
                <path
                  d="M 244 218 C 282 218, 282 214, 318 214"
                  stroke="#8e8e95"
                  strokeOpacity={0.7}
                  strokeWidth={1.5}
                />
                <path
                  d="M 622 184 C 655 184, 655 112, 686 112"
                  stroke="#f87171"
                  strokeOpacity={0.85}
                  strokeWidth={1.6}
                  className="wire-pulse"
                />
                <path
                  d="M 622 252 C 655 252, 655 322, 686 322"
                  stroke="#4ade80"
                  strokeOpacity={0.75}
                  strokeWidth={1.5}
                  strokeDasharray="4 4"
                />
              </svg>

              {/* Card 1: Origin Target */}
              <div className="lab-card" style={{ position: "absolute", left: 16, top: 120, width: 236 }}>
                <div className="lab-card-head">
                  <span className="kdot" />
                  <b>Origin · airdrop</b>
                  <span className="badge st lab-badge ok">
                    <i />
                    Ready
                  </span>
                </div>
                <div className="lab-body">
                  <div className="lab-inner space-y-2">
                    <div className="lab-row-input">
                      <span>region</span>
                      <div className="lab-field flex items-center font-mono text-[12px]">LATAM-BR</div>
                    </div>
                    <div className="lab-prow">
                      <span />
                      <span className="lab-pout">
                        <em>probe</em>
                        <i className="sock on" style={{ "--c": "var(--blue)" } as React.CSSProperties} />
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Card 2: Call POST /v1/scan */}
              <div className="lab-card" style={{ position: "absolute", left: 312, top: 96, width: 316 }}>
                <div className="lab-card-head">
                  <span className="kdot" />
                  <b>Call POST /v1/scan</b>
                  <span className="badge st lab-badge revert">
                    <i />
                    Cloaked 94%
                  </span>
                </div>
                <div className="lab-body run-revert">
                  <div className="lab-inner space-y-1.5 font-mono text-[12px]">
                    <div className="lab-prow">
                      <span className="lab-pin">
                        <i className="sock on" style={{ "--c": "var(--blue)" } as React.CSSProperties} />
                        <em>US-DC decoy</em>
                      </span>
                      <span className="lab-pout text-dim">200 · 184 ms</span>
                    </div>
                    <div className="lab-prow">
                      <span className="lab-pin">
                        <i className="sock on" style={{ "--c": "var(--red)" } as React.CSSProperties} />
                        <em>LATAM-BR witness</em>
                      </span>
                      <span className="lab-pout text-red">
                        <em>0x30f28b7a</em>
                        <i className="sock on" style={{ "--c": "var(--red)" } as React.CSSProperties} />
                      </span>
                    </div>
                    <div className="lab-prow">
                      <span className="text-[11px] text-dim">Permit2.permitTransferFrom</span>
                      <span className="lab-pout">
                        <i className="sock on" style={{ "--c": "var(--green)" } as React.CSSProperties} />
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {/* Card 3: Pre-click RPC gate */}
              <div className="lab-card" style={{ position: "absolute", left: 682, top: 24, width: 262 }}>
                <div className="lab-card-head">
                  <span className="kdot" />
                  <b>Pre-click RPC gate</b>
                  <span className="badge st lab-badge pass">
                    <i />
                    Blocked
                  </span>
                </div>
                <div className="lab-body run-pass">
                  <div className="lab-inner space-y-1.5 font-mono text-[12px]">
                    <div className="lab-prow">
                      <span className="lab-pin">
                        <i className="sock on" style={{ "--c": "var(--red)" } as React.CSSProperties} />
                        <em>EIP-6963</em>
                      </span>
                      <span className="lab-pout text-fg">error -32000</span>
                    </div>
                    <div className="text-[11px] text-green">quarantined before sign</div>
                  </div>
                </div>
              </div>

              {/* Card 4: Witness PQC */}
              <div className="lab-card" style={{ position: "absolute", left: 682, top: 236, width: 262 }}>
                <div className="lab-card-head">
                  <span className="kdot" />
                  <b>Witness PQC</b>
                  <span className="badge st lab-badge pass">
                    <i />
                    Pass
                  </span>
                </div>
                <div className="lab-body run-pass">
                  <div className="lab-inner space-y-1.5 font-mono text-[12px]">
                    <div className="lab-prow">
                      <span className="lab-pin">
                        <i className="sock on" style={{ "--c": "var(--green)" } as React.CSSProperties} />
                        <em>ML-DSA-65</em>
                      </span>
                      <span className="lab-pout text-fg">NetUID 682</span>
                    </div>
                    <div className="text-[11px] text-dim">200 km/ms RTT bound held</div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
