"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { SfChevronRightIcon, SfGuardShieldIcon, SfPlayIcon } from "@/components/AppleIcons";
import { VantageLogo } from "@/components/brand/VantageLogo";
import { BittensorTauMark, SolidityMark } from "@/components/brand/BrandStackIcons";
import { MOTION_MQ, useStage } from "@/components/motion/SmoothScroll";

const PREVIEW_TABS = [
  {
    id: "inspector",
    label: "Inspector",
    route: "/workbench?tab=inspector",
    breadcrumb: "/workbench · Inspector",
    windowTitle: "Differential Probe",
    caption:
      "Compare US-DC datacenter decoys against regional residential witnesses across 8 canonical zones (APAC-ID/SG/VN, EU-DE/GB, US-DC/EAST, LATAM-BR).",
  },
  {
    id: "telemetry",
    label: "Telemetry",
    route: "/workbench?tab=telemetry",
    breadcrumb: "/workbench · Telemetry",
    windowTitle: "Miner Quorum & zkTLS Witnesses",
    caption:
      "Audit 1/k /24 Sybil decay, 0.25x datacenter caps, and 8-region zkTLS witnesses with ML-DSA-65 inter-node signing.",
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
        viewBox="0 0 24 24"
        className="size-8"
        fill="currentColor"
        aria-hidden="true"
      >
        <path d="M23.8346 11.7033l-1.0073-.6236a13.7268 13.7268 0 00-.0283-.2936l.8656-.8069a.3483.3483 0 00-.1154-.578l-1.1066-.414a8.4958 8.4958 0 00-.087-.2856l.6904-.9587a.3462.3462 0 00-.2257-.5446l-1.1663-.1894a9.3574 9.3574 0 00-.1407-.2622l.49-1.0761a.3437.3437 0 00-.0274-.3361.3486.3486 0 00-.3006-.154l-1.1845.0416a6.7444 6.7444 0 00-.1873-.2268l.2723-1.153a.3472.3472 0 00-.417-.4172l-1.1532.2724a14.0183 14.0183 0 00-.2278-.1873l.0415-1.1845a.3442.3442 0 00-.49-.328l-1.076.491c-.0872-.0476-.1742-.0952-.2623-.1407l-.1903-1.1673A.3483.3483 0 0016.256.955l-.9597.6905a8.4867 8.4867 0 00-.2855-.086l-.414-1.1066a.3483.3483 0 00-.5781-.1154l-.8069.8666a9.2936 9.2936 0 00-.2936-.0284L12.2946.1683a.3462.3462 0 00-.5892 0l-.6236 1.0073a13.7383 13.7383 0 00-.2936.0284L9.9803.3374a.3462.3462 0 00-.578.1154l-.4141 1.1065c-.0962.0274-.1903.0567-.2855.086L7.744.955a.3483.3483 0 00-.5447.2258L7.009 2.348a9.3574 9.3574 0 00-.2622.1407l-1.0762-.491a.3462.3462 0 00-.49.328l.0416 1.1845a7.9826 7.9826 0 00-.2278.1873L3.8413 3.425a.3472.3472 0 00-.4171.4171l.2713 1.1531c-.0628.075-.1255.1509-.1863.2268l-1.1845-.0415a.3462.3462 0 00-.328.49l.491 1.0761a9.167 9.167 0 00-.1407.2622l-1.1662.1894a.3483.3483 0 00-.2258.5446l.6904.9587a13.303 13.303 0 00-.087.2855l-1.1065.414a.3483.3483 0 00-.1155.5781l.8656.807a9.2936 9.2936 0 00-.0283.2935l-1.0073.6236a.3442.3442 0 000 .5892l1.0073.6236c.008.0982.0182.1964.0283.2936l-.8656.8079a.3462.3462 0 00.1155.578l1.1065.4141c.0273.0962.0567.1914.087.2855l-.6904.9587a.3452.3452 0 00.2268.5447l1.1662.1893c.0456.088.0922.1751.1408.2622l-.491 1.0762a.3462.3462 0 00.328.49l1.1834-.0415c.0618.0769.1235.1528.1873.2277l-.2713 1.1541a.3462.3462 0 00.4171.4161l1.153-.2713c.075.0638.151.1255.2279.1863l-.0415 1.1845a.3442.3442 0 00.49.327l1.0761-.49c.087.0486.1741.0951.2622.1407l.1903 1.1662a.3483.3483 0 00.5447.2268l.9587-.6904a9.299 9.299 0 00.2855.087l.414 1.1066a.3452.3452 0 00.5781.1154l.8079-.8656c.0972.0111.1954.0203.2936.0294l.6236 1.0073a.3472.3472 0 00.5892 0l.6236-1.0073c.0982-.0091.1964-.0183.2936-.0294l.8069.8656a.3483.3483 0 00.578-.1154l.4141-1.1066a8.4626 8.4626 0 00.2855-.087l.9587.6904a.3452.3452 0 00.5447-.2268l.1903-1.1662c.088-.0456.1751-.0931.2622-.1407l1.0762.49a.3472.3472 0 00.49-.327l-.0415-1.1845a6.7267 6.7267 0 00.2267-.1863l1.1531.2713a.3472.3472 0 00.4171-.416l-.2713-1.1542c.0628-.0749.1255-.1508.1863-.2278l1.1845.0415a.3442.3442 0 00.328-.49l-.49-1.076c.0475-.0872.0951-.1742.1407-.2623l1.1662-.1893a.3483.3483 0 00.2258-.5447l-.6904-.9587.087-.2855 1.1066-.414a.3462.3462 0 00.1154-.5781l-.8656-.8079c.0101-.0972.0202-.1954.0283-.2936l1.0073-.6236a.3442.3442 0 000-.5892zm-6.7413 8.3551a.7138.7138 0 01.2986-1.396.714.714 0 11-.2997 1.396zm-.3422-2.3142a.649.649 0 00-.7715.5l-.3573 1.6685c-1.1035.501-2.3285.7795-3.6193.7795a8.7368 8.7368 0 01-3.6951-.814l-.3574-1.6684a.648.648 0 00-.7714-.499l-1.473.3158a8.7216 8.7216 0 01-.7613-.898h7.1676c.081 0 .1356-.0141.1356-.088v-2.536c0-.074-.0536-.0881-.1356-.0881h-2.0966v-1.6077h2.2677c.2065 0 1.1065.0587 1.394 1.2088.0901.3533.2875 1.5044.4232 1.8729.1346.413.6833 1.2381 1.2685 1.2381h3.5716a.7492.7492 0 00.1296-.0131 8.7874 8.7874 0 01-.8119.9526zM6.8369 20.024a.714.714 0 11-.2997-1.396.714.714 0 01.2997 1.396zM4.1177 8.9972a.7137.7137 0 11-1.304.5791.7137.7137 0 011.304-.579zm-.8352 1.9813l1.5347-.6824a.65.65 0 00.33-.8585l-.3158-.7147h1.2432v5.6025H3.5669a8.7753 8.7753 0 01-.2834-3.348zm6.7343-.5437V8.7836h2.9601c.153 0 1.0792.1772 1.0792.8697 0 .575-.7107.7815-1.2948.7815zm10.7574 1.4862c0 .2187-.008.4363-.0243.651h-.9c-.09 0-.1265.0586-.1265.1477v.413c0 .973-.5487 1.1846-1.0296 1.2382-.4576.0517-.9648-.1913-1.0275-.4717-.2704-1.5186-.7198-1.8436-1.4305-2.4034.8817-.5599 1.799-1.386 1.799-2.4915 0-1.1936-.819-1.9458-1.3769-2.3153-.7825-.5163-1.6491-.6195-1.883-.6195H5.4682a8.7651 8.7651 0 014.907-2.7699l1.0974 1.151a.648.648 0 00.9182.0213l1.227-1.1743a8.7753 8.7753 0 016.0044 4.2762l-.8403 1.8982a.652.652 0 00.33.8585l1.6178.7188c.0283.2875.0425.577.0425.8717zm-9.3006-9.5993a.7128.7128 0 11.984 1.0316.7137.7137 0 01-.984-1.0316zm8.3389 6.71a.7107.7107 0 01.9395-.3625.7137.7137 0 11-.9405.3635z" />
      </svg>
    ),
  },
  {
    title: "Solidity Registry",
    href: "/architecture#math-registry",
    node: <SolidityMark className="size-7" />,
  },
  {
    title: "NetUID 682",
    href: "/architecture#security",
    node: <BittensorTauMark className="size-7" />,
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

  // Measure RunSentence container inner content width so the 960x460 DAG fits cleanly on 375px-390px viewports
  useEffect(() => {
    const wrap = graphWrapRef.current;
    if (!wrap) return;
    const update = () => {
      const cs = getComputedStyle(wrap);
      const padX = parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight);
      const avail = Math.max(240, wrap.clientWidth - padX - 8);
      setGraphScale(Math.min(0.9, avail / 960));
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
    if (!frame || !shotInner || !square[0] || !core[0]) return;

    const kScale = () => Math.max(0.32, Math.min(1.15, window.innerWidth / 1440));
    const xScatterScale = () => (window.innerWidth < 768 ? kScale() * 0.65 : kScale());
    const sqRect = square[0].getBoundingClientRect();
    const toCenter = (target: HTMLElement) => {
      const r = (target.querySelector(".lp-mark") ?? target).getBoundingClientRect();
      return {
        x: sqRect.left + sqRect.width / 2 - (r.left + r.width / 2),
        y: sqRect.top + sqRect.height / 2 + 0.12 * window.innerHeight - (r.top + r.height / 2),
      };
    };

    const markDeltas = marks.map(toCenter);
    const coreDelta = toCenter(core[0]);

    g.timeline({
      defaults: { ease: "power2.inOut" },
      scrollTrigger: {
        trigger: el,
        start: "top top",
        end: "+=160%",
        pin: true,
        scrub: 0.6,
        invalidateOnRefresh: true,
      },
    })
      .fromTo(q("[data-lp=wire]"), { autoAlpha: 1 }, { autoAlpha: 0, duration: 0.9 }, 0)
      .fromTo(
        marks,
        { x: 0, y: 0, rotate: 0, scale: 1, autoAlpha: 1 },
        {
          x: (i: number) => SCATTER_OFFSETS[i].x * xScatterScale(),
          y: (i: number) => SCATTER_OFFSETS[i].y * kScale(),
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
          clipPath: () => {
            const eh = Math.max(0, frame.offsetHeight / 2 - 28);
            const ew = Math.max(0, frame.offsetWidth / 2 - 28);
            return `inset(${eh}px ${ew}px ${eh}px ${ew}px round 14px)`;
          },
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
        square,
        { width: 56, height: 56, borderRadius: 14 },
        {
          width: () => frame.offsetWidth,
          height: () => frame.offsetHeight,
          borderRadius: 18,
          duration: 3.4,
        },
        "grow",
      )
      .fromTo(
        frame,
        { rotateX: 22, rotateZ: -4, y: () => 0.12 * window.innerHeight },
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

    const parentEl = graph.parentElement;
    const parentStyle = parentEl ? getComputedStyle(parentEl) : null;
    const padX = parentStyle
      ? parseFloat(parentStyle.paddingLeft) + parseFloat(parentStyle.paddingRight)
      : 32;
    const avail = Math.max(240, (parentEl?.clientWidth ?? window.innerWidth) - padX - 8);
    const curGraphScale = Math.min(0.9, avail / w);
    const runScale = Math.max(0.28, Math.min(1, window.innerWidth / 1440));
    const isNarrow = window.innerWidth < 768;
    const xFactor = isNarrow ? (runScale * 0.9) / curGraphScale : 1;
    const yFactor = isNarrow
      ? (Math.max(0.62, Math.min(1, window.innerHeight / 900)) * 0.9) / curGraphScale
      : 1;
    const maxUnscaledX = isNarrow ? (window.innerWidth * 0.34) / curGraphScale : Infinity;
    const maxUnscaledY = isNarrow ? (window.innerHeight * 0.25) / curGraphScale : Infinity;

    const offsets = cards.map((card, i) => {
      const target = RUN_SCATTER_OFFSETS[Math.min(i, RUN_SCATTER_OFFSETS.length - 1)];
      const cx = card.offsetLeft + card.offsetWidth / 2 - w / 2;
      const cy = card.offsetTop + card.offsetHeight / 2 - h / 2;
      const tx = Math.max(-maxUnscaledX, Math.min(maxUnscaledX, target.x * xFactor));
      const ty = Math.max(-maxUnscaledY, Math.min(maxUnscaledY, target.y * yFactor));
      return { x: tx - cx, y: ty - cy, r: target.r };
    });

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
        end: "+=145%",
        pin: true,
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
        {
          y: () => -Math.min(window.innerHeight * 0.34, window.innerHeight / 2 - 120),
          scale: 0.62,
          duration: 2,
        },
        "settle",
      )
      .to(cards, { x: 0, y: 0, rotate: 0, duration: 2, stagger: 0.08 }, "settle")
      .fromTo(graph, { y: 0 }, { y: () => (window.innerWidth < 768 ? 20 : 50), duration: 2 }, "settle")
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
                    <span className="whitespace-nowrap text-[11.5px] text-dim transition-colors group-hover:text-muted sm:text-[13px]">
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
            className="relative z-10 mb-3 flex max-w-full flex-wrap justify-center gap-1 rounded-2xl border border-white/[.08] bg-[#0b0b0c]/90 px-1.5 py-1.5 sm:mb-6 sm:flex-nowrap sm:gap-0.5 sm:rounded-full sm:p-1"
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
                  className={`relative overflow-hidden whitespace-nowrap rounded-full px-2.5 py-1 text-[11.5px] transition-colors sm:px-4 sm:py-1.5 sm:text-[13px] ${
                    selected ? "bg-white/[.09] text-fg" : "text-muted hover:text-fg"
                  }`}
                >
                  {tab.label}
                  {selected && allowAuto && (
                    <span
                      key={`${tab.id}-${paused ? "paused" : "play"}-${cycleEpoch}`}
                      aria-hidden="true"
                      className="lp-progress absolute inset-x-2.5 bottom-0.5 h-px bg-white/50 sm:inset-x-3"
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
            className="lp-shot pointer-events-none relative flex h-[340px] w-full max-w-[calc(100vw-24px)] flex-col select-none sm:h-[420px] md:block md:h-[580px] md:max-w-[1180px]"
          >
            <div className="pointer-events-auto flex h-full w-full flex-1 flex-col overflow-hidden rounded-card border border-white/[.09] bg-[#0d0d0f] text-left shadow-[0_30px_80px_-20px_rgba(0,0,0,.9)]">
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
              <div className="dot-grid flex-1 overflow-y-auto p-3.5 sm:p-8">
                <div className="flex flex-col justify-between gap-3 border-b border-white/[.07] pb-3.5 sm:flex-row sm:items-center sm:gap-4 sm:pb-5">
                  <div className="text-left">
                    <div className="font-mono text-[11.5px] text-dim">{currentTab.windowTitle}</div>
                    <p className="mt-1 max-w-[60ch] text-[13px] text-body sm:text-[14px]">{currentTab.caption}</p>
                  </div>
                  <Link
                    href={currentTab.route}
                    className="hdr-pill sm shrink-0 self-start no-underline sm:self-center"
                  >
                    <span>Open view</span>
                    <SfChevronRightIcon className="size-3 text-dim" aria-hidden="true" />
                  </Link>
                </div>

                {currentTab.id === "inspector" && (
                  <div className="mt-3.5 grid grid-cols-1 gap-3 sm:mt-6 sm:gap-5 md:grid-cols-2">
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
                        { reg: "APAC-VN", city: "Ho Chi Minh", bound: "200 km/ms verified", ms: "1,310 ms" },
                        { reg: "EU-DE", city: "Frankfurt", bound: "200 km/ms verified", ms: "980 ms" },
                        { reg: "EU-GB", city: "London", bound: "200 km/ms verified", ms: "1,020 ms" },
                        { reg: "US-DC", city: "Washington DC", bound: "Baseline anchor", ms: "184 ms" },
                        { reg: "US-EAST", city: "Ashburn", bound: "200 km/ms verified", ms: "210 ms" },
                        { reg: "LATAM-BR", city: "Sao Paulo", bound: "200 km/ms verified", ms: "1,690 ms" },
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
                  <div className="mt-6 rounded-card border border-white/[.07] bg-inner-grad p-4 text-left font-mono text-[12px] sm:p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.06] pb-3 text-muted">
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
                  <div className="mt-6 rounded-card border border-white/[.07] bg-[#0b0b0d] p-4 text-left font-mono text-[12px] sm:p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-red">
                      <span className="inline-flex items-center gap-2">
                        <SfGuardShieldIcon className="size-4" aria-hidden="true" />
                        POST /v1/rpc -&gt; JSON-RPC error -32000
                      </span>
                      <span>PRE-SIGN BLOCK</span>
                    </div>
                    <pre className="mt-3 overflow-x-auto whitespace-pre-wrap break-words text-body sm:whitespace-pre">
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

            <div aria-hidden="true" data-lp="square" className="lp-square" />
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
            <SfPlayIcon className="size-[0.7em]" aria-hidden="true" />
            <span>Probe</span>
          </Link>{" "}
          any origin
          <br />
          <span className="text-white/45">with one click.</span>
        </p>

        <div ref={graphWrapRef} className="lp-run-graph mx-auto flex min-w-0 justify-center">
          <div
            data-lp="graph"
            data-w="960"
            data-h="460"
            className="relative shrink-0"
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
                  <b>zkTLS &amp; Consensus</b>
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
                        <em>8-Region .tlsn</em>
                      </span>
                      <span className="lab-pout text-fg">NetUID 682</span>
                    </div>
                    <div className="text-[11px] text-dim">200 km/ms PBQC · ML-DSA-65 inter-node</div>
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
