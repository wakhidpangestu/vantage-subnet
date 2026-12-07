"use client";

import React, { useEffect, useRef } from "react";
import { usePathname } from "next/navigation";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import Lenis from "lenis";

let registered = false;

export function getGsap() {
  if (!registered && typeof window !== "undefined") {
    gsap.registerPlugin(ScrollTrigger);
    ScrollTrigger.config({ ignoreMobileResize: true });
    ScrollTrigger.addEventListener("refreshInit", () => ScrollTrigger.sort());
    registered = true;
  }
  return { gsap, ScrollTrigger };
}

export const MOTION_MQ = "(prefers-reduced-motion: no-preference)";

interface ToneSpec {
  bg: [number, number, number];
  glow: number;
  x: number;
  y: number;
}

const TONES: Record<string, ToneSpec> = {
  hero: { bg: [0, 0, 0], glow: 0.09, x: 50, y: 0 },
  product: { bg: [9, 9, 11], glow: 0.07, x: 50, y: 18 },
  run: { bg: [12, 12, 14], glow: 0.06, x: 50, y: 50 },
  words: { bg: [6, 6, 7], glow: 0.05, x: 50, y: 40 },
  how: { bg: [10, 10, 12], glow: 0.04, x: 50, y: 60 },
  findings: { bg: [13, 13, 15], glow: 0.08, x: 50, y: 100 },
  tests: { bg: [9, 9, 11], glow: 0.05, x: 50, y: 50 },
  ask: { bg: [16, 15, 14], glow: 0.07, x: 30, y: 80 },
  compare: { bg: [7, 7, 8], glow: 0.05, x: 30, y: 30 },
  faq: { bg: [4, 4, 5], glow: 0.04, x: 50, y: 60 },
  finale: { bg: [0, 0, 0], glow: 0, x: 50, y: 100 },
  workbench: { bg: [10, 10, 12], glow: 0.05, x: 50, y: 12 },
  architecture: { bg: [9, 9, 11], glow: 0.06, x: 50, y: 12 },
};

const lerp = (a: number, b: number, t: number) => a + (b - a) * t;

let lenisSingleton: Lenis | undefined;

export function scrollToY(y: number) {
  if (typeof window === "undefined") return;
  if (lenisSingleton) {
    lenisSingleton.scrollTo(y, { duration: 1.2 });
  } else {
    window.scrollTo({ top: y });
  }
}

export function useStage(
  ref: React.RefObject<HTMLElement | null>,
  setup: (el: HTMLElement, g: typeof gsap) => void | (() => void),
  mq: string = MOTION_MQ,
) {
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const { gsap: g } = getGsap();
    const mm = g.matchMedia(el);
    mm.add(mq, () => setup(el, g));
    return () => mm.revert();
  }, [ref, setup, mq]);
}

export function Reveal({
  children,
  delay = 0,
  className = "",
}: {
  children: React.ReactNode;
  delay?: number;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const { gsap: g } = getGsap();
    const mm = g.matchMedia(el);
    mm.add(MOTION_MQ, () => {
      g.fromTo(
        el,
        { autoAlpha: 0, y: 64 },
        {
          autoAlpha: 1,
          y: 0,
          ease: "none",
          scrollTrigger: {
            trigger: el,
            start: `top ${96 - 80 * delay}%`,
            end: `top ${62 - 80 * delay}%`,
            scrub: 0.6,
          },
        },
      );
    });
    return () => mm.revert();
  }, [delay]);

  return (
    <div ref={ref} className={className}>
      {children}
    </div>
  );
}

export function SmoothScroll({ children }: { children: React.ReactNode }) {
  const backdropRef = useRef<HTMLDivElement | null>(null);
  const pathname = usePathname();

  useEffect(() => {
    const backdrop = backdropRef.current;
    if (!backdrop) return;
    const { ScrollTrigger: ST } = getGsap();

    let stops: { top: number; tone: string }[] = [];
    let bgTargets: HTMLElement[] = [];
    let lastKey = "";

    const measure = (el: HTMLElement) => ({
      top: el.getBoundingClientRect().top + window.scrollY,
      tone: el.dataset.tone ?? "",
    });

    const applyToneAt = (scrollYPos: number) => {
      const first = TONES[stops[0]?.tone] ?? TONES.hero;
      let cur: ToneSpec = { ...first, bg: [...first.bg] as [number, number, number] };

      for (const stop of stops.slice(1)) {
        const t = Math.min(1, Math.max(0, (scrollYPos - (stop.top - window.innerHeight)) / window.innerHeight));
        if (!t) break;
        const next = TONES[stop.tone] ?? cur;
        cur = {
          bg: [
            lerp(cur.bg[0], next.bg[0], t),
            lerp(cur.bg[1], next.bg[1], t),
            lerp(cur.bg[2], next.bg[2], t),
          ],
          glow: lerp(cur.glow, next.glow, t),
          x: lerp(cur.x, next.x, t),
          y: lerp(cur.y, next.y, t),
        };
      }

      const rgb = `rgb(${cur.bg.map(Math.round).join(" ")})`;
      const key = `${rgb}|${cur.glow.toFixed(3)}|${cur.x.toFixed(1)}|${cur.y.toFixed(1)}`;
      if (key !== lastKey) {
        lastKey = key;
        backdrop.style.setProperty("--lp-bg", rgb);
        backdrop.style.setProperty("--lp-glow", cur.glow.toFixed(3));
        backdrop.style.setProperty("--lp-gx", `${cur.x.toFixed(1)}%`);
        backdrop.style.setProperty("--lp-gy", `${cur.y.toFixed(1)}%`);
        for (const target of bgTargets) {
          target.style.setProperty("--lp-bg", rgb);
        }
      }
    };

    const st = ST.create({
      start: 0,
      end: "max",
      onRefresh: (self) => {
        stops = Array.from(document.querySelectorAll<HTMLElement>("[data-tone]")).map(measure);
        bgTargets = Array.from(document.querySelectorAll<HTMLElement>("[data-lp-bg]"));
        lastKey = "";
        applyToneAt(self.scroll());
      },
      onUpdate: (self) => applyToneAt(self.scroll()),
    });

    const toneObserver = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        const target = entry.target as HTMLElement;
        target.toggleAttribute("data-off", !entry.isIntersecting);
        for (const svg of target.querySelectorAll<SVGSVGElement>("svg[data-smil]")) {
          if (entry.isIntersecting) svg.unpauseAnimations?.();
          else svg.pauseAnimations?.();
        }
      }
    });

    for (const el of document.querySelectorAll<HTMLElement>("[data-tone]")) {
      toneObserver.observe(el);
    }

    ST.refresh();

    return () => {
      st.kill();
      toneObserver.disconnect();
      for (const target of bgTargets) {
        target.style.removeProperty("--lp-bg");
      }
    };
  }, [pathname]);

  useEffect(() => {
    const { gsap: g, ScrollTrigger: ST } = getGsap();
    const enableLenis = !window.matchMedia("(prefers-reduced-motion: reduce), (pointer: coarse)").matches;

    let rafCb: ((time: number) => void) | null = null;
    let lenis: Lenis | null = null;

    if (enableLenis) {
      lenis = new Lenis({
        autoRaf: false,
        anchors: true,
        lerp: 0.1,
      });
      lenisSingleton = lenis;
      lenis.on("scroll", ST.update);
      rafCb = (time: number) => lenis?.raf(1000 * time);
      g.ticker.add(rafCb);
      g.ticker.lagSmoothing(0);
    }

    ST.refresh();
    document.fonts?.ready.then(() => ST.refresh());

    let lastHeight = document.body.scrollHeight;
    let debounceTimer = 0;
    const ro = new ResizeObserver(() => {
      if (Math.abs(document.body.scrollHeight - lastHeight) < 4) return;
      window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => {
        ST.refresh();
        lastHeight = document.body.scrollHeight;
      }, 250);
    });
    ro.observe(backdropRef.current?.parentElement ?? document.body);

    return () => {
      window.clearTimeout(debounceTimer);
      ro.disconnect();
      if (rafCb) {
        g.ticker.remove(rafCb);
        g.ticker.lagSmoothing(500, 33);
      }
      if (lenis) {
        lenis.destroy();
        if (lenisSingleton === lenis) lenisSingleton = undefined;
      }
    };
  }, []);

  return (
    <>
      <div ref={backdropRef} aria-hidden="true" className="lp-backdrop" />
      {children}
    </>
  );
}
