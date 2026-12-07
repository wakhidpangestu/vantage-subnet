"use client";

import React, { useEffect, useRef } from "react";
import { usePathname } from "next/navigation";
import type gsapType from "gsap";
import type { ScrollTrigger as ScrollTriggerType } from "gsap/ScrollTrigger";
import type LenisType from "lenis";

export const MOTION_MQ = "(prefers-reduced-motion: no-preference)";

type GsapApi = typeof gsapType;
type ScrollTriggerApi = typeof ScrollTriggerType;
type LenisClass = typeof LenisType;

interface MotionBundle {
  gsap: GsapApi;
  ScrollTrigger: ScrollTriggerApi;
  Lenis: LenisClass;
}

let motionPromise: Promise<MotionBundle> | null = null;
let gsapPromise: Promise<{ gsap: GsapApi; ScrollTrigger: ScrollTriggerApi }> | null = null;
let registered = false;
let isRefreshing = false;
let isScrolling = false;
let pendingRefresh = false;
let refreshTimer = 0;
let scrollSettleTimer = 0;
let lenisSingleton: LenisType | undefined;

// Sequential FIFO queue to chunk ScrollTrigger setups across macrotasks (prevents >50ms TBT).
const setupQueue: Array<() => void> = [];
let queueTimer = 0;
let idleGateResolved = false;
const idleWaiters: Array<() => void> = [];

function flushIdleGate() {
  if (idleGateResolved) return;
  idleGateResolved = true;
  while (idleWaiters.length) {
    const fn = idleWaiters.shift();
    fn?.();
  }
}

function whenIdleOrInteracted(): Promise<void> {
  if (typeof window === "undefined") return new Promise(() => {});
  if (idleGateResolved) return Promise.resolve();
  return new Promise((resolve) => {
    idleWaiters.push(resolve);
    if (idleWaiters.length === 1) {
      const onInteract = () => {
        cleanupListeners();
        flushIdleGate();
      };
      const events = ["wheel", "touchstart", "pointerdown", "keydown", "scroll"] as const;
      const cleanupListeners = () => {
        for (const ev of events) window.removeEventListener(ev, onInteract);
      };
      for (const ev of events) {
        window.addEventListener(ev, onInteract, { passive: true, once: true });
      }

      const schedule = () => {
        const ric = (
          window as Window & {
            requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
          }
        ).requestIdleCallback;
        if (typeof ric === "function") {
          ric(
            () => {
              cleanupListeners();
              flushIdleGate();
            },
            { timeout: 600 },
          );
        } else {
          window.setTimeout(() => {
            cleanupListeners();
            flushIdleGate();
          }, 80);
        }
      };

      if (document.readyState === "complete") {
        requestAnimationFrame(schedule);
      } else {
        window.addEventListener("load", () => requestAnimationFrame(schedule), { once: true });
      }
    }
  });
}

function drainQueue() {
  queueTimer = 0;
  const task = setupQueue.shift();
  if (task) {
    task();
  }
  if (setupQueue.length > 0) {
    queueTimer = window.setTimeout(drainQueue, 12);
  } else {
    onQueueDrained?.();
  }
}

let onQueueDrained: (() => void) | null = null;

function enqueueStageTask(fn: () => void) {
  setupQueue.push(fn);
  if (!queueTimer) {
    queueTimer = window.setTimeout(drainQueue, 0);
  }
}

export function loadGsap(): Promise<{ gsap: GsapApi; ScrollTrigger: ScrollTriggerApi }> {
  if (typeof window === "undefined") {
    return new Promise(() => {});
  }
  if (!gsapPromise) {
    gsapPromise = Promise.all([import("gsap"), import("gsap/ScrollTrigger")]).then(
      ([gsapMod, stMod]) => {
        const g = gsapMod.default;
        const ST = stMod.ScrollTrigger;
        if (!registered) {
          g.registerPlugin(ST);
          ST.config({ ignoreMobileResize: true });
          ST.addEventListener("refreshInit", () => {
            isRefreshing = true;
            ST.sort();
          });
          ST.addEventListener("refresh", () => {
            isRefreshing = false;
          });
          registered = true;
        }
        return { gsap: g, ScrollTrigger: ST };
      },
    );
  }
  return gsapPromise;
}

function loadMotion(): Promise<MotionBundle> {
  if (typeof window === "undefined") {
    return new Promise(() => {});
  }
  if (!motionPromise) {
    motionPromise = Promise.all([loadGsap(), import("lenis")]).then(([gBundle, lenisMod]) => ({
      ...gBundle,
      Lenis: lenisMod.default,
    }));
  }
  return motionPromise;
}

function scheduleScrollRefresh(delayMs = 120) {
  if (typeof window === "undefined") return;
  if (isScrolling) {
    pendingRefresh = true;
    return;
  }
  window.clearTimeout(refreshTimer);
  refreshTimer = window.setTimeout(() => {
    refreshTimer = 0;
    if (isScrolling) {
      pendingRefresh = true;
      return;
    }
    void loadGsap().then(({ ScrollTrigger: ST }) => {
      if (isScrolling) {
        pendingRefresh = true;
        return;
      }
      ST.refresh();
    });
  }, delayMs);
}

let lastScrollMarkTs = 0;

function markScrolling() {
  isScrolling = true;
  const now = performance.now();
  if (now - lastScrollMarkTs < 90 && scrollSettleTimer !== 0) return;
  lastScrollMarkTs = now;
  window.clearTimeout(scrollSettleTimer);
  scrollSettleTimer = window.setTimeout(() => {
    scrollSettleTimer = 0;
    isScrolling = false;
    if (pendingRefresh) {
      pendingRefresh = false;
      scheduleScrollRefresh(50);
    }
  }, 280);
}

function isScrollPrevented(node: HTMLElement): boolean {
  if (
    node.closest(
      "[data-lenis-prevent], [role='dialog'], [aria-modal='true'], pre, table",
    )
  ) {
    return true;
  }
  let cur: HTMLElement | null = node;
  while (cur && cur !== document.body && cur !== document.documentElement) {
    if (cur.scrollHeight > cur.clientHeight + 2) {
      const oy = getComputedStyle(cur).overflowY;
      if (oy === "auto" || oy === "scroll") return true;
    }
    cur = cur.parentElement;
  }
  return false;
}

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

export function scrollToY(y: number) {
  if (typeof window === "undefined") return;
  if (lenisSingleton) {
    lenisSingleton.scrollTo(y, { duration: 1.2 });
  } else {
    window.scrollTo({ top: y, behavior: "smooth" });
  }
}

export function useStage(
  ref: React.RefObject<HTMLElement | null>,
  setup: (el: HTMLElement, g: GsapApi) => void | (() => void),
  mq: string = MOTION_MQ,
) {
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    let cancelled = false;
    let mm: ReturnType<GsapApi["matchMedia"]> | null = null;

    void whenIdleOrInteracted().then(() => {
      if (cancelled) return;
      void loadGsap().then(({ gsap: g }) => {
        if (cancelled) return;
        enqueueStageTask(() => {
          if (cancelled || !ref.current) return;
          mm = g.matchMedia(el);
          mm.add(mq, () => setup(el, g));
        });
      });
    });

    return () => {
      cancelled = true;
      mm?.revert();
    };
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
    let cancelled = false;
    let mm: ReturnType<GsapApi["matchMedia"]> | null = null;

    void whenIdleOrInteracted().then(() => {
      if (cancelled) return;
      void loadGsap().then(({ gsap: g }) => {
        if (cancelled) return;
        enqueueStageTask(() => {
          if (cancelled || !ref.current) return;
          mm = g.matchMedia(el);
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
        });
      });
    });

    return () => {
      cancelled = true;
      mm?.revert();
    };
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
    let cancelled = false;
    let st: ScrollTriggerType | null = null;
    let toneObserver: IntersectionObserver | null = null;
    let bgTargets: HTMLElement[] = [];
    let currentRgb = "rgb(0 0 0)";

    const measure = (el: HTMLElement) => ({
      top: el.getBoundingClientRect().top + window.scrollY,
      tone: el.dataset.tone ?? "",
    });

    void whenIdleOrInteracted().then(() => {
      if (cancelled) return;
      void loadGsap().then(({ ScrollTrigger: ST }) => {
        if (cancelled) return;

        let stops: { top: number; tone: string }[] = [];
        let cachedVh = window.innerHeight || 1;
        let lastKey = "";

        const applyToneAt = (scrollYPos: number) => {
          const first = TONES[stops[0]?.tone] ?? TONES.hero;
          let cur: ToneSpec = { ...first, bg: [...first.bg] as [number, number, number] };

          for (const stop of stops.slice(1)) {
            const t = Math.min(1, Math.max(0, (scrollYPos - (stop.top - cachedVh)) / cachedVh));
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
          const glowStr = cur.glow.toFixed(2);
          const xStr = `${Math.round(cur.x)}%`;
          const yStr = `${Math.round(cur.y)}%`;
          const key = `${rgb}|${glowStr}|${xStr}|${yStr}`;

          if (key !== lastKey) {
            lastKey = key;
            currentRgb = rgb;
            backdrop.style.setProperty("--lp-bg", rgb);
            backdrop.style.setProperty("--lp-glow", glowStr);
            backdrop.style.setProperty("--lp-gx", xStr);
            backdrop.style.setProperty("--lp-gy", yStr);
            for (const target of bgTargets) {
              if (!target.closest("[data-off]")) {
                target.style.setProperty("--lp-bg", rgb);
              }
            }
          }
        };

        st = ST.create({
          start: 0,
          end: "max",
          onRefresh: (self) => {
            cachedVh = window.innerHeight || 1;
            stops = Array.from(document.querySelectorAll<HTMLElement>("[data-tone]")).map(measure);
            bgTargets = Array.from(document.querySelectorAll<HTMLElement>("[data-lp-bg]"));
            lastKey = "";
            applyToneAt(self.scroll());
          },
          onUpdate: (self) => applyToneAt(self.scroll()),
        });

        toneObserver = new IntersectionObserver((entries) => {
          for (const entry of entries) {
            const target = entry.target as HTMLElement;
            target.toggleAttribute("data-off", !entry.isIntersecting);
            if (entry.isIntersecting) {
              for (const lpBg of target.querySelectorAll<HTMLElement>("[data-lp-bg]")) {
                lpBg.style.setProperty("--lp-bg", currentRgb);
              }
            }
            for (const svg of target.querySelectorAll<SVGSVGElement>("svg[data-smil]")) {
              if (entry.isIntersecting) svg.unpauseAnimations?.();
              else svg.pauseAnimations?.();
            }
          }
        });

        for (const el of document.querySelectorAll<HTMLElement>("[data-tone]")) {
          toneObserver.observe(el);
        }

        const refreshBackdropOnly = () => {
          if (!cancelled && st) st.refresh();
        };
        onQueueDrained = refreshBackdropOnly;
        if (setupQueue.length === 0 && !queueTimer) {
          refreshBackdropOnly();
        }
      });
    });

    return () => {
      cancelled = true;
      onQueueDrained = null;
      st?.kill();
      toneObserver?.disconnect();
      for (const target of bgTargets) {
        target.style.removeProperty("--lp-bg");
      }
    };
  }, [pathname]);

  useEffect(() => {
    let cancelled = false;
    let rafCb: ((time: number) => void) | null = null;
    let lenis: LenisType | null = null;
    let ro: ResizeObserver | null = null;
    let gsapApi: GsapApi | null = null;
    let debounceTimer = 0;

    let lastLenisY = window.scrollY;

    const onNativeScroll = () => {
      markScrolling();
      if (lenis && lenis.isScrolling === "smooth" && Math.abs(window.scrollY - lastLenisY) > 4) {
        lastLenisY = window.scrollY;
        lenis.scrollTo(window.scrollY, { immediate: true, force: true });
      }
    };
    window.addEventListener("scroll", onNativeScroll, { passive: true });

    void whenIdleOrInteracted().then(() => {
      if (cancelled) return;
      void loadMotion().then(({ gsap: g, ScrollTrigger: ST, Lenis }) => {
        if (cancelled) return;
        gsapApi = g;

        const enableLenis = !window.matchMedia(
          "(prefers-reduced-motion: reduce), (pointer: coarse)",
        ).matches;

        if (enableLenis) {
          lenis = new Lenis({
            autoRaf: false,
            anchors: true,
            lerp: 0.14,
            wheelMultiplier: 1,
            syncTouch: false,
            allowNestedScroll: true,
            prevent: isScrollPrevented,
          });
          lenisSingleton = lenis;
          lenis.on("scroll", (instance) => {
            lastLenisY = instance.scroll;
            markScrolling();
            ST.update();
          });
          rafCb = (time: number) => lenis?.raf(1000 * time);
          g.ticker.add(rafCb);
          g.ticker.lagSmoothing(0);
        }

        document.fonts?.ready.then(() => {
          if (!cancelled) scheduleScrollRefresh(40);
        });

        let lastHeight = document.body.scrollHeight;
        let lastWidth = document.documentElement.clientWidth;

        ro = new ResizeObserver(() => {
          if (isRefreshing || setupQueue.length > 0 || queueTimer !== 0) return;
          const nextHeight = document.body.scrollHeight;
          const nextWidth = document.documentElement.clientWidth;
          const widthChanged = nextWidth !== lastWidth;
          const heightDelta = Math.abs(nextHeight - lastHeight);

          if (!widthChanged && heightDelta < 16) return;

          lastWidth = nextWidth;
          lastHeight = nextHeight;

          window.clearTimeout(debounceTimer);
          debounceTimer = window.setTimeout(() => {
            if (isScrolling) {
              pendingRefresh = true;
              return;
            }
            ST.refresh();
            lastHeight = document.body.scrollHeight;
          }, 280);
        });
        ro.observe(backdropRef.current?.parentElement ?? document.body);
      });
    });

    return () => {
      cancelled = true;
      window.removeEventListener("scroll", onNativeScroll);
      window.clearTimeout(debounceTimer);
      window.clearTimeout(refreshTimer);
      window.clearTimeout(scrollSettleTimer);
      ro?.disconnect();
      if (rafCb && gsapApi) {
        gsapApi.ticker.remove(rafCb);
        gsapApi.ticker.lagSmoothing(500, 33);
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
