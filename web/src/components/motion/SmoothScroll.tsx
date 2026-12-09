"use client";

import React, { useEffect, useRef } from "react";
import { usePathname } from "next/navigation";
import type gsapType from "gsap";
import type { ScrollTrigger as ScrollTriggerType } from "gsap/ScrollTrigger";
import type LenisType from "lenis";

export const MOTION_MQ = "(prefers-reduced-motion: no-preference)";
export const DESKTOP_MOTION_MQ = "(prefers-reduced-motion: no-preference) and (min-width: 768px)";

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
let onAfterRefresh: (() => void) | null = null;

// Sequential FIFO queue to chunk ScrollTrigger setups across main-thread yields (keeps TBT low),
// flushing promptly if user starts interacting and refreshing ScrollTrigger once drained.
const setupQueue: Array<() => void> = [];
let queueTimer = 0;
let drainScheduled = false;
let isDraining = false;
let idleGateResolved = false;
let userInteractedEarly = false;
let fontsLoadedAtRefresh = false;
const idleWaiters: Array<() => void> = [];

function yieldToMain(): Promise<void> {
  if (typeof window === "undefined") return Promise.resolve();
  const sched = (window as Window & { scheduler?: { yield?: () => Promise<void> } }).scheduler;
  if (sched && typeof sched.yield === "function") {
    return sched.yield();
  }
  return new Promise((resolve) => window.setTimeout(resolve, 0));
}

function flushIdleGate() {
  if (idleGateResolved) return;
  idleGateResolved = true;
  while (idleWaiters.length) {
    const fn = idleWaiters.shift();
    fn?.();
  }
}

function drainQueueAll() {
  if (queueTimer) {
    window.clearTimeout(queueTimer);
    queueTimer = 0;
  }
  drainScheduled = false;
  let ranAny = false;
  while (setupQueue.length > 0) {
    const task = setupQueue.shift();
    if (task) {
      ranAny = true;
      task();
    }
  }
  if (ranAny) {
    scheduleScrollRefresh(0, true);
  }
}

function whenIdleOrInteracted(): Promise<void> {
  if (typeof window === "undefined") return new Promise(() => {});
  if (idleGateResolved) return Promise.resolve();
  if (window.scrollY > 0) {
    userInteractedEarly = true;
    flushIdleGate();
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    idleWaiters.push(resolve);
    if (idleWaiters.length === 1) {
      let rafId = 0;
      let ricId = 0;
      let fallbackTimerId = 0;
      let loadHandler: (() => void) | null = null;

      const events = ["wheel", "touchstart", "pointerdown", "keydown", "scroll"] as const;
      const cleanup = () => {
        for (const ev of events) window.removeEventListener(ev, onInteract);
        if (loadHandler) {
          window.removeEventListener("load", loadHandler);
          loadHandler = null;
        }
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        if (ricId) {
          const cancelRic = (window as Window & { cancelIdleCallback?: (id: number) => void })
            .cancelIdleCallback;
          cancelRic?.(ricId);
          ricId = 0;
        }
        if (fallbackTimerId) {
          window.clearTimeout(fallbackTimerId);
          fallbackTimerId = 0;
        }
      };

      const onInteract = () => {
        userInteractedEarly = true;
        cleanup();
        flushIdleGate();
      };

      for (const ev of events) {
        window.addEventListener(ev, onInteract, { passive: true, once: true });
      }

      const schedule = () => {
        rafId = 0;
        if (idleGateResolved) return;
        const ric = (
          window as Window & {
            requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
          }
        ).requestIdleCallback;
        if (typeof ric === "function") {
          ricId = ric(
            () => {
              ricId = 0;
              cleanup();
              flushIdleGate();
            },
            { timeout: 600 },
          );
        } else {
          fallbackTimerId = window.setTimeout(() => {
            fallbackTimerId = 0;
            cleanup();
            flushIdleGate();
          }, 150);
        }
      };

      if (document.readyState === "complete") {
        rafId = window.requestAnimationFrame(schedule);
      } else {
        loadHandler = () => {
          loadHandler = null;
          rafId = window.requestAnimationFrame(schedule);
        };
        window.addEventListener("load", loadHandler, { once: true });
      }
    }
  });
}

async function drainQueue() {
  if (isDraining) return;
  isDraining = true;
  let ranAny = false;
  try {
    while (setupQueue.length > 0) {
      const task = setupQueue.shift();
      if (task) {
        ranAny = true;
        task();
      }
      if (setupQueue.length > 0 && !userInteractedEarly) {
        await yieldToMain();
      }
    }
    if (ranAny) {
      if (!userInteractedEarly) {
        await yieldToMain();
      }
      if (setupQueue.length === 0) {
        const { ScrollTrigger: ST } = await loadGsap();
        if (setupQueue.length === 0) {
          fontsLoadedAtRefresh = document.fonts?.status === "loaded";
          ST.sort();
          ST.refresh();
        }
      }
    }
  } finally {
    isDraining = false;
    if (setupQueue.length > 0) {
      if (userInteractedEarly) {
        drainQueueAll();
      } else if (!drainScheduled) {
        drainScheduled = true;
        queueTimer = window.setTimeout(() => {
          queueTimer = 0;
          drainScheduled = false;
          void drainQueue();
        }, 0);
      }
    }
  }
}

function enqueueStageTask(fn: () => void) {
  setupQueue.push(fn);
  if (userInteractedEarly) {
    if (!isDraining) {
      drainQueueAll();
    }
    return;
  }
  if (!drainScheduled && !isDraining) {
    drainScheduled = true;
    queueTimer = window.setTimeout(() => {
      queueTimer = 0;
      drainScheduled = false;
      void drainQueue();
    }, 0);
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
            window.requestAnimationFrame(() => {
              lenisSingleton?.resize();
              onAfterRefresh?.();
              window.dispatchEvent(new CustomEvent("vantage:layout-refresh"));
            });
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

function scheduleScrollRefresh(delayMs = 16, force = false) {
  if (typeof window === "undefined") return;
  if (!force && isScrolling) {
    pendingRefresh = true;
    return;
  }
  window.clearTimeout(refreshTimer);
  refreshTimer = window.setTimeout(() => {
    refreshTimer = 0;
    if (!force && isScrolling) {
      pendingRefresh = true;
      return;
    }
    void loadGsap().then(({ ScrollTrigger: ST }) => {
      if (!force && isScrolling) {
        pendingRefresh = true;
        return;
      }
      ST.sort();
      fontsLoadedAtRefresh = document.fonts?.status === "loaded";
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
      scheduleScrollRefresh(32);
    }
  }, 240);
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

export async function flushMotionIfPending(): Promise<void> {
  if (typeof window === "undefined") return;
  userInteractedEarly = true;
  flushIdleGate();
  await loadMotion();
  await new Promise<void>((resolve) => window.setTimeout(resolve, 0));
  await new Promise<void>((resolve) => window.requestAnimationFrame(() => resolve()));
  if (setupQueue.length > 0) {
    drainQueueAll();
  }
  const { ScrollTrigger: ST } = await loadGsap();
  ST.sort();
  ST.refresh();
}

export async function scrollToSection(
  id: string,
  options?: { updateHistory?: boolean; duration?: number },
): Promise<boolean> {
  if (typeof window === "undefined") return false;
  await flushMotionIfPending();

  const el = document.getElementById(id);
  if (!el) return false;

  const anchorEl = el.closest<HTMLElement>(".pin-spacer") ?? el;
  const targetY = Math.max(
    0,
    Math.round(anchorEl.getBoundingClientRect().top + window.scrollY),
  );

  if (options?.updateHistory !== false) {
    window.history.replaceState(null, "", `/#${id}`);
  }

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const duration = options?.duration ?? 1.0;

  if (lenisSingleton && !reduced) {
    lenisSingleton.scrollTo(targetY, { duration });
  } else {
    window.scrollTo({
      top: targetY,
      behavior: reduced ? "auto" : "smooth",
    });
  }

  window.dispatchEvent(
    new CustomEvent("vantage:section-navigate", { detail: { id, targetY } }),
  );
  return true;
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
          const glowStr = cur.glow.toFixed(3);
          const xStr = `${cur.x.toFixed(1)}%`;
          const yStr = `${cur.y.toFixed(1)}%`;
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

        enqueueStageTask(() => {
          if (cancelled) return;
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
        });
      });
    });

    return () => {
      cancelled = true;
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
      if (lenis && lenis.isScrolling === "smooth" && Math.abs(window.scrollY - Math.round(lastLenisY)) > 8) {
        lastLenisY = window.scrollY;
        lenis.reset();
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
            anchors: false,
            lerp: 0.1,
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

        let lastHeight = document.body.scrollHeight;
        let lastWidth = document.documentElement.clientWidth;

        onAfterRefresh = () => {
          lastHeight = document.body.scrollHeight;
          lastWidth = document.documentElement.clientWidth;
        };

        if (document.fonts && document.fonts.status !== "loaded") {
          void document.fonts.ready.then(() => {
            if (
              !cancelled &&
              !fontsLoadedAtRefresh &&
              setupQueue.length === 0 &&
              !isDraining &&
              !drainScheduled
            ) {
              scheduleScrollRefresh(32, true);
            }
          });
        }

        ro = new ResizeObserver(() => {
          if (isRefreshing || setupQueue.length > 0 || isDraining || drainScheduled) return;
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
          }, 250);
        });
        ro.observe(backdropRef.current?.parentElement ?? document.body);
      });
    });

    return () => {
      cancelled = true;
      onAfterRefresh = null;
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

  useEffect(() => {
    if (pathname !== "/") return;
    let cancelled = false;

    const scrollFromHash = () => {
      const rawHash = window.location.hash.replace(/^#/, "");
      if (!rawHash || cancelled) return;
      if (document.getElementById(rawHash)) {
        void scrollToSection(rawHash, { updateHistory: false });
      }
    };

    const timer = window.setTimeout(scrollFromHash, 80);
    window.addEventListener("hashchange", scrollFromHash);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      window.removeEventListener("hashchange", scrollFromHash);
    };
  }, [pathname]);

  return (
    <>
      <div ref={backdropRef} aria-hidden="true" className="lp-backdrop" />
      {children}
    </>
  );
}
