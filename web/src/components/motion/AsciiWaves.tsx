"use client";

import React, { useEffect, useRef } from "react";
import { useReducedMotion } from "framer-motion";

const CHARS = " .:-+*=%@#";
const CELL = 10;
const FRAME_MS = 45;

interface AsciiWavesProps {
  className?: string;
  /** Enables pointer ripple with smooth inertia decay over the field. */
  interactive?: boolean;
  /** Overall field strength, 0 to 1. */
  strength?: number;
}

function smoothstep(edge0: number, edge1: number, x: number): number {
  const t = Math.min(1, Math.max(0, (x - edge0) / (edge1 - edge0)));
  return t * t * (3 - 2 * t);
}

function cellHash(cx: number, cy: number): number {
  let h = Math.imul(cx + 374761393, 668265263) ^ Math.imul(cy + 1274126177, 2246822519);
  h = Math.imul(h ^ (h >>> 13), 3266489917);
  return ((h ^ (h >>> 16)) >>> 0) % 100;
}

/**
 * Procedural multi-harmonic ASCII interference wave field on a 2D canvas.
 * High-amplitude wave crests catch Electric Cobalt (--signal) accents while keeping
 * a quiet radial clearing behind centered hero/CTA headlines (>= 7:1 contrast).
 * Uses deterministic coordinates + IntersectionObserver + MutationObserver + DPR scaling.
 */
export function AsciiWaves({
  className = "",
  interactive = true,
  strength = 1,
}: AsciiWavesProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reduced = useReducedMotion();

  useEffect(() => {
    const wrap = wrapRef.current;
    const canvas = canvasRef.current;
    if (!wrap || !canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReduced = Boolean(reduced);
    let width = 0;
    let height = 0;
    let dpr = 1;
    let visible = false;
    let raf = 0;
    let lastFrame = 0;

    // Smooth inertia pointer state
    const pointerTarget = { x: -9999, y: -9999, active: false };
    const pointerSmooth = { x: -9999, y: -9999, energy: 0 };
    let atlas: HTMLCanvasElement | null = null;

    function buildAtlas() {
      const root = getComputedStyle(document.documentElement);
      const fg = root.getPropertyValue("--foreground").trim() || "#0a0a0a";
      const sig = root.getPropertyValue("--signal").trim() || "#2f80ff";
      const family = getComputedStyle(canvas as HTMLCanvasElement).fontFamily || "monospace";
      const px = Math.max(1, Math.round(CELL * dpr));
      const sheet = document.createElement("canvas");
      sheet.width = px * CHARS.length;
      sheet.height = px * 2;
      const actx = sheet.getContext("2d");
      if (!actx) return;
      actx.font = `500 ${Math.round(px * 0.9)}px ${family}`;
      actx.textAlign = "center";
      actx.textBaseline = "middle";
      for (let row = 0; row < 2; row += 1) {
        actx.fillStyle = row === 0 ? fg : sig;
        for (let i = 1; i < CHARS.length; i += 1) {
          actx.fillText(CHARS[i], i * px + px / 2, row * px + px / 2 + px * 0.04);
        }
      }
      atlas = sheet;
    }

    function draw(timeSec: number) {
      if (!ctx || !atlas || width === 0) return;

      // Update pointer inertia smoothly
      if (interactive && !prefersReduced) {
        if (pointerTarget.active) {
          if (pointerSmooth.x < -1000) {
            pointerSmooth.x = pointerTarget.x;
            pointerSmooth.y = pointerTarget.y;
          } else {
            pointerSmooth.x += (pointerTarget.x - pointerSmooth.x) * 0.16;
            pointerSmooth.y += (pointerTarget.y - pointerSmooth.y) * 0.16;
          }
          pointerSmooth.energy = Math.min(1, pointerSmooth.energy + 0.12);
        } else {
          pointerSmooth.energy = Math.max(0, pointerSmooth.energy - 0.035);
        }
      }

      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas!.width, canvas!.height);

      const cols = Math.ceil(width / CELL);
      const rows = Math.ceil(height / CELL);
      const px = Math.max(1, Math.round(CELL * dpr));
      const t = timeSec * 0.58;
      const levels = CHARS.length - 1;

      for (let cy = 1; cy < rows - 1; cy += 1) {
        const ny = cy / rows;
        const vertical = smoothstep(0.02, 0.2, ny) * (1 - smoothstep(0.74, 0.98, ny));
        if (vertical <= 0.01) continue;

        for (let cx = 0; cx < cols; cx += 1) {
          const nx = cx / cols;
          // Multi-harmonic interference wave
          const h1 = Math.sin(cx * 0.1 + t * 0.95 + Math.sin(cy * 0.075 + t * 0.5) * 1.55);
          const h2 = Math.cos(cy * 0.15 - t * 0.65 + Math.sin(cx * 0.055 + t * 0.35) * 1.15);
          const h3 = Math.sin((cx - cy) * 0.055 + t * 0.42) * 0.7;
          const h4 = Math.cos((cx + cy) * 0.045 - t * 0.3) * 0.45;
          let v = (h1 * 0.45 + h2 * 0.32 + h3 * 0.22 + h4 * 0.16 + 1.15) / 2.3;

          let rippleBoost = 0;
          if (interactive && pointerSmooth.energy > 0.01) {
            const dx = cx * CELL + CELL / 2 - pointerSmooth.x;
            const dy = cy * CELL + CELL / 2 - pointerSmooth.y;
            const dist = Math.hypot(dx, dy);
            const normDist = dist / (CELL * 8);
            const envelope = Math.exp(-(normDist * normDist));
            const ring = Math.sin(dist * 0.095 - timeSec * 5.4) * 0.5 + 0.5;
            rippleBoost = (0.48 * envelope + 0.22 * envelope * ring) * pointerSmooth.energy;
            v += rippleBoost;
          }

          // Calm clearing behind centered headline/CTA block for >= 7:1 text contrast
          const quiet =
            1 - 0.9 * Math.exp(-(((nx - 0.5) ** 2) / 0.11 + ((ny - 0.23) ** 2) / 0.065));
          const intensity = Math.min(1, Math.max(0, v * vertical * quiet * strength));
          const idx = Math.floor(intensity * levels);
          if (idx < 1) continue;

          const crestWeight = smoothstep(0.56, 0.94, v + rippleBoost * 0.6);
          const useSignal = cellHash(cx, cy) < crestWeight * 46;
          ctx.globalAlpha = Math.min(0.76, 0.14 + intensity * 0.62);
          ctx.drawImage(
            atlas,
            idx * px,
            useSignal ? px : 0,
            px,
            px,
            Math.round(cx * CELL * dpr),
            Math.round(cy * CELL * dpr),
            px,
            px,
          );
        }
      }
      ctx.globalAlpha = 1;
    }

    function resize() {
      const rect = wrap!.getBoundingClientRect();
      width = Math.max(0, Math.round(rect.width));
      height = Math.max(0, Math.round(rect.height));
      dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas!.width = Math.round(width * dpr);
      canvas!.height = Math.round(height * dpr);
      buildAtlas();
      draw(prefersReduced ? 2.4 : performance.now() / 1000);
    }

    function frame(now: number) {
      raf = 0;
      if (!visible || document.hidden) return;
      if (now - lastFrame >= FRAME_MS) {
        lastFrame = now;
        draw(now / 1000);
      }
      raf = requestAnimationFrame(frame);
    }

    function start() {
      if (prefersReduced || raf || !visible || document.hidden) return;
      raf = requestAnimationFrame(frame);
    }

    function stop() {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
    }

    const resizeObserver = new ResizeObserver(() => resize());
    resizeObserver.observe(wrap);

    const intersection = new IntersectionObserver(
      (entries) => {
        visible = entries.some((entry) => entry.isIntersecting);
        if (visible) start();
        else stop();
      },
      { threshold: 0 },
    );
    intersection.observe(wrap);

    function onPointerMove(event: PointerEvent) {
      if (!interactive || prefersReduced || !visible) return;
      const rect = wrap!.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const y = event.clientY - rect.top;
      if (x >= 0 && y >= 0 && x <= rect.width && y <= rect.height) {
        pointerTarget.x = x;
        pointerTarget.y = y;
        pointerTarget.active = true;
      } else {
        pointerTarget.active = false;
      }
    }

    function onPointerLeave() {
      pointerTarget.active = false;
    }

    function onVisibility() {
      if (document.hidden) stop();
      else start();
    }

    window.addEventListener("pointermove", onPointerMove, { passive: true });
    window.addEventListener("pointerleave", onPointerLeave, { passive: true });
    document.addEventListener("visibilitychange", onVisibility);

    const themeObserver = new MutationObserver(() => {
      buildAtlas();
      draw(prefersReduced ? 2.4 : performance.now() / 1000);
    });
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class"],
    });

    if (document.fonts?.ready) {
      void document.fonts.ready.then(() => {
        buildAtlas();
        draw(prefersReduced ? 2.4 : performance.now() / 1000);
      });
    }

    resize();

    return () => {
      stop();
      resizeObserver.disconnect();
      intersection.disconnect();
      themeObserver.disconnect();
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerleave", onPointerLeave);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [reduced, interactive, strength]);

  return (
    <div
      ref={wrapRef}
      aria-hidden="true"
      className={`pointer-events-none absolute inset-0 -z-10 overflow-hidden [mask-image:linear-gradient(to_bottom,transparent,black_14%,black_82%,transparent)] ${className}`.trim()}
    >
      <canvas ref={canvasRef} className="block h-full w-full font-mono" />
    </div>
  );
}
