"use client";

import React, { useEffect, useRef } from "react";
import { useReducedMotion } from "framer-motion";

const CHARS = " .:-+*=%@#";
const CELL = 10;
const FRAME_MS = 50;

interface HeroWavesProps {
  className?: string;
  /** Glyphs near the pointer swell while it hovers over the field. */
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
 * Procedural ASCII wave field on a 2D canvas. No video, no WebGL, no random numbers:
 * the field is a pure function of cell coordinates and time, so nothing can drift between
 * server and client. Animation runs only while the canvas is on screen and motion is allowed.
 */
export function HeroWaves({ className = "", interactive = true, strength = 1 }: HeroWavesProps) {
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
    const pointer = { x: -9999, y: -9999 };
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
      actx.font = `500 ${Math.round(px * 0.92)}px ${family}`;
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
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas!.width, canvas!.height);
      const cols = Math.ceil(width / CELL);
      const rows = Math.ceil(height / CELL);
      const px = Math.max(1, Math.round(CELL * dpr));
      const t = timeSec * 0.55;
      const levels = CHARS.length - 1;

      for (let cy = 1; cy < rows - 1; cy += 1) {
        const ny = cy / rows;
        const vertical = smoothstep(0.02, 0.22, ny) * (1 - smoothstep(0.72, 0.98, ny));
        if (vertical <= 0.01) continue;
        for (let cx = 0; cx < cols; cx += 1) {
          const nx = cx / cols;
          const a = Math.sin(cx * 0.11 + t * 0.9 + Math.sin(cy * 0.07 + t * 0.5) * 1.6);
          const b = Math.cos(cy * 0.16 - t * 0.6 + Math.sin(cx * 0.05 + t * 0.3) * 1.2);
          const c = Math.sin((cx + cy) * 0.06 + t * 0.4);
          let v = (a * 0.5 + b * 0.35 + c * 0.25 + 1.1) / 2.2;
          if (interactive) {
            const dx = (cx * CELL + CELL / 2 - pointer.x) / (CELL * 7);
            const dy = (cy * CELL + CELL / 2 - pointer.y) / (CELL * 7);
            v += 0.55 * Math.exp(-(dx * dx + dy * dy));
          }
          const quiet = 1 - 0.7 * Math.exp(-(((nx - 0.5) ** 2) / 0.05 + ((ny - 0.4) ** 2) / 0.06));
          const intensity = Math.min(1, Math.max(0, v * vertical * quiet * strength));
          const idx = Math.floor(intensity * levels);
          if (idx < 1) continue;
          const signalWeight = smoothstep(0.55, 0.95, v);
          const useSignal = cellHash(cx, cy) < signalWeight * 38;
          ctx.globalAlpha = Math.min(0.72, 0.16 + intensity * 0.65);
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
      pointer.x = event.clientX - rect.left;
      pointer.y = event.clientY - rect.top;
    }
    function onVisibility() {
      if (document.hidden) stop();
      else start();
    }

    window.addEventListener("pointermove", onPointerMove, { passive: true });
    document.addEventListener("visibilitychange", onVisibility);

    const themeObserver = new MutationObserver(() => {
      buildAtlas();
      draw(prefersReduced ? 2.4 : performance.now() / 1000);
    });
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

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
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [reduced, interactive, strength]);

  return (
    <div
      ref={wrapRef}
      aria-hidden="true"
      className={`pointer-events-none absolute inset-0 -z-10 overflow-hidden [mask-image:linear-gradient(to_bottom,transparent,black_14%,black_80%,transparent)] ${className}`.trim()}
    >
      <canvas ref={canvasRef} className="block h-full w-full font-mono" />
    </div>
  );
}
