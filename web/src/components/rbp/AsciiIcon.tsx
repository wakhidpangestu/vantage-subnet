"use client";

import React, { useEffect, useRef } from "react";
import { useReducedMotion } from "framer-motion";

export type AsciiIconName = "eye" | "shield" | "key" | "nodes";

interface AsciiIconProps {
  name: AsciiIconName;
  /** Canvas edge length in CSS px. */
  size?: number;
  className?: string;
}

const CELL = 9;
const FLICKER_MS = 44;
const REVEAL_MS = 650;
const GLYPHS = "@%&MKWX0O$#";

const PATHS: Record<AsciiIconName, string[]> = {
  eye: ["M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z", "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z"],
  shield: ["M12 2.5l8 3v6c0 5-3.4 9.2-8 10.5-4.6-1.3-8-5.5-8-10.5v-6l8-3z", "M8.3 12l2.7 2.7 4.7-5"],
  key: ["M8 10.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z", "M11.2 12.8L21 3", "M17.5 6.5l3 3", "M14.5 9.5l2 2"],
  nodes: [
    "M5 5.5a2.6 2.6 0 1 0 0 5.2 2.6 2.6 0 0 0 0-5.2z",
    "M19 5.5a2.6 2.6 0 1 0 0 5.2 2.6 2.6 0 0 0 0-5.2z",
    "M12 15.3a2.6 2.6 0 1 0 0 5.2 2.6 2.6 0 0 0 0-5.2z",
    "M7.3 9.8L10.6 15.6",
    "M16.7 9.8L13.4 15.6",
    "M7.6 8h8.8",
  ],
};

/** Tiny seeded generator so glyph choices are stable between runs. */
function makeRng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

/**
 * Icon rasterised into a 9px character grid on a 2D canvas. Cells sweep in from the top, then a
 * subset re-rolls its glyph every 44ms while the icon is on screen. Reduced motion draws one static frame.
 */
export function AsciiIcon({ name, size = 108, className = "" }: AsciiIconProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reduced = useReducedMotion();

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReduced = Boolean(reduced);
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const cells = Math.floor(size / CELL);
    const edge = cells * CELL;
    canvas.width = Math.round(edge * dpr);
    canvas.height = Math.round(edge * dpr);

    // Rasterise the vector motif once, then sample coverage per cell.
    const probe = document.createElement("canvas");
    probe.width = edge;
    probe.height = edge;
    const pctx = probe.getContext("2d", { willReadFrequently: true });
    if (!pctx) return;
    pctx.scale(edge / 24, edge / 24);
    pctx.lineWidth = 2.1;
    pctx.lineCap = "round";
    pctx.lineJoin = "round";
    pctx.strokeStyle = "#000";
    for (const d of PATHS[name]) pctx.stroke(new Path2D(d));
    const pixels = pctx.getImageData(0, 0, edge, edge).data;

    const rng = makeRng(name.length * 7919 + cells);
    const on: { cx: number; cy: number; glyph: string }[] = [];
    for (let cy = 0; cy < cells; cy += 1) {
      for (let cx = 0; cx < cells; cx += 1) {
        let covered = 0;
        for (let y = 0; y < CELL; y += 1) {
          for (let x = 0; x < CELL; x += 1) {
            const alpha = pixels[((cy * CELL + y) * edge + (cx * CELL + x)) * 4 + 3];
            if (alpha > 90) covered += 1;
          }
        }
        if (covered / (CELL * CELL) >= 0.16) {
          on.push({ cx, cy, glyph: GLYPHS[Math.floor(rng() * GLYPHS.length)] });
        }
      }
    }

    const family = getComputedStyle(canvas).fontFamily || "monospace";
    let visible = false;
    let raf = 0;
    let startedAt = 0;
    let lastFlicker = 0;

    function paint(progressRows: number) {
      if (!ctx) return;
      const signal = getComputedStyle(document.documentElement).getPropertyValue("--signal").trim() || "#2f80ff";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, edge, edge);
      ctx.font = `600 ${CELL}px ${family}`;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillStyle = signal;
      for (const cell of on) {
        if (cell.cy > progressRows) continue;
        ctx.fillText(cell.glyph, cell.cx * CELL + CELL / 2, cell.cy * CELL + CELL / 2 + 0.5);
      }
    }

    function frame(now: number) {
      raf = 0;
      if (!visible) return;
      if (!startedAt) startedAt = now;
      const progress = Math.min(1, (now - startedAt) / REVEAL_MS);
      if (now - lastFlicker >= FLICKER_MS) {
        lastFlicker = now;
        for (const cell of on) {
          if (rng() < 0.12) cell.glyph = GLYPHS[Math.floor(rng() * GLYPHS.length)];
        }
        paint(progress * cells);
      }
      raf = requestAnimationFrame(frame);
    }

    function stop() {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
    }

    // Paint an immediate crisp static frame so icons are visible before scroll entry.
    paint(cells);

    const themeObserver = new MutationObserver(() => paint(cells));
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

    if (prefersReduced) {
      return () => themeObserver.disconnect();
    }

    const intersection = new IntersectionObserver(
      (entries) => {
        visible = entries.some((entry) => entry.isIntersecting);
        if (visible && !raf) raf = requestAnimationFrame(frame);
        if (!visible) stop();
      },
      { threshold: 0 },
    );
    intersection.observe(canvas);

    return () => {
      stop();
      intersection.disconnect();
      themeObserver.disconnect();
    };
  }, [name, size, reduced]);

  const edge = Math.floor(size / CELL) * CELL;
  return (
    <canvas
      ref={canvasRef}
      role="presentation"
      aria-hidden="true"
      style={{ width: edge, height: edge }}
      className={`block shrink-0 select-none font-mono ${className}`.trim()}
    />
  );
}
