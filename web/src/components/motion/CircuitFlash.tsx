"use client";

import React, { useEffect, useRef } from "react";
import { useReducedMotion } from "framer-motion";

export type CircuitVerdictMode = "blocked" | "safe" | "idle";

interface CircuitFlashProps {
  verdictMode: CircuitVerdictMode;
  targetLabel?: string;
  region?: string;
  deltaBps?: number;
  method?: string;
  className?: string;
}

/**
 * 2D Canvas dot-matrix security telemetry field with animated corner-bracket tracking boxes,
 * orthogonal circuit trace rays, and live mono telemetry readouts synced to the RPC Guard verdict.
 */
export function CircuitFlash({
  verdictMode,
  targetLabel = "Permit2.permitTransferFrom",
  region = "LATAM-BR",
  deltaBps = 9400,
  method = "eth_signTypedData_v4",
  className = "",
}: CircuitFlashProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reduced = useReducedMotion();

  const propsRef = useRef({
    verdictMode,
    targetLabel,
    region,
    deltaBps,
    method,
  });
  propsRef.current = { verdictMode, targetLabel, region, deltaBps, method };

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

    function readColors() {
      const s = getComputedStyle(document.documentElement);
      const isDark = document.documentElement.classList.contains("dark");
      return {
        isDark,
        fg: s.getPropertyValue("--foreground").trim() || (isDark ? "#F8FAFC" : "#0B0D11"),
        mutedFg: s.getPropertyValue("--muted-foreground").trim() || (isDark ? "#94A3B8" : "#475467"),
        signal: s.getPropertyValue("--signal").trim() || (isDark ? "#3B82F6" : "#0047FF"),
        fail: s.getPropertyValue("--status-fail").trim() || (isDark ? "#EF4444" : "#D92D20"),
        pass: s.getPropertyValue("--status-pass").trim() || (isDark ? "#34D399" : "#067647"),
        dotColor: isDark ? "rgba(148,163,184,0.16)" : "rgba(11,13,17,0.11)",
      };
    }

    let palette = readColors();
    let cachedFontFamily = getComputedStyle(canvas).fontFamily || "monospace";

    function refreshComputedStyles() {
      palette = readColors();
      cachedFontFamily = getComputedStyle(canvas!).fontFamily || "monospace";
    }

    function drawBracket(
      x: number,
      y: number,
      w: number,
      h: number,
      arm: number,
      color: string,
      alpha: number,
      lineWidth = 1.6,
    ) {
      if (!ctx) return;
      ctx.save();
      ctx.strokeStyle = color;
      ctx.globalAlpha = alpha;
      ctx.lineWidth = lineWidth;
      ctx.beginPath();
      // Top-left
      ctx.moveTo(x, y + arm);
      ctx.lineTo(x, y);
      ctx.lineTo(x + arm, y);
      // Top-right
      ctx.moveTo(x + w - arm, y);
      ctx.lineTo(x + w, y);
      ctx.lineTo(x + w, y + arm);
      // Bottom-right
      ctx.moveTo(x + w, y + h - arm);
      ctx.lineTo(x + w, y + h);
      ctx.lineTo(x + w - arm, y + h);
      // Bottom-left
      ctx.moveTo(x + arm, y + h);
      ctx.lineTo(x, y + h);
      ctx.lineTo(x, y + h - arm);
      ctx.stroke();
      ctx.restore();
    }

    function drawFrame(timeSec: number) {
      if (!ctx || width === 0 || height === 0) return;
      const { verdictMode: mode, region: reg, deltaBps: bps } = propsRef.current;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const pitch = 12;
      const cols = Math.max(8, Math.floor(width / pitch));
      const rows = Math.max(5, Math.floor(height / pitch));
      const offsetX = (width - (cols - 1) * pitch) / 2;
      const offsetY = (height - (rows - 1) * pitch) / 2;

      const activeAccent =
        mode === "blocked" ? palette.fail : mode === "safe" ? palette.pass : palette.signal;

      // Target lock coordinates on grid
      const t = prefersReduced ? 0.5 : timeSec;
      const lockCol =
        mode === "blocked"
          ? Math.round(cols * (0.64 + 0.08 * Math.sin(t * 1.1)))
          : Math.round(cols * (0.35 + 0.3 * (0.5 + 0.5 * Math.sin(t * 0.65))));
      const lockRow =
        mode === "blocked"
          ? Math.round(rows * (0.48 + 0.1 * Math.cos(t * 0.9)))
          : Math.round(rows * 0.5);

      const lockX = offsetX + lockCol * pitch;
      const lockY = offsetY + lockRow * pitch;

      // 1. Dot-matrix grid with subtle localized energy highlight around target & rays
      for (let r = 0; r < rows; r += 1) {
        for (let c = 0; c < cols; c += 1) {
          const x = offsetX + c * pitch;
          const y = offsetY + r * pitch;
          const dist = Math.hypot(c - lockCol, r - lockRow);
          const onRay = c === lockCol || r === lockRow;

          if (dist < 3.6) {
            ctx.fillStyle = activeAccent;
            ctx.globalAlpha = Math.max(0.25, 0.9 - dist * 0.18);
            ctx.fillRect(x - 1.25, y - 1.25, 2.5, 2.5);
          } else if (onRay) {
            ctx.fillStyle = mode === "blocked" ? palette.fail : palette.signal;
            ctx.globalAlpha = 0.28;
            ctx.fillRect(x - 1, y - 1, 2, 2);
          } else {
            ctx.fillStyle = palette.dotColor;
            ctx.globalAlpha = 1;
            ctx.fillRect(x - 0.85, y - 0.85, 1.7, 1.7);
          }
        }
      }
      ctx.globalAlpha = 1;

      // 2. Orthogonal circuit trace rays converging onto lock box
      const sweep = prefersReduced ? 0.65 : (t * 0.85) % 1;
      ctx.save();
      ctx.strokeStyle = activeAccent;
      ctx.lineWidth = 1.15;
      ctx.globalAlpha = 0.45;
      ctx.beginPath();
      // Left horizontal trace
      ctx.moveTo(offsetX, lockY);
      ctx.lineTo(lockX - 22, lockY);
      // Right horizontal trace
      ctx.moveTo(lockX + 22, lockY);
      ctx.lineTo(width - offsetX, lockY);
      // Top vertical trace
      ctx.moveTo(lockX, offsetY);
      ctx.lineTo(lockX, lockY - 18);
      // Bottom vertical trace
      ctx.moveTo(lockX, lockY + 18);
      ctx.lineTo(lockX, height - offsetY);
      ctx.stroke();

      // Traveling flash pulse along horizontal ray
      const pulseX = offsetX + sweep * Math.max(10, lockX - 22 - offsetX);
      ctx.fillStyle = activeAccent;
      ctx.globalAlpha = 0.95;
      ctx.fillRect(pulseX - 4, lockY - 1.5, 8, 3);
      ctx.restore();

      // 3. Animated corner-bracket tracking box around target lock
      const boxW = mode === "blocked" ? 42 : 48;
      const boxH = mode === "blocked" ? 34 : 38;
      const pulseScale = prefersReduced ? 1 : 1 + 0.06 * Math.sin(t * 4.5);
      const bw = boxW * pulseScale;
      const bh = boxH * pulseScale;
      drawBracket(lockX - bw / 2, lockY - bh / 2, bw, bh, 8, activeAccent, 0.95, 1.75);

      // Secondary outer tracking reticle
      drawBracket(
        lockX - bw * 0.82,
        lockY - bh * 0.82,
        bw * 1.64,
        bh * 1.64,
        5,
        palette.signal,
        0.38,
        1,
      );

      // Center crosshair dot
      ctx.fillStyle = activeAccent;
      ctx.fillRect(lockX - 2, lockY - 2, 4, 4);

      // 4. Compact telemetry coordinates inside canvas left margin
      ctx.font = `600 11px ${cachedFontFamily}`;
      ctx.textAlign = "left";
      ctx.textBaseline = "top";
      ctx.fillStyle = palette.mutedFg;
      ctx.fillText(`GRID [${String(lockCol).padStart(2, "0")},${String(lockRow).padStart(2, "0")}]`, 12, 10);

      ctx.textBaseline = "bottom";
      ctx.fillStyle = activeAccent;
      ctx.fillText(
        mode === "blocked"
          ? bps > 0
            ? `INTERCEPT // ${reg} // DELTA ${bps} BPS`
            : `INTERCEPT // ${reg} // TIER-0 BLOCK`
          : mode === "safe"
            ? `VERIFIED // ${reg} // DELTA ${bps} BPS`
            : `EIP-6963 // ${reg}`,
        12,
        height - 10,
      );
    }

    function resize() {
      const rect = wrap!.getBoundingClientRect();
      width = Math.max(0, Math.round(rect.width));
      height = Math.max(0, Math.round(rect.height));
      dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas!.width = Math.round(width * dpr);
      canvas!.height = Math.round(height * dpr);
      refreshComputedStyles();
      drawFrame(prefersReduced ? 0.5 : performance.now() / 1000);
    }

    function frame(now: number) {
      raf = 0;
      if (!visible || document.hidden) return;
      drawFrame(now / 1000);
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

    function onVisibility() {
      if (document.hidden) stop();
      else start();
    }
    document.addEventListener("visibilitychange", onVisibility);

    const themeObserver = new MutationObserver(() => {
      refreshComputedStyles();
      drawFrame(prefersReduced ? 0.5 : performance.now() / 1000);
    });
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class"],
    });

    resize();

    return () => {
      stop();
      resizeObserver.disconnect();
      intersection.disconnect();
      themeObserver.disconnect();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [reduced, verdictMode, region, deltaBps]);

  const statusText =
    verdictMode === "blocked"
      ? "DENY -32000"
      : verdictMode === "safe"
        ? "SAFE_PASS"
        : "MONITORING";

  const statusColorClass =
    verdictMode === "blocked"
      ? "text-red border-red/40 bg-[#2a1719]"
      : verdictMode === "safe"
        ? "text-green border-green/40 bg-[#16261c]"
        : "text-fg border-white/[.12] bg-raised";

  return (
    <div
      data-testid="circuit-flash"
      data-verdict-mode={verdictMode}
      className={`min-w-0 overflow-hidden rounded-inner border border-white/[.08] bg-[#0b0b0d] ${className}`.trim()}
    >
      {/* Top Mono Telemetry Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] bg-[#131315] px-3 py-2 font-mono text-[11px]">
        <div className="flex min-w-0 items-center gap-2">
          <span className="font-semibold text-fg">EIP-6963 RADAR</span>
          <span className="truncate text-dim">{method}</span>
        </div>
        <span className={`shrink-0 rounded-chip border px-2 py-0.5 font-semibold ${statusColorClass}`}>
          {statusText}
        </span>
      </div>

      {/* 2D Dot-Matrix Radar Canvas */}
      <div ref={wrapRef} className="relative h-[126px] w-full overflow-hidden bg-[#0b0b0d]">
        <canvas ref={canvasRef} className="block h-full w-full font-mono" />
      </div>

      {/* Bottom Target Readout Strip */}
      <div className="flex items-center justify-between gap-2 border-t border-white/[.07] bg-[#131315] px-3 py-1.5 font-mono text-[11px] text-dim">
        <span className="min-w-0 flex-1 truncate text-fg" title={targetLabel}>
          {targetLabel}
        </span>
        <span className="shrink-0 tabular-nums">
          {verdictMode === "blocked" && deltaBps <= 0 ? "TIER-0 BLOCK" : `DELTA_BPS ${deltaBps}`}
        </span>
      </div>
    </div>
  );
}
