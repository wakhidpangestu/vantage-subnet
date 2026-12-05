"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { Filter, Radio } from "lucide-react";
import type { FeedPayload, TelemetryPayload, VantageRegion } from "@/lib/types";
import { formatLatencyMs } from "@/lib/vantage-data";

export type SignalNodeId = "US-DC" | VantageRegion;

interface SignalNodeMeta {
  id: SignalNodeId;
  label: string;
  city: string;
  role: string;
  lon: number;
  lat: number;
  labelAlign: "top-left" | "top-right" | "bottom-right" | "bottom-left";
}

const LON_MIN = -175;
const LON_MAX = 180;
const LAT_MIN = -56;
const LAT_MAX = 74;

const NODES: SignalNodeMeta[] = [
  {
    id: "US-DC",
    label: "US-DC",
    city: "Ashburn, VA",
    role: "Validator Baseline",
    lon: -77.49,
    lat: 39.04,
    labelAlign: "top-left",
  },
  {
    id: "APAC-ID",
    label: "APAC-ID",
    city: "Jakarta",
    role: "Residential Quorum",
    lon: 106.85,
    lat: -6.21,
    labelAlign: "bottom-right",
  },
  {
    id: "APAC-SG",
    label: "APAC-SG",
    city: "Singapore",
    role: "Residential Quorum",
    lon: 103.82,
    lat: 1.35,
    labelAlign: "top-right",
  },
  {
    id: "LATAM-BR",
    label: "LATAM-BR",
    city: "Sao Paulo",
    role: "Residential Quorum",
    lon: -46.63,
    lat: -23.55,
    labelAlign: "bottom-right",
  },
  {
    id: "EU-DE",
    label: "EU-DE",
    city: "Frankfurt",
    role: "Quorum Node",
    lon: 8.68,
    lat: 50.11,
    labelAlign: "top-right",
  },
];

// Simplified equirectangular continent polygons [lon, lat] for crisp dot-matrix cartography.
const LAND_POLYGONS: [number, number][][] = [
  // North & Central America
  [
    [-168, 65], [-160, 71], [-138, 70], [-122, 71], [-98, 71], [-80, 68],
    [-64, 62], [-53, 47], [-66, 44], [-75, 36], [-81, 25], [-83, 30],
    [-90, 29], [-97, 26], [-96, 19], [-88, 21], [-83, 10], [-78, 8],
    [-85, 11], [-93, 15], [-105, 20], [-112, 28], [-117, 32], [-124, 41],
    [-125, 49], [-136, 58], [-152, 60], [-162, 55],
  ],
  // Greenland
  [[-52, 60], [-42, 60], [-28, 69], [-20, 74], [-38, 75], [-56, 74], [-58, 67]],
  // South America
  [
    [-78, 9], [-72, 12], [-62, 10], [-50, 1], [-35, -6], [-39, -15],
    [-42, -23], [-48, -28], [-54, -34], [-62, -41], [-66, -50], [-70, -55],
    [-75, -52], [-73, -40], [-71, -30], [-70, -18], [-78, -12], [-81, -5],
  ],
  // UK & Ireland
  [[-10, 52], [-6, 58], [-1, 58], [1.5, 52], [-5, 50]],
  // Europe
  [
    [-9, 37], [-9, 43], [-2, 43], [-4, 48], [2, 51], [8, 54], [10, 58],
    [5, 61], [15, 69], [28, 71], [34, 68], [29, 60], [21, 56], [24, 54],
    [35, 55], [38, 47], [30, 46], [28, 41], [23, 38], [19, 41], [16, 38],
    [12, 42], [9, 44], [3, 43], [-2, 37], [-6, 36],
  ],
  // Africa
  [
    [-17, 15], [-16, 21], [-11, 28], [-6, 35], [10, 37], [12, 33], [24, 32],
    [32, 31], [38, 22], [43, 12], [51, 12], [47, 2], [41, -3], [40, -14],
    [35, -24], [28, -33], [18, -35], [14, -22], [12, -12], [9, -2], [9, 4],
    [2, 6], [-8, 5], [-15, 11],
  ],
  // Madagascar
  [[44, -25], [47, -25], [50, -14], [49, -12], [44, -18]],
  // Asia
  [
    [28, 41], [36, 37], [35, 31], [43, 13], [55, 17], [59, 22], [52, 26],
    [56, 27], [62, 25], [68, 23], [73, 19], [77, 8], [80, 13], [88, 22],
    [94, 18], [98, 10], [103, 1.5], [104, 10], [109, 13], [107, 21], [116, 23],
    [121, 31], [120, 37], [126, 35], [129, 39], [135, 44], [141, 53], [156, 51],
    [162, 60], [172, 64], [178, 67], [160, 70], [130, 72], [100, 74], [70, 72],
    [58, 69], [42, 67], [36, 56], [40, 47], [48, 42], [40, 39],
  ],
  // Japan
  [[130, 32], [136, 34], [141, 38], [145, 44], [140, 45], [138, 37], [131, 34]],
  // Sumatra & Java
  [[95, 5], [100, 3], [105, -5], [114, -8], [114, -7], [106, -6], [102, -3], [97, 1]],
  // Borneo
  [[109, 1], [117, 6], [119, 1], [116, -4], [110, -3]],
  // Philippines
  [[120, 18], [123, 14], [126, 7], [122, 7], [120, 14]],
  // Australia
  [
    [114, -22], [122, -17], [131, -12], [136, -12], [136, -15], [142, -11],
    [146, -18], [153, -27], [150, -37], [141, -38], [134, -33], [126, -32],
    [115, -34], [113, -26],
  ],
  // New Zealand
  [[167, -46], [174, -41], [178, -37], [173, -35], [170, -42]],
];

function pointInPolygon(lon: number, lat: number, poly: [number, number][]): boolean {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    const intersect =
      yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-9) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function projectLonLat(lon: number, lat: number): { nx: number; ny: number } {
  return {
    nx: (lon - LON_MIN) / (LON_MAX - LON_MIN),
    ny: (LAT_MAX - lat) / (LAT_MAX - LAT_MIN),
  };
}

interface SignalMapProps {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
  activeRegionFilter?: "All" | VantageRegion;
  onFilterRegion?: (region: "All" | VantageRegion) => void;
}

export function SignalMap({
  telemetry,
  feed,
  activeRegionFilter = "All",
  onFilterRegion,
}: SignalMapProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reduced = useReducedMotion();

  const [selectedNode, setSelectedNode] = useState<SignalNodeId>("APAC-ID");
  const [hoveredNode, setHoveredNode] = useState<SignalNodeId | null>(null);

  const focusedNode = hoveredNode ?? selectedNode;

  // Precompute normalized dot coordinates once
  const landDots = useMemo(() => {
    const dots: { nx: number; ny: number }[] = [];
    const cols = 108;
    const rows = 44;
    for (let r = 0; r < rows; r += 1) {
      const lat = LAT_MAX - ((r + 0.5) / rows) * (LAT_MAX - LAT_MIN);
      for (let c = 0; c < cols; c += 1) {
        const lon = LON_MIN + ((c + 0.5) / cols) * (LON_MAX - LON_MIN);
        if (LAND_POLYGONS.some((poly) => pointInPolygon(lon, lat, poly))) {
          dots.push({
            nx: (c + 0.5) / cols,
            ny: (r + 0.5) / rows,
          });
        }
      }
    }
    return dots;
  }, []);

  // Compute live stats per node from telemetry & feed props
  const nodeMetrics = useMemo(() => {
    const miners = telemetry?.miners ?? [];
    const regions = telemetry?.regions ?? [];
    const feedItems = feed?.items ?? [];
    const totalYuma = miners.reduce((sum, m) => sum + (Number.isFinite(m.yumaWeight) ? m.yumaWeight : 0), 0);

    const map: Record<
      SignalNodeId,
      {
        activeMiners: number;
        medianLatencyMs: number | null;
        cloakedThreats: number;
        yumaSharePct: number;
      }
    > = {
      "US-DC": {
        activeMiners: 1,
        medianLatencyMs: 184,
        cloakedThreats: 0,
        yumaSharePct: 0,
      },
      "APAC-ID": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "APAC-SG": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "LATAM-BR": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "EU-DE": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
    };

    for (const reg of ["APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"] as VantageRegion[]) {
      const regMiners = miners.filter((m) => m.region === reg);
      const regStat = regions.find((r) => r.region === reg);
      const regFeedCount = feedItems.filter((item) => item.targetRegion === reg).length;
      const regYuma = regMiners.reduce(
        (sum, m) => sum + (Number.isFinite(m.yumaWeight) ? m.yumaWeight : 0),
        0,
      );

      let medianLat = regStat?.medianLatencyMs ?? null;
      if (medianLat === null && regMiners.length > 0) {
        const lats = regMiners
          .map((m) => m.latencyMs)
          .filter((v): v is number => v !== null && Number.isFinite(v))
          .sort((a, b) => a - b);
        if (lats.length > 0) {
          medianLat = lats[Math.floor(lats.length / 2)];
        }
      }

      map[reg] = {
        activeMiners: regStat?.activeMiners ?? regMiners.length,
        medianLatencyMs: medianLat,
        cloakedThreats: Math.max(regFeedCount, regStat?.cloakedObserved ?? 0),
        yumaSharePct: totalYuma > 0 ? (regYuma / totalYuma) * 100 : 0,
      };
    }

    return map;
  }, [telemetry, feed]);

  // Keep refs to latest dynamic props for the rAF canvas loop
  const stateRef = useRef({
    focusedNode,
    nodeMetrics,
  });
  stateRef.current = { focusedNode, nodeMetrics };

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
        bg: s.getPropertyValue("--background").trim() || (isDark ? "#0a0a0a" : "#ffffff"),
        fg: s.getPropertyValue("--foreground").trim() || (isDark ? "#fafafa" : "#0a0a0a"),
        mutedFg: s.getPropertyValue("--muted-foreground").trim() || (isDark ? "#a3a3a3" : "#737373"),
        border: s.getPropertyValue("--border").trim() || (isDark ? "#262626" : "#e5e5e5"),
        signal: s.getPropertyValue("--signal").trim() || (isDark ? "#3b82f6" : "#2f80ff"),
        fail: s.getPropertyValue("--status-fail").trim() || (isDark ? "#ef4444" : "#dc2626"),
        dotColor: isDark ? "#2e2e2e" : "#d4d4d4",
        gridColor: isDark ? "rgba(255,255,255,0.045)" : "rgba(10,10,10,0.045)",
      };
    }

    function toCanvasXY(nx: number, ny: number, padX: number, padY: number, mapW: number, mapH: number) {
      return {
        x: padX + nx * mapW,
        y: padY + ny * mapH,
      };
    }

    function drawFrame(timeSec: number) {
      if (!ctx || width === 0 || height === 0) return;
      const palette = readColors();
      const { focusedNode: activeId, nodeMetrics: metrics } = stateRef.current;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const padX = Math.max(16, Math.round(width * 0.035));
      const padY = Math.max(18, Math.round(height * 0.09));
      const mapW = Math.max(100, width - padX * 2);
      const mapH = Math.max(80, height - padY * 2);

      // 1. Hairline lat/lon architectural reference grid
      ctx.strokeStyle = palette.gridColor;
      ctx.lineWidth = 1;
      for (let i = 0; i <= 6; i += 1) {
        const gx = Math.round(padX + (i / 6) * mapW) + 0.5;
        ctx.beginPath();
        ctx.moveTo(gx, padY);
        ctx.lineTo(gx, padY + mapH);
        ctx.stroke();
      }
      for (let j = 0; j <= 4; j += 1) {
        const gy = Math.round(padY + (j / 4) * mapH) + 0.5;
        ctx.beginPath();
        ctx.moveTo(padX, gy);
        ctx.lineTo(padX + mapW, gy);
        ctx.stroke();
      }

      // 2. Equirectangular world dot matrix
      const dotRadius = width < 520 ? 1.15 : 1.55;
      ctx.fillStyle = palette.dotColor;
      for (const dot of landDots) {
        const pt = toCanvasXY(dot.nx, dot.ny, padX, padY, mapW, mapH);
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, dotRadius, 0, Math.PI * 2);
        ctx.fill();
      }

      // Project 5 hub nodes
      const nodePositions = new Map<SignalNodeId, { x: number; y: number; meta: SignalNodeMeta }>();
      for (const meta of NODES) {
        const { nx, ny } = projectLonLat(meta.lon, meta.lat);
        const pt = toCanvasXY(nx, ny, padX, padY, mapW, mapH);
        nodePositions.set(meta.id, { ...pt, meta });
      }

      const origin = nodePositions.get("US-DC")!;

      // 3. Quadratic Bezier Signal Arcs from US-DC to 4 regional hubs
      const regionalIds: VantageRegion[] = ["APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"];
      regionalIds.forEach((regId, idx) => {
        const target = nodePositions.get(regId)!;
        const isFocused = activeId === regId || activeId === "US-DC";
        const isPrimaryFocus = activeId === regId;

        const mx = (origin.x + target.x) * 0.5;
        const dist = Math.hypot(target.x - origin.x, target.y - origin.y);
        const arcLift = Math.min(mapH * 0.34, dist * 0.24 + 14);
        const my = Math.min(origin.y, target.y) - arcLift;

        // Arc track
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(origin.x, origin.y);
        ctx.quadraticCurveTo(mx, my, target.x, target.y);
        ctx.strokeStyle = palette.signal;
        ctx.globalAlpha = isPrimaryFocus ? 0.92 : isFocused ? 0.42 : 0.22;
        ctx.lineWidth = isPrimaryFocus ? 1.8 : 1.15;
        ctx.stroke();

        // Traveling signal packet along quadratic curve
        const t = prefersReduced ? 0.58 : (timeSec * 0.34 + idx * 0.23) % 1;
        const inv = 1 - t;
        const px = inv * inv * origin.x + 2 * inv * t * mx + t * t * target.x;
        const py = inv * inv * origin.y + 2 * inv * t * my + t * t * target.y;

        // Crisp glowing signal core
        ctx.globalAlpha = isPrimaryFocus ? 0.28 : 0.16;
        ctx.fillStyle = palette.signal;
        ctx.beginPath();
        ctx.arc(px, py, isPrimaryFocus ? 6.5 : 4.5, 0, Math.PI * 2);
        ctx.fill();

        ctx.globalAlpha = isPrimaryFocus ? 1 : 0.8;
        ctx.beginPath();
        ctx.arc(px, py, isPrimaryFocus ? 2.8 : 2.1, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      });

      // 4. Pinpoint beacons + threat rings + labels
      const fontFamily = getComputedStyle(canvas!).fontFamily || "monospace";
      ctx.font = `600 ${width < 520 ? 10 : 11}px ${fontFamily}`;

      for (const meta of NODES) {
        const pos = nodePositions.get(meta.id)!;
        const metric = metrics[meta.id];
        const hasThreat = meta.id !== "US-DC" && metric.cloakedThreats > 0;
        const isSelected = activeId === meta.id;
        const beaconColor = meta.id === "US-DC" ? palette.fg : hasThreat ? palette.fail : palette.signal;

        // Animated pulse ring for active threats or focused node
        if (hasThreat || isSelected) {
          const phase = prefersReduced ? 0.45 : (timeSec * 0.75 + meta.lon * 0.01) % 1;
          const ringR = 5 + phase * (isSelected ? 13 : 10);
          ctx.save();
          ctx.beginPath();
          ctx.arc(pos.x, pos.y, ringR, 0, Math.PI * 2);
          ctx.strokeStyle = isSelected ? palette.signal : beaconColor;
          ctx.globalAlpha = Math.max(0, (1 - phase) * 0.55);
          ctx.lineWidth = 1.25;
          ctx.stroke();
          ctx.restore();
        }

        // Precision outer reticle ring on selected node
        if (isSelected) {
          ctx.save();
          ctx.strokeStyle = palette.signal;
          ctx.lineWidth = 1.25;
          ctx.beginPath();
          ctx.arc(pos.x, pos.y, 7.5, 0, Math.PI * 2);
          ctx.stroke();
          ctx.restore();
        }

        // Core node diamond/dot
        ctx.save();
        ctx.fillStyle = palette.bg;
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, 4.5, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = beaconColor;
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, 3, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        // Non-overlapping node labels with crisp background halo
        ctx.save();
        let ox = 9;
        let oy = -8;
        ctx.textAlign = "left";
        ctx.textBaseline = "bottom";
        if (meta.labelAlign === "top-left") {
          ox = -9;
          oy = -7;
          ctx.textAlign = "right";
          ctx.textBaseline = "bottom";
        } else if (meta.labelAlign === "top-right") {
          ox = 9;
          oy = -9;
          ctx.textAlign = "left";
          ctx.textBaseline = "bottom";
        } else if (meta.labelAlign === "bottom-right") {
          ox = 9;
          oy = 8;
          ctx.textAlign = "left";
          ctx.textBaseline = "top";
        } else if (meta.labelAlign === "bottom-left") {
          ox = -9;
          oy = 8;
          ctx.textAlign = "right";
          ctx.textBaseline = "top";
        }
        ctx.lineJoin = "round";
        ctx.lineWidth = 3.5;
        ctx.strokeStyle = palette.bg;
        ctx.strokeText(meta.label, pos.x + ox, pos.y + oy);
        ctx.fillStyle = isSelected ? palette.fg : palette.mutedFg;
        ctx.fillText(meta.label, pos.x + ox, pos.y + oy);
        ctx.restore();
      }
    }

    function resize() {
      const rect = wrap!.getBoundingClientRect();
      width = Math.max(0, Math.round(rect.width));
      height = Math.max(0, Math.round(rect.height));
      dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas!.width = Math.round(width * dpr);
      canvas!.height = Math.round(height * dpr);
      drawFrame(prefersReduced ? 1.2 : performance.now() / 1000);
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
      drawFrame(prefersReduced ? 1.2 : performance.now() / 1000);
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
  }, [landDots, reduced]);

  // Redraw immediately when selected/hovered node or metrics change under reduced motion
  function pickNearestNode(clientX: number, clientY: number): SignalNodeId | null {
    const wrap = wrapRef.current;
    if (!wrap) return null;
    const rect = wrap.getBoundingClientRect();
    const padX = Math.max(16, Math.round(rect.width * 0.035));
    const padY = Math.max(18, Math.round(rect.height * 0.09));
    const mapW = Math.max(100, rect.width - padX * 2);
    const mapH = Math.max(80, rect.height - padY * 2);
    const x = clientX - rect.left;
    const y = clientY - rect.top;

    let best: SignalNodeId | null = null;
    let bestDist = 28;
    for (const meta of NODES) {
      const { nx, ny } = projectLonLat(meta.lon, meta.lat);
      const px = padX + nx * mapW;
      const py = padY + ny * mapH;
      const d = Math.hypot(x - px, y - py);
      if (d < bestDist) {
        bestDist = d;
        best = meta.id;
      }
    }
    return best;
  }

  const activeMeta = NODES.find((n) => n.id === focusedNode) ?? NODES[1];
  const activeStats = nodeMetrics[focusedNode];

  return (
    <div
      data-testid="signal-map"
      className="min-w-0 overflow-hidden bg-background"
    >
      {/* Top Interactive Node Switcher & Live Arc Status */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3.5">
        <div className="flex min-w-0 items-center gap-2">
          <Radio className="size-4 shrink-0 text-signal" strokeWidth={1.5} aria-hidden="true" />
          <span className="truncate text-[13px] font-semibold text-foreground">
            Geo-Vantage Signal Map
          </span>
          <span className="hidden font-mono text-[11px] text-muted-foreground sm:inline">
            US-DC baseline to 4 residential hubs
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Select vantage hub">
          {NODES.map((node) => {
            const isSelected = focusedNode === node.id;
            const hasThreat = node.id !== "US-DC" && nodeMetrics[node.id].cloakedThreats > 0;
            return (
              <button
                key={node.id}
                type="button"
                data-testid={`signal-node-${node.id}`}
                aria-pressed={selectedNode === node.id}
                onMouseEnter={() => setHoveredNode(node.id)}
                onMouseLeave={() => setHoveredNode(null)}
                onClick={() => setSelectedNode(node.id)}
                className={`inline-flex items-center gap-1.5 border px-2.5 py-1 font-mono text-[11px] transition-colors duration-150 ${
                  isSelected
                    ? "border-signal bg-signal-tint text-signal-text font-medium"
                    : "border-border bg-background text-muted-foreground hover:bg-muted hover:text-foreground"
                }`}
              >
                <span
                  className={`size-1.5 shrink-0 ${
                    node.id === "US-DC"
                      ? "bg-foreground"
                      : hasThreat
                        ? "bg-status-fail"
                        : "bg-signal"
                  }`}
                  aria-hidden="true"
                />
                <span>{node.id}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Dot-Matrix World Canvas */}
      <div
        ref={wrapRef}
        onMouseMove={(e) => setHoveredNode(pickNearestNode(e.clientX, e.clientY))}
        onMouseLeave={() => setHoveredNode(null)}
        onClick={(e) => {
          const hit = pickNearestNode(e.clientX, e.clientY);
          if (hit) setSelectedNode(hit);
        }}
        className="relative h-[220px] w-full cursor-crosshair overflow-hidden bg-background sm:h-[300px] lg:h-[340px]"
      >
        <canvas ref={canvasRef} className="block h-full w-full font-mono" />
      </div>

      {/* Live Selected Node HUD Bar */}
      <div className="grid grid-cols-2 divide-y divide-border border-t border-border bg-muted/20 sm:grid-cols-3 lg:grid-cols-6 lg:divide-x lg:divide-y-0">
        <div className="min-w-0 px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Region</div>
          <div
            data-testid="signal-hud-region"
            className="mt-0.5 truncate font-mono text-[13px] font-semibold text-foreground"
          >
            {activeMeta.id} ({activeMeta.city})
          </div>
        </div>
        <div className="min-w-0 px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Active Miners</div>
          <div className="mt-0.5 font-mono text-[13px] font-semibold text-foreground tabular-nums">
            {activeStats.activeMiners}
          </div>
        </div>
        <div className="min-w-0 px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Median Latency</div>
          <div className="mt-0.5 font-mono text-[13px] font-semibold text-foreground tabular-nums">
            {formatLatencyMs(activeStats.medianLatencyMs)}
          </div>
        </div>
        <div className="min-w-0 px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Cloaked Threats</div>
          <div
            className={`mt-0.5 font-mono text-[13px] font-semibold tabular-nums ${
              activeStats.cloakedThreats > 0 ? "text-status-fail-text" : "text-foreground"
            }`}
          >
            {activeStats.cloakedThreats}
          </div>
        </div>
        <div className="min-w-0 px-4 py-3">
          <div className="text-[11px] text-muted-foreground">Yuma Weight Share</div>
          <div className="mt-0.5 font-mono text-[13px] font-semibold text-signal-text tabular-nums">
            {activeMeta.id === "US-DC" ? "Baseline" : `${activeStats.yumaSharePct.toFixed(1)}%`}
          </div>
        </div>
        <div className="flex min-w-0 items-center justify-start px-4 py-3 sm:justify-end">
          {onFilterRegion && activeMeta.id !== "US-DC" ? (
            <button
              type="button"
              data-testid="signal-filter-feed-btn"
              onClick={() => {
                const next =
                  activeRegionFilter === activeMeta.id ? "All" : (activeMeta.id as VantageRegion);
                onFilterRegion(next);
                document.getElementById("threat-feed")?.scrollIntoView({ behavior: "smooth" });
              }}
              className="inline-flex items-center gap-1.5 border border-border bg-background px-2.5 py-1.5 font-mono text-[11px] font-medium text-foreground transition-colors duration-150 hover:border-signal hover:text-signal-text"
            >
              <Filter className="size-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <span>
                {activeRegionFilter === activeMeta.id
                  ? "Show All Feed"
                  : `Filter ${activeMeta.id}`}
              </span>
            </button>
          ) : (
            <span className="font-mono text-[11px] text-muted-foreground">{activeMeta.role}</span>
          )}
        </div>
      </div>
    </div>
  );
}
