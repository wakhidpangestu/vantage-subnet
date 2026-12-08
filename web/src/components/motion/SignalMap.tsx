"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { SfFilterIcon, SfRadioIcon } from "@/components/AppleIcons";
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

const NODES: SignalNodeMeta[] = [
  {
    id: "US-DC",
    label: "US-DC",
    city: "Washington, DC",
    role: "Validator Baseline",
    lon: -77.04,
    lat: 38.90,
    labelAlign: "top-left",
  },
  {
    id: "US-EAST",
    label: "US-EAST",
    city: "Ashburn, VA",
    role: "Corridor Quorum",
    lon: -77.49,
    lat: 39.04,
    labelAlign: "bottom-left",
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
    labelAlign: "bottom-left",
  },
  {
    id: "APAC-VN",
    label: "APAC-VN",
    city: "Ho Chi Minh City",
    role: "Residential Quorum",
    lon: 106.63,
    lat: 10.82,
    labelAlign: "top-right",
  },
  {
    id: "EU-DE",
    label: "EU-DE",
    city: "Frankfurt",
    role: "Quorum Node",
    lon: 8.68,
    lat: 50.11,
    labelAlign: "bottom-right",
  },
  {
    id: "EU-GB",
    label: "EU-GB",
    city: "London",
    role: "Quorum Node",
    lon: -0.13,
    lat: 51.51,
    labelAlign: "top-left",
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
];

// Simplified continent polygons [lon, lat] for crisp spherical dot-matrix cartography.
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

const DEG2RAD = Math.PI / 180;

interface Vec3 {
  x: number;
  y: number;
  z: number;
}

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

function lonLatToVec3(lonDeg: number, latDeg: number): Vec3 {
  const lat = latDeg * DEG2RAD;
  const lon = lonDeg * DEG2RAD;
  const cosLat = Math.cos(lat);
  return {
    x: cosLat * Math.sin(lon),
    y: Math.sin(lat),
    z: cosLat * Math.cos(lon),
  };
}

const GRATICULE_PARALLELS: Vec3[][] = [-30, 0, 30, 60].map((latDeg) => {
  const pts: Vec3[] = [];
  for (let lonDeg = -180; lonDeg <= 180; lonDeg += 6) {
    pts.push(lonLatToVec3(lonDeg, latDeg));
  }
  return pts;
});

const GRATICULE_MERIDIANS: Vec3[][] = (() => {
  const lines: Vec3[][] = [];
  for (let lonDeg = -150; lonDeg <= 180; lonDeg += 30) {
    const pts: Vec3[] = [];
    for (let latDeg = -84; latDeg <= 84; latDeg += 6) {
      pts.push(lonLatToVec3(lonDeg, latDeg));
    }
    lines.push(pts);
  }
  return lines;
})();

function slerpVec3(a: Vec3, b: Vec3, t: number): Vec3 {
  const dot = Math.max(-1, Math.min(1, a.x * b.x + a.y * b.y + a.z * b.z));
  const omega = Math.acos(dot);
  if (omega < 1e-4) {
    const x = a.x + (b.x - a.x) * t;
    const y = a.y + (b.y - a.y) * t;
    const z = a.z + (b.z - a.z) * t;
    const len = Math.hypot(x, y, z) || 1;
    return { x: x / len, y: y / len, z: z / len };
  }
  const sinOmega = Math.sin(omega);
  const wA = Math.sin((1 - t) * omega) / sinOmega;
  const wB = Math.sin(t * omega) / sinOmega;
  return {
    x: wA * a.x + wB * b.x,
    y: wA * a.y + wB * b.y,
    z: wA * a.z + wB * b.z,
  };
}

function rotateAndProject(
  v: Vec3,
  radius: number,
  cx: number,
  cy: number,
  rotLonRad: number,
  rotLatRad: number,
): { x: number; y: number; z: number } {
  // 1. Rotate around Y by -rotLonRad
  const cosLon = Math.cos(rotLonRad);
  const sinLon = Math.sin(rotLonRad);
  const x1 = v.x * cosLon - v.z * sinLon;
  const z1 = v.x * sinLon + v.z * cosLon;
  const y1 = v.y;

  // 2. Rotate around X by rotLatRad
  const cosLat = Math.cos(rotLatRad);
  const sinLat = Math.sin(rotLatRad);
  const y2 = y1 * cosLat - z1 * sinLat;
  const z2 = y1 * sinLat + z1 * cosLat;

  return {
    x: cx + x1 * radius,
    y: cy - y2 * radius,
    z: z2,
  };
}

function normalizeDeg(deg: number): number {
  let d = deg % 360;
  if (d > 180) d -= 360;
  if (d < -180) d += 360;
  return d;
}

function shortestAngleDiff(fromDeg: number, toDeg: number): number {
  return normalizeDeg(toDeg - fromDeg);
}

function clamp(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

function focusCoordsForNode(meta: SignalNodeMeta): { lon: number; lat: number } {
  return {
    lon: meta.lon,
    lat: clamp(meta.lat * 0.6, -24, 34),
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
  const [isDragging, setIsDragging] = useState(false);

  const focusedNode = hoveredNode ?? selectedNode;

  // Precompute evenly distributed 3D spherical unit vectors for world landmasses
  const landDotVectors = useMemo(() => {
    const vectors: Vec3[] = [];
    const latStep = 3.4;
    for (let lat = -54; lat <= 74; lat += latStep) {
      const cosLat = Math.max(0.28, Math.cos(lat * DEG2RAD));
      const lonStep = 3.4 / cosLat;
      for (let lon = -180; lon < 180; lon += lonStep) {
        if (LAND_POLYGONS.some((poly) => pointInPolygon(lon, lat, poly))) {
          vectors.push(lonLatToVec3(lon, lat));
        }
      }
    }
    return vectors;
  }, []);

  // Precompute 3D unit vectors for the 8 canonical vantage hubs
  const nodeVectors = useMemo(() => {
    const map = new Map<SignalNodeId, { vec: Vec3; meta: SignalNodeMeta }>();
    for (const meta of NODES) {
      map.set(meta.id, { vec: lonLatToVec3(meta.lon, meta.lat), meta });
    }
    return map;
  }, []);

  // Compute live stats per node from telemetry & feed props
  const nodeMetrics = useMemo(() => {
    const miners = telemetry?.miners ?? [];
    const regions = telemetry?.regions ?? [];
    const feedItems = feed?.items ?? [];
    const totalYuma = miners.reduce(
      (sum, m) => sum + (Number.isFinite(m.yumaWeight) ? m.yumaWeight : 0),
      0,
    );

    const map: Record<
      SignalNodeId,
      {
        activeMiners: number;
        medianLatencyMs: number | null;
        cloakedThreats: number;
        yumaSharePct: number;
      }
    > = {
      "US-DC": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "US-EAST": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "APAC-ID": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "APAC-SG": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "APAC-VN": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "EU-DE": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "EU-GB": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
      "LATAM-BR": { activeMiners: 0, medianLatencyMs: null, cloakedThreats: 0, yumaSharePct: 0 },
    };

    for (const reg of [
      "US-DC",
      "APAC-ID",
      "APAC-SG",
      "APAC-VN",
      "EU-DE",
      "EU-GB",
      "US-EAST",
      "LATAM-BR",
    ] as SignalNodeId[]) {
      const regMiners = miners.filter((m) => m.region === reg);
      const regStat = regions.find((r) => r.region === reg);
      const regFeedCount =
        feed && !feed.isOfflineFallback
          ? feedItems.filter((item) => item.targetRegion === reg).length
          : 0;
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

  // Camera & interaction state kept in ref for 60fps rAF loop
  const initialFocus = focusCoordsForNode(NODES[1]);
  const cameraRef = useRef({
    lon: initialFocus.lon,
    lat: initialFocus.lat,
    targetLon: initialFocus.lon as number | null,
    targetLat: initialFocus.lat as number | null,
    velLon: 0,
    velLat: 0,
    dragging: false,
    dragMoved: false,
    lastX: 0,
    lastY: 0,
    lastDragTime: 0,
  });

  // Store last projected 2D node positions for accurate spherical hit-testing
  const projectedNodesRef = useRef<
    Map<SignalNodeId, { x: number; y: number; z: number; meta: SignalNodeMeta }>
  >(new Map());

  const stateRef = useRef({
    focusedNode,
    selectedNode,
    hoveredNode,
    nodeMetrics,
  });
  stateRef.current = { focusedNode, selectedNode, hoveredNode, nodeMetrics };

  // Trigger smooth focus rotation when selectedNode changes
  useEffect(() => {
    const meta = NODES.find((n) => n.id === selectedNode);
    if (!meta) return;
    const focus = focusCoordsForNode(meta);
    cameraRef.current.targetLon = focus.lon;
    cameraRef.current.targetLat = focus.lat;
    cameraRef.current.velLon = 0;
    cameraRef.current.velLat = 0;
  }, [selectedNode]);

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
    let lastNow = performance.now();

    function readColors() {
      return {
        isDark: true,
        bg: "#0b0b0d",
        fg: "#e6e6e8",
        mutedFg: "#9b9ba1",
        border: "rgba(255,255,255,0.08)",
        signal: "#4ade80",
        fail: "#f87171",
        frontDot: "#7d7d84",
        backDot: "#232327",
        graticule: "rgba(255,255,255,0.05)",
        rim: "rgba(255,255,255,0.22)",
        sphereFill: "rgba(30,30,33,0.65)",
      };
    }

    let palette = readColors();
    let cachedFontFamily = getComputedStyle(canvas).fontFamily || "monospace";

    function refreshComputedStyles() {
      palette = readColors();
      cachedFontFamily = getComputedStyle(canvas!).fontFamily || "monospace";
    }

    function stepCamera(dtSec: number, nowMs: number) {
      const cam = cameraRef.current;
      if (prefersReduced) {
        if (cam.targetLon !== null && cam.targetLat !== null) {
          cam.lon = cam.targetLon;
          cam.lat = cam.targetLat;
          cam.targetLon = null;
          cam.targetLat = null;
        }
        return;
      }

      if (cam.dragging) return;

      if (cam.targetLon !== null && cam.targetLat !== null) {
        const dLon = shortestAngleDiff(cam.lon, cam.targetLon);
        const dLat = cam.targetLat - cam.lat;
        const ease = Math.min(1, dtSec * 5.2);
        cam.lon = normalizeDeg(cam.lon + dLon * ease);
        cam.lat = clamp(cam.lat + dLat * ease, -42, 45);
        if (Math.abs(dLon) < 0.12 && Math.abs(dLat) < 0.12) {
          cam.lon = cam.targetLon;
          cam.lat = cam.targetLat;
          cam.targetLon = null;
          cam.targetLat = null;
        }
        return;
      }

      // Apply inertia from recent drag
      if (Math.abs(cam.velLon) > 0.01 || Math.abs(cam.velLat) > 0.01) {
        cam.lon = normalizeDeg(cam.lon + cam.velLon * dtSec * 60);
        cam.lat = clamp(cam.lat + cam.velLat * dtSec * 60, -45, 45);
        const damp = Math.pow(0.92, dtSec * 60);
        cam.velLon *= damp;
        cam.velLat *= damp;
        return;
      }

      // Gentle idle auto-rotation when not hovering a hub
      if (!stateRef.current.hoveredNode && nowMs - cam.lastDragTime > 2200) {
        cam.lon = normalizeDeg(cam.lon + dtSec * 4.5);
      }
    }

    function drawFrame(timeSec: number) {
      if (!ctx || width === 0 || height === 0) return;
      const { focusedNode: activeId, nodeMetrics: metrics } = stateRef.current;
      const cam = cameraRef.current;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = height * 0.52;
      const pad = width < 520 ? 32 : 44;
      const R = Math.max(66, Math.min(width * 0.39, height * 0.5 - pad));

      const rotLonRad = cam.lon * DEG2RAD;
      const rotLatRad = cam.lat * DEG2RAD;

      // 1. Subtle architectural background crosshair & sphere disk
      ctx.save();
      ctx.strokeStyle = palette.graticule;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, Math.round(cy) + 0.5);
      ctx.lineTo(width, Math.round(cy) + 0.5);
      ctx.moveTo(Math.round(cx) + 0.5, 0);
      ctx.lineTo(Math.round(cx) + 0.5, height);
      ctx.stroke();

      const sphereGrad = ctx.createRadialGradient(
        cx - R * 0.25,
        cy - R * 0.25,
        R * 0.1,
        cx,
        cy,
        R,
      );
      sphereGrad.addColorStop(0, palette.sphereFill);
      sphereGrad.addColorStop(1, palette.bg);

      ctx.fillStyle = sphereGrad;
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      // 2. Subtle front-hemisphere spherical graticule (parallels & meridians)
      ctx.save();
      ctx.strokeStyle = palette.graticule;
      ctx.lineWidth = 1;

      for (const line of GRATICULE_PARALLELS) {
        ctx.beginPath();
        let drawing = false;
        for (const vec of line) {
          const p = rotateAndProject(vec, R, cx, cy, rotLonRad, rotLatRad);
          if (p.z > 0) {
            if (!drawing) {
              ctx.moveTo(p.x, p.y);
              drawing = true;
            } else {
              ctx.lineTo(p.x, p.y);
            }
          } else {
            drawing = false;
          }
        }
        ctx.stroke();
      }

      for (const line of GRATICULE_MERIDIANS) {
        ctx.beginPath();
        let drawing = false;
        for (const vec of line) {
          const p = rotateAndProject(vec, R, cx, cy, rotLonRad, rotLatRad);
          if (p.z > 0) {
            if (!drawing) {
              ctx.moveTo(p.x, p.y);
              drawing = true;
            } else {
              ctx.lineTo(p.x, p.y);
            }
          } else {
            drawing = false;
          }
        }
        ctx.stroke();
      }
      ctx.restore();

      // 3. Back-hemisphere dimmed landmass dots (volumetric 3D depth)
      const baseDotR = width < 520 ? 1.15 : 1.45;
      ctx.save();
      ctx.fillStyle = palette.backDot;
      for (const vec of landDotVectors) {
        const p = rotateAndProject(vec, R, cx, cy, rotLonRad, rotLatRad);
        if (p.z < 0) {
          ctx.globalAlpha = 0.08 + 0.14 * (1 + p.z);
          ctx.beginPath();
          ctx.arc(p.x, p.y, baseDotR * 0.78, 0, Math.PI * 2);
          ctx.fill();
        }
      }
      ctx.restore();

      // 4. Front-hemisphere crisp landmass dots with Lambertian depth fade
      ctx.save();
      ctx.fillStyle = palette.frontDot;
      for (const vec of landDotVectors) {
        const p = rotateAndProject(vec, R, cx, cy, rotLonRad, rotLatRad);
        if (p.z >= 0) {
          ctx.globalAlpha = 0.28 + 0.72 * p.z;
          ctx.beginPath();
          ctx.arc(p.x, p.y, baseDotR * (0.78 + 0.34 * p.z), 0, Math.PI * 2);
          ctx.fill();
        }
      }
      ctx.restore();

      // 5. Atmospheric rim stroke
      ctx.save();
      ctx.strokeStyle = palette.rim;
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = palette.border;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(cx, cy, R + 6, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      // 6. Project 8 hub nodes onto 3D sphere
      const projectedMap = new Map<
        SignalNodeId,
        { x: number; y: number; z: number; meta: SignalNodeMeta; vec: Vec3 }
      >();
      for (const meta of NODES) {
        const entry = nodeVectors.get(meta.id)!;
        const p = rotateAndProject(entry.vec, R, cx, cy, rotLonRad, rotLatRad);
        projectedMap.set(meta.id, { ...p, meta, vec: entry.vec });
      }
      projectedNodesRef.current = projectedMap;

      const originEntry = projectedMap.get("US-DC")!;

      // 7. Elevated 3D Great-Circle Parabolic Signal Arcs from US-DC to 7 regional hubs
      const regionalIds: VantageRegion[] = [
        "APAC-ID",
        "APAC-SG",
        "APAC-VN",
        "EU-DE",
        "EU-GB",
        "US-EAST",
        "LATAM-BR",
      ];
      const ARC_STEPS = 38;

      regionalIds.forEach((regId, idx) => {
        const targetEntry = projectedMap.get(regId)!;
        const isPrimaryFocus = activeId === regId;
        const isFocused = isPrimaryFocus || activeId === "US-DC";

        const dot = Math.max(-1, Math.min(1, originEntry.vec.x * targetEntry.vec.x + originEntry.vec.y * targetEntry.vec.y + originEntry.vec.z * targetEntry.vec.z));
        const omega = Math.acos(dot);
        const peakLift = 0.11 + (omega / Math.PI) * 0.11;

        const pts: { x: number; y: number; z: number }[] = [];
        for (let i = 0; i <= ARC_STEPS; i += 1) {
          const u = i / ARC_STEPS;
          const v = slerpVec3(originEntry.vec, targetEntry.vec, u);
          const alt = 1 + peakLift * Math.sin(Math.PI * u);
          const p = rotateAndProject(v, R * alt, cx, cy, rotLonRad, rotLatRad);
          pts.push(p);
        }

        // Draw arc segments with front/back hemisphere depth fade
        ctx.save();
        ctx.strokeStyle = palette.signal;
        ctx.lineCap = "round";
        for (let i = 0; i < ARC_STEPS; i += 1) {
          const a = pts[i];
          const b = pts[i + 1];
          const midZ = (a.z + b.z) * 0.5;
          if (midZ < -0.18) continue;
          const zFade = midZ >= 0 ? 1 : Math.max(0.15, (midZ + 0.18) / 0.18);
          const baseAlpha = isPrimaryFocus ? 0.92 : isFocused ? 0.45 : 0.26;
          ctx.globalAlpha = baseAlpha * zFade;
          ctx.lineWidth = isPrimaryFocus ? 2 : 1.2;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }

        // Traveling luminous data packet along great-circle arc
        const t = prefersReduced ? 0.55 : (timeSec * 0.34 + idx * 0.23) % 1;
        const packetVec = slerpVec3(originEntry.vec, targetEntry.vec, t);
        const packetAlt = 1 + peakLift * Math.sin(Math.PI * t);
        const pkt = rotateAndProject(packetVec, R * packetAlt, cx, cy, rotLonRad, rotLatRad);

        if (pkt.z > -0.12) {
          const pktFade = pkt.z >= 0 ? 1 : Math.max(0.2, (pkt.z + 0.12) / 0.12);
          ctx.fillStyle = palette.signal;
          ctx.globalAlpha = (isPrimaryFocus ? 0.32 : 0.18) * pktFade;
          ctx.beginPath();
          ctx.arc(pkt.x, pkt.y, isPrimaryFocus ? 7 : 4.8, 0, Math.PI * 2);
          ctx.fill();

          ctx.globalAlpha = (isPrimaryFocus ? 1 : 0.85) * pktFade;
          ctx.beginPath();
          ctx.arc(pkt.x, pkt.y, isPrimaryFocus ? 3 : 2.1, 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.restore();
      });

      // 8. Pinpoint beacons, threat pulse rings, and crisp labels (back-to-front sorted)
      ctx.font = `600 11px ${cachedFontFamily}`;

      const sortedNodes = Array.from(projectedMap.values()).sort((a, b) => a.z - b.z);
      for (const pos of sortedNodes) {
        const { meta } = pos;
        const isFront = pos.z > -0.08;
        const metric = metrics[meta.id];
        const hasThreat = meta.id !== "US-DC" && metric.cloakedThreats > 0;
        const isSelected = activeId === meta.id;
        const beaconColor =
          meta.id === "US-DC" ? palette.fg : hasThreat ? palette.fail : palette.signal;

        if (!isFront) {
          // Dimmed far-side beacon marker without label clutter
          ctx.save();
          ctx.globalAlpha = 0.2;
          ctx.fillStyle = beaconColor;
          ctx.beginPath();
          ctx.arc(pos.x, pos.y, 2.2, 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();
          continue;
        }

        const horizonFade = pos.z >= 0.08 ? 1 : Math.max(0.45, (pos.z + 0.08) / 0.16);

        // Pulsing ring for active threats or focused hub
        if (hasThreat || isSelected) {
          const phase = prefersReduced ? 0.45 : (timeSec * 0.78 + meta.lon * 0.01) % 1;
          const ringR = 5 + phase * (isSelected ? 14 : 10);
          ctx.save();
          ctx.beginPath();
          ctx.arc(pos.x, pos.y, ringR, 0, Math.PI * 2);
          ctx.strokeStyle = isSelected ? palette.signal : beaconColor;
          ctx.globalAlpha = Math.max(0, (1 - phase) * 0.62 * horizonFade);
          ctx.lineWidth = 1.3;
          ctx.stroke();
          ctx.restore();
        }

        // Precision outer reticle ring on selected hub
        if (isSelected) {
          ctx.save();
          ctx.strokeStyle = palette.signal;
          ctx.globalAlpha = horizonFade;
          ctx.lineWidth = 1.3;
          ctx.beginPath();
          ctx.arc(pos.x, pos.y, 7.8, 0, Math.PI * 2);
          ctx.stroke();
          ctx.restore();
        }

        // Core node dot
        ctx.save();
        ctx.globalAlpha = horizonFade;
        ctx.fillStyle = palette.bg;
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, 4.8, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = beaconColor;
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, 3.2, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        // Non-overlapping node label with background halo
        ctx.save();
        ctx.globalAlpha = horizonFade;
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
      refreshComputedStyles();
      drawFrame(prefersReduced ? 1.2 : performance.now() / 1000);
    }

    function frame(now: number) {
      raf = 0;
      if (!visible || document.hidden) return;
      const dtSec = Math.min(0.05, Math.max(0.001, (now - lastNow) / 1000));
      lastNow = now;
      stepCamera(dtSec, now);
      drawFrame(now / 1000);
      raf = requestAnimationFrame(frame);
    }

    function start() {
      if (prefersReduced || raf || !visible || document.hidden) return;
      lastNow = performance.now();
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
  }, [landDotVectors, nodeVectors, reduced]);

  function pickNearestNode(clientX: number, clientY: number): SignalNodeId | null {
    const wrap = wrapRef.current;
    if (!wrap) return null;
    const rect = wrap.getBoundingClientRect();
    const x = clientX - rect.left;
    const y = clientY - rect.top;

    let best: SignalNodeId | null = null;
    let bestDist = 30;
    for (const entry of projectedNodesRef.current.values()) {
      if (entry.z < -0.05) continue;
      const d = Math.hypot(x - entry.x, y - entry.y);
      if (d < bestDist) {
        bestDist = d;
        best = entry.meta.id;
      }
    }
    return best;
  }

  function handlePointerDown(e: React.PointerEvent<HTMLDivElement>) {
    const cam = cameraRef.current;
    cam.dragging = true;
    cam.dragMoved = false;
    cam.lastX = e.clientX;
    cam.lastY = e.clientY;
    cam.targetLon = null;
    cam.targetLat = null;
    cam.velLon = 0;
    cam.velLat = 0;
    setIsDragging(true);
    e.currentTarget.setPointerCapture(e.pointerId);
  }

  function handlePointerMove(e: React.PointerEvent<HTMLDivElement>) {
    const cam = cameraRef.current;
    if (cam.dragging) {
      const dx = e.clientX - cam.lastX;
      const dy = e.clientY - cam.lastY;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) {
        cam.dragMoved = true;
      }
      cam.lastX = e.clientX;
      cam.lastY = e.clientY;
      const dLon = -dx * 0.35;
      const dLat = dy * 0.32;
      cam.lon = normalizeDeg(cam.lon + dLon);
      cam.lat = clamp(cam.lat + dLat, -45, 45);
      cam.velLon = dLon * 0.65;
      cam.velLat = dLat * 0.65;
      cam.lastDragTime = performance.now();
      return;
    }
    setHoveredNode(pickNearestNode(e.clientX, e.clientY));
  }

  function handlePointerUp(e: React.PointerEvent<HTMLDivElement>) {
    const cam = cameraRef.current;
    if (!cam.dragging) return;
    cam.dragging = false;
    cam.lastDragTime = performance.now();
    setIsDragging(false);
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    if (!cam.dragMoved) {
      const hit = pickNearestNode(e.clientX, e.clientY);
      if (hit) setSelectedNode(hit);
    }
  }

  const activeMeta = NODES.find((n) => n.id === focusedNode) ?? NODES[1];
  const activeStats = nodeMetrics[focusedNode];

  return (
    <div
      data-testid="signal-map"
      className="min-w-0 overflow-hidden bg-[#0b0b0d]"
    >
      {/* Top Interactive Node Switcher & Live Arc Status */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-white/[.07] bg-[#131315] px-4 py-3 sm:gap-3 sm:px-5 sm:py-3.5">
        <div className="flex min-w-0 items-center gap-2">
          <SfRadioIcon className="size-4 shrink-0 text-green" aria-hidden="true" />
          <span className="truncate text-[13px] font-medium text-fg">
            Geo-Vantage 3D Signal Globe
          </span>
          <span className="hidden font-mono text-[11px] text-dim sm:inline">
            US-DC baseline across 8 canonical regions
          </span>
        </div>

        <div
          className="-mx-1 flex w-full items-center gap-1.5 overflow-x-auto px-1 pb-0.5 sm:mx-0 sm:w-auto sm:flex-wrap sm:overflow-visible sm:px-0 sm:pb-0"
          role="group"
          aria-label="Select vantage hub"
        >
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
                className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-3 py-1 font-mono text-[11px] transition-colors ${
                  isSelected
                    ? "border-transparent bg-primary font-medium text-primary-fg"
                    : "border-white/[.08] bg-inset text-muted hover:text-fg"
                }`}
              >
                <span
                  className={`size-1.5 rounded-full shrink-0 ${
                    node.id === "US-DC"
                      ? isSelected
                        ? "bg-primary-fg"
                        : "bg-fg"
                      : hasThreat
                        ? "bg-red"
                        : "bg-green"
                  }`}
                  aria-hidden="true"
                />
                <span>{node.id}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Interactive 3D Dotted Globe Canvas */}
      <div
        ref={wrapRef}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerUp}
        onPointerLeave={() => {
          setHoveredNode(null);
          if (cameraRef.current.dragging) {
            cameraRef.current.dragging = false;
            setIsDragging(false);
          }
        }}
        className={`relative h-[290px] w-full touch-none select-none overflow-hidden bg-[#0b0b0d] sm:h-[360px] lg:h-[400px] ${
          isDragging ? "cursor-grabbing" : hoveredNode ? "cursor-pointer" : "cursor-grab"
        }`}
      >
        <div className="pointer-events-none absolute top-3 left-4 z-10 rounded-full border border-white/[.08] bg-[#141416]/90 px-3 py-1 font-mono text-[11px] text-dim">
          Drag to orbit · Click hub to focus
        </div>
        <canvas ref={canvasRef} className="block h-full w-full font-mono" />
      </div>

      {/* Live Selected Node HUD Bar */}
      <div className="grid grid-cols-2 gap-px border-t border-white/[.07] bg-white/[.07] sm:grid-cols-3 lg:grid-cols-6">
        <div className="min-w-0 bg-[#131315] px-3.5 py-2.5 sm:px-4 sm:py-3">
          <div className="text-[11px] text-dim">Region</div>
          <div
            data-testid="signal-hud-region"
            className="mt-0.5 truncate font-mono text-[12.5px] font-medium text-fg sm:text-[13px]"
          >
            {activeMeta.id} ({activeMeta.city})
          </div>
        </div>
        <div className="min-w-0 bg-[#131315] px-3.5 py-2.5 sm:px-4 sm:py-3">
          <div className="text-[11px] text-dim">Active Miners</div>
          <div className="mt-0.5 font-mono text-[12.5px] font-medium text-fg tabular-nums sm:text-[13px]">
            {activeStats.activeMiners}
          </div>
        </div>
        <div className="min-w-0 bg-[#131315] px-3.5 py-2.5 sm:px-4 sm:py-3">
          <div className="text-[11px] text-dim">Median Latency</div>
          <div className="mt-0.5 font-mono text-[12.5px] font-medium text-fg tabular-nums sm:text-[13px]">
            {formatLatencyMs(activeStats.medianLatencyMs)}
          </div>
        </div>
        <div className="min-w-0 bg-[#131315] px-3.5 py-2.5 sm:px-4 sm:py-3">
          <div className="text-[11px] text-dim">Cloaked Threats</div>
          <div
            className={`mt-0.5 font-mono text-[12.5px] font-medium tabular-nums sm:text-[13px] ${
              activeStats.cloakedThreats > 0 ? "text-red" : "text-fg"
            }`}
          >
            {activeStats.cloakedThreats}
          </div>
        </div>
        <div className="min-w-0 bg-[#131315] px-3.5 py-2.5 sm:px-4 sm:py-3">
          <div className="text-[11px] text-dim">Yuma Weight Share</div>
          <div className="mt-0.5 font-mono text-[12.5px] font-medium text-green tabular-nums sm:text-[13px]">
            {activeMeta.id === "US-DC" ? "Baseline" : `${activeStats.yumaSharePct.toFixed(1)}%`}
          </div>
        </div>
        <div className="flex min-w-0 items-center justify-start bg-[#131315] px-3.5 py-2.5 sm:justify-end sm:px-4 sm:py-3">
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
              className="hdr-pill sm max-w-full font-mono text-[11px]"
            >
              <SfFilterIcon className="size-3 shrink-0 text-dim" aria-hidden="true" />
              <span className="truncate">
                {activeRegionFilter === activeMeta.id
                  ? "Show All Feed"
                  : `Filter ${activeMeta.id}`}
              </span>
            </button>
          ) : (
            <span className="truncate font-mono text-[11px] text-dim">{activeMeta.role}</span>
          )}
        </div>
      </div>
    </div>
  );
}
