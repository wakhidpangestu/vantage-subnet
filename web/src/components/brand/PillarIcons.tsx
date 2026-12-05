"use client";

import React from "react";
import { motion, useReducedMotion } from "framer-motion";

interface EmblemProps {
  className?: string;
}

/**
 * Apple SF-Symbols inspired precision geometric emblem for Geo-Vantage Detection:
 * concentric aperture rings + dual-vantage crosshair arcs + Electric Cobalt center lock.
 */
export function GeoVantageEmblem({ className = "" }: EmblemProps) {
  const reduced = Boolean(useReducedMotion());

  return (
    <motion.svg
      width="76"
      height="76"
      viewBox="0 0 76 76"
      fill="none"
      aria-hidden="true"
      className={`text-foreground ${className}`.trim()}
      initial={reduced ? false : { scale: 0.96 }}
      whileInView={{ scale: 1 }}
      whileHover={reduced ? undefined : { scale: 1.03 }}
      viewport={{ once: true, amount: "some" }}
      transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
    >
      {/* Hairline architectural reference frame */}
      <rect
        x="6"
        y="6"
        width="64"
        height="64"
        rx="12"
        stroke="currentColor"
        strokeOpacity="0.12"
        strokeWidth="1"
      />
      <line x1="38" y1="10" x2="38" y2="20" stroke="currentColor" strokeOpacity="0.28" strokeWidth="1.5" strokeLinecap="round" />
      <line x1="38" y1="56" x2="38" y2="66" stroke="currentColor" strokeOpacity="0.28" strokeWidth="1.5" strokeLinecap="round" />
      <line x1="10" y1="38" x2="20" y2="38" stroke="currentColor" strokeOpacity="0.28" strokeWidth="1.5" strokeLinecap="round" />
      <line x1="56" y1="38" x2="66" y2="38" stroke="currentColor" strokeOpacity="0.28" strokeWidth="1.5" strokeLinecap="round" />

      {/* Outer concentric orbital ring */}
      <circle
        cx="38"
        cy="38"
        r="22"
        stroke="currentColor"
        strokeOpacity="0.32"
        strokeWidth="1.5"
        strokeDasharray="3 3"
      />

      {/* Dual-vantage opposing aperture arcs */}
      <path
        d="M 22.5 29 A 18 18 0 0 1 47 22.5"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <path
        d="M 53.5 47 A 18 18 0 0 1 29 53.5"
        stroke="var(--signal)"
        strokeWidth="1.6"
        strokeLinecap="round"
      />

      {/* Inner reticle ring + cobalt focal lock */}
      <circle
        cx="38"
        cy="38"
        r="10.5"
        stroke="currentColor"
        strokeOpacity="0.72"
        strokeWidth="1.5"
      />
      <circle cx="38" cy="38" r="3.8" fill="var(--signal)" />
      <circle cx="38" cy="38" r="6.5" stroke="var(--signal)" strokeOpacity="0.3" strokeWidth="1" />
    </motion.svg>
  );
}

/**
 * Apple SF-Symbols inspired precision geometric emblem for Anti-Sybil Consensus:
 * balanced hexagonal node lattice with verified cobalt consensus center + damped outlier nodes.
 */
export function AntiSybilEmblem({ className = "" }: EmblemProps) {
  const reduced = Boolean(useReducedMotion());

  const outerNodes = [
    { cx: 38, cy: 15, verified: true },
    { cx: 58, cy: 26.5, verified: true },
    { cx: 58, cy: 49.5, verified: false },
    { cx: 38, cy: 61, verified: true },
    { cx: 18, cy: 49.5, verified: true },
    { cx: 18, cy: 26.5, verified: false },
  ];

  return (
    <motion.svg
      width="76"
      height="76"
      viewBox="0 0 76 76"
      fill="none"
      aria-hidden="true"
      className={`text-foreground ${className}`.trim()}
      initial={reduced ? false : { scale: 0.96 }}
      whileInView={{ scale: 1 }}
      whileHover={reduced ? undefined : { scale: 1.03 }}
      viewport={{ once: true, amount: "some" }}
      transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
    >
      {/* Subtle orbital consensus guide */}
      <circle
        cx="38"
        cy="38"
        r="23"
        stroke="currentColor"
        strokeOpacity="0.1"
        strokeWidth="1"
      />

      {/* Hexagonal lattice perimeter */}
      <polygon
        points="38,15 58,26.5 58,49.5 38,61 18,49.5 18,26.5"
        stroke="currentColor"
        strokeOpacity="0.28"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />

      {/* Spokes to verified nodes vs dashed spokes to damped outliers */}
      {outerNodes.map((node, idx) => (
        <line
          key={idx}
          x1="38"
          y1="38"
          x2={node.cx}
          y2={node.cy}
          stroke={node.verified ? "currentColor" : "currentColor"}
          strokeOpacity={node.verified ? 0.52 : 0.2}
          strokeDasharray={node.verified ? undefined : "2.5 2.5"}
          strokeWidth="1.5"
          strokeLinecap="round"
        />
      ))}

      {/* Outer perimeter nodes */}
      {outerNodes.map((node, idx) => (
        <circle
          key={idx}
          cx={node.cx}
          cy={node.cy}
          r={node.verified ? 3.5 : 2.8}
          fill="var(--background)"
          stroke={node.verified ? "currentColor" : "var(--muted-foreground)"}
          strokeOpacity={node.verified ? 0.9 : 0.45}
          strokeWidth="1.5"
        />
      ))}

      {/* Verified Cobalt consensus center */}
      <circle
        cx="38"
        cy="38"
        r="8.5"
        fill="var(--background)"
        stroke="var(--signal)"
        strokeWidth="1.6"
      />
      <circle cx="38" cy="38" r="3.6" fill="var(--signal)" />
    </motion.svg>
  );
}

/**
 * Apple SF-Symbols inspired precision geometric emblem for Pre-Click Protection:
 * sculptural security shield silhouette with intercepted pulse wave & cobalt verification core.
 */
export function PreClickEmblem({ className = "" }: EmblemProps) {
  const reduced = Boolean(useReducedMotion());

  return (
    <motion.svg
      width="76"
      height="76"
      viewBox="0 0 76 76"
      fill="none"
      aria-hidden="true"
      className={`text-foreground ${className}`.trim()}
      initial={reduced ? false : { scale: 0.96 }}
      whileInView={{ scale: 1 }}
      whileHover={reduced ? undefined : { scale: 1.03 }}
      viewport={{ once: true, amount: "some" }}
      transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
    >
      {/* Hairline horizontal radar scan guide */}
      <line
        x1="10"
        y1="38"
        x2="66"
        y2="38"
        stroke="currentColor"
        strokeOpacity="0.12"
        strokeWidth="1"
        strokeDasharray="2 3"
      />

      {/* Intercepted incoming pulse arcs */}
      <path
        d="M 14 27 A 28 28 0 0 0 14 49"
        stroke="var(--signal)"
        strokeOpacity="0.45"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <path
        d="M 62 27 A 28 28 0 0 1 62 49"
        stroke="currentColor"
        strokeOpacity="0.22"
        strokeWidth="1.5"
        strokeLinecap="round"
      />

      {/* Sculptural Apple-grade shield silhouette */}
      <path
        d="M 38 14 L 56 21.5 V 37.5 C 56 49.5 48.2 57.8 38 62 C 27.8 57.8 20 49.5 20 37.5 V 21.5 L 38 14 Z"
        fill="var(--background)"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />

      {/* Inner hairline shield inset */}
      <path
        d="M 38 19 L 51 24.5 V 37.2 C 51 46.5 45.2 53 38 56.5 C 30.8 53 25 46.5 25 37.2 V 24.5 L 38 19 Z"
        stroke="currentColor"
        strokeOpacity="0.16"
        strokeWidth="1"
        strokeLinejoin="round"
      />

      {/* Cobalt verification check core */}
      <circle cx="38" cy="37" r="9" fill="var(--signal-tint)" stroke="var(--signal)" strokeWidth="1.5" />
      <path
        d="M 34 37 L 36.8 39.8 L 42.5 34.2"
        stroke="var(--signal)"
        strokeWidth="1.75"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </motion.svg>
  );
}
