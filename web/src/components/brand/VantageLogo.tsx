import React from "react";

interface VantageMarkProps {
  size?: number;
  className?: string;
}

/**
 * Isometric Hex-Prism Vantage Aperture.
 * Outer chamfered hexagonal frame + dual converging prism wings (Datacenter Baseline +
 * Regional Residential Quorum) converging on an Electric Cobalt faceted diamond apex.
 */
export function VantageMark({ size = 28, className = "" }: VantageMarkProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      focusable="false"
      className={`shrink-0 select-none ${className}`.trim()}
    >
      {/* Outer precision chamfered hexagonal frame */}
      <path
        d="M16 2.25L27.9 9.12V22.88L16 29.75L4.1 22.88V9.12L16 2.25Z"
        stroke="currentColor"
        strokeWidth="1.75"
        strokeLinejoin="miter"
      />
      {/* Subtle isometric vertex facets */}
      <path
        d="M16 2.5V6.8M4.3 9.25L7.6 11.15M27.7 9.25L24.4 11.15"
        stroke="currentColor"
        strokeOpacity="0.35"
        strokeWidth="1.15"
        strokeLinecap="square"
      />
      {/* Left converging prism wing (Datacenter Baseline) */}
      <path
        d="M8.2 9.8H12.4L15.2 17.6L12.4 20.4L8.2 9.8Z"
        fill="currentColor"
      />
      {/* Right converging prism wing (Regional Residential Quorum) */}
      <path
        d="M23.8 9.8H19.6L16.8 17.6L19.6 20.4L23.8 9.8Z"
        fill="currentColor"
        fillOpacity="0.82"
      />
      {/* Centered Electric Cobalt faceted diamond node at convergence apex */}
      <path
        d="M16 19.2L19.3 22.5L16 25.8L12.7 22.5L16 19.2Z"
        fill="var(--signal)"
      />
    </svg>
  );
}

interface VantageLogoProps {
  size?: number;
  badge?: string;
  className?: string;
  wordmarkClassName?: string;
}

/**
 * Full Vantage Web3 brand lockup: Isometric Hex-Prism mark + Geist wordmark.
 */
export function VantageLogo({
  size = 28,
  badge,
  className = "",
  wordmarkClassName = "",
}: VantageLogoProps) {
  return (
    <span className={`inline-flex items-center gap-2.5 ${className}`.trim()}>
      <VantageMark size={size} className="text-foreground" />
      <span
        className={`text-[15px] font-semibold tracking-[-0.03em] text-foreground ${wordmarkClassName}`.trim()}
      >
        Vantage
      </span>
      {badge && (
        <span className="border border-border bg-muted/60 px-1.5 py-0.5 font-mono text-[10px] font-medium tracking-[0.02em] text-muted-foreground">
          {badge}
        </span>
      )}
    </span>
  );
}
