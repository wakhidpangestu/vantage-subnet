import React, { useId } from "react";

interface VantageMarkProps {
  size?: number;
  className?: string;
  mono?: boolean;
  dotColor?: string;
  variant?: "auto" | "badge" | "glyph";
}

/**
 * Official Vantage brand emblem (01 Cloak Aperture).
 * - "badge": sculpted 3D obsidian squircle with parted dark-glass shield halves and luminous diamond core.
 * - "glyph": crisp vector Cloak Aperture mark for small button icons, mono contexts, and active docks.
 */
export function VantageMark({
  size = 24,
  className = "",
  mono = false,
  dotColor,
  variant = "auto",
}: VantageMarkProps) {
  const uid = useId();
  const useBadge =
    variant === "badge" ||
    (variant === "auto" && !mono && !dotColor && size >= 28);

  if (useBadge) {
    return (
      <img
        src="/vantage-mark.png"
        alt=""
        width={size}
        height={size}
        aria-hidden="true"
        draggable={false}
        className={`shrink-0 select-none object-contain ${className}`.trim()}
      />
    );
  }

  const coreFill = dotColor ?? (mono ? "currentColor" : "#FF451A");
  const coreGradId = `${uid}-core`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 80 80"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      focusable="false"
      className={`shrink-0 select-none ${className}`.trim()}
    >
      {!mono && !dotColor && (
        <defs>
          <linearGradient
            id={coreGradId}
            x1="40"
            y1="18"
            x2="40"
            y2="62"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor="#FF7247" />
            <stop offset="50%" stopColor="#FF451A" />
            <stop offset="100%" stopColor="#E6320B" />
          </linearGradient>
        </defs>
      )}
      {/* Left parted shield half */}
      <path
        d="M36.5 9.5 L11.5 18.8 Q8.5 20.0 8.8 23.2 C9.6 43.8 18.8 60.8 34.4 70.6 Q36.4 71.8 37.0 69.4 L30.2 40.5 L37.0 12.0 Q37.4 9.1 36.5 9.5 Z"
        fill="currentColor"
      />
      {/* Right parted shield half */}
      <path
        d="M43.5 9.5 L68.5 18.8 Q71.5 20.0 71.2 23.2 C70.4 43.8 61.2 60.8 45.6 70.6 Q43.6 71.8 43.0 69.4 L49.8 40.5 L43.0 12.0 Q42.6 9.1 43.5 9.5 Z"
        fill="currentColor"
      />
      {/* Center luminous diamond core */}
      <path
        d="M40 19.5 L46.6 40.5 L40 61.5 L33.4 40.5 Z"
        fill={!mono && !dotColor ? `url(#${coreGradId})` : coreFill}
      />
    </svg>
  );
}

interface VantageLogoProps {
  size?: number;
  badge?: string;
  className?: string;
  wordmarkClassName?: string;
  mono?: boolean;
  hideWordmark?: boolean;
}

/**
 * Official Vantage brand lockup: 01 Cloak Aperture emblem + lowercase Space Grotesk wordmark.
 */
export function VantageLogo({
  size = 24,
  badge,
  className = "",
  wordmarkClassName = "",
  mono = false,
  hideWordmark = false,
}: VantageLogoProps) {
  const iconSize = mono ? size : Math.round(size * 1.18);

  return (
    <span className={`inline-flex items-center gap-2 ${className}`.trim()}>
      <VantageMark
        size={iconSize}
        mono={mono}
        variant={mono ? "glyph" : "badge"}
        className="text-white"
      />
      {!hideWordmark && (
        <span
          className={`font-brand text-[18px] leading-none font-bold tracking-[-0.04em] text-white ${wordmarkClassName}`.trim()}
        >
          vantage
        </span>
      )}
      {badge && (
        <span className="rounded-chip border border-white/[.08] bg-raised px-2 py-0.5 font-mono text-[11px] font-medium text-muted">
          {badge}
        </span>
      )}
    </span>
  );
}
