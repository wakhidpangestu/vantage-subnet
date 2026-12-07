import React from "react";

interface VantageMarkProps {
  size?: number;
  className?: string;
  mono?: boolean;
  dotColor?: string;
}

/**
 * Official Vantage brand emblem (03 Kinetic Vector).
 * Crisp rounded-vertex geometric V stroke paired with a Signal Orange (#FF451A) vantage node.
 */
export function VantageMark({ size = 24, className = "", mono = false, dotColor }: VantageMarkProps) {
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
      <path
        d="M14 22L31 56Q36 66 42 56L55 34"
        stroke="currentColor"
        strokeWidth="11"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle
        cx="64.5"
        cy="18.2"
        r="6.2"
        fill={dotColor ?? (mono ? "currentColor" : "#FF451A")}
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
 * Official Vantage brand lockup: 03 Kinetic Vector emblem + lowercase Space Grotesk wordmark.
 */
export function VantageLogo({
  size = 24,
  badge,
  className = "",
  wordmarkClassName = "",
  mono = false,
  hideWordmark = false,
}: VantageLogoProps) {
  return (
    <span className={`inline-flex items-center gap-2 ${className}`.trim()}>
      <VantageMark size={size} mono={mono} className="text-white" />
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
