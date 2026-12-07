import React from "react";

interface VantageMarkProps {
  size?: number;
  className?: string;
}

/**
 * Swept Chevron V Mark inspired by the 2026 Bittensor Hackathon radial V-blade pattern.
 * Bold tapering chevron arms meet at a ~60deg rounded-chamfer vertex with bevel-sliced
 * outer blade tips and a crisp Electric Cobalt inner vantage wedge.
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
      {/* Primary upright swept V chevron blade with bevel-sliced tips and rounded-chamfer vertex */}
      <path
        d="M3.1 7.0C2.65 5.95 3.15 5.25 4.25 5.0L9.15 3.95C9.85 3.8 10.35 4.15 10.65 4.85L16.0 17.55L21.35 4.85C21.65 4.15 22.15 3.8 22.85 3.95L27.75 5.0C28.85 5.25 29.35 5.95 28.9 7.0C26.45 13.15 22.65 20.45 18.1 26.85C17.2 28.1 14.8 28.1 13.9 26.85C9.35 20.45 5.55 13.15 3.1 7.0Z"
        fill="currentColor"
      />
      {/* Crisp Electric Cobalt inner vantage wedge nested cleanly above the V-crotch */}
      <path
        d="M12.95 5.15H15.15L16.0 7.55L16.85 5.15H19.05L16.0 12.65L12.95 5.15Z"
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
 * Full Vantage Web3 brand lockup: Swept Chevron V mark + Geist wordmark.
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
        <span className="rounded-[3px] border border-border bg-muted px-1.5 py-0.5 font-mono text-[11px] font-medium tracking-[0.02em] text-muted-foreground">
          {badge}
        </span>
      )}
    </span>
  );
}
