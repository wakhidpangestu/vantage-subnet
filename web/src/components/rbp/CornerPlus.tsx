import React from "react";

interface CornerPlusProps {
  /** Positioning classes, for example `left-0 top-0 -translate-x-1/2 -translate-y-1/2`. */
  className?: string;
}

/** 14x14 cobalt crosshair placed on hairline intersections. Decorative only. */
export function CornerPlus({ className = "" }: CornerPlusProps) {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="14"
      height="14"
      viewBox="0 0 14 14"
      fill="none"
      className={`pointer-events-none absolute z-10 select-none ${className}`.trim()}
    >
      <path d="M7 1V13M1 7H13" stroke="var(--signal)" strokeWidth="1.25" strokeLinecap="square" />
    </svg>
  );
}
