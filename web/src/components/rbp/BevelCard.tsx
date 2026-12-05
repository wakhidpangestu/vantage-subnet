import React from "react";

interface BevelCardProps {
  children: React.ReactNode;
  /** Draws the 1px frame in the cobalt signal instead of the hairline border. */
  highlight?: boolean;
  /** Bevel size in px for the top-right corner. */
  bevel?: number;
  as?: "div" | "article" | "section" | "aside" | "li";
  className?: string;
  innerClassName?: string;
  id?: string;
}

/**
 * Card with a 45-degree bevel on the top-right corner and a crisp 1px frame, built from a clipped
 * `p-px` shell (frame colour) wrapping a clipped inner face (background). `min-w-0` is applied to both
 * layers so wide <pre> blocks and tables scroll inside the card instead of stretching grid tracks.
 */
export function BevelCard({
  children,
  highlight = false,
  bevel = 34,
  as: Tag = "div",
  className = "",
  innerClassName = "",
  id,
}: BevelCardProps) {
  const outerStyle = { "--bevel": `${bevel}px` } as React.CSSProperties;
  const innerStyle = { "--bevel": `calc(${bevel}px - 0.42px)` } as React.CSSProperties;
  return (
    <Tag
      id={id}
      style={outerStyle}
      className={`clip-bevel min-w-0 p-px ${highlight ? "bg-signal" : "bg-border"} ${className}`.trim()}
    >
      <div
        style={innerStyle}
        className={`clip-bevel h-full min-w-0 bg-background ${innerClassName}`.trim()}
      >
        {children}
      </div>
    </Tag>
  );
}
