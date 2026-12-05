import React from "react";
import Link from "next/link";

export type CutButtonVariant = "solid" | "outline" | "signal";
export type CutButtonSize = "sm" | "md";

interface CutButtonProps {
  variant?: CutButtonVariant;
  size?: CutButtonSize;
  href?: string;
  onClick?: React.MouseEventHandler<HTMLElement>;
  type?: "button" | "submit" | "reset";
  disabled?: boolean;
  fullWidth?: boolean;
  className?: string;
  children: React.ReactNode;
  "aria-label"?: string;
  "aria-pressed"?: boolean;
  "aria-expanded"?: boolean;
  "aria-controls"?: string;
  title?: string;
}

const CUT_PX: Record<CutButtonSize, number> = { sm: 6, md: 9 };

const SIZE_CLASS: Record<CutButtonSize, string> = {
  sm: "h-8 px-3.5 text-[13px]",
  md: "h-10 px-5 text-[14px]",
};

/**
 * Chamfered action. The top-left and bottom-right corners are cut at 45 degrees.
 * The outline variant gets a razor-sharp 1px border by nesting a clipped inner face
 * inside a clipped `p-px bg-border` shell, so no SVG stroke is needed.
 */
export function CutButton({
  variant = "solid",
  size = "md",
  href,
  onClick,
  type = "button",
  disabled = false,
  fullWidth = false,
  className = "",
  children,
  ...aria
}: CutButtonProps) {
  const cut = CUT_PX[size];
  const style = { "--cut": `${cut}px` } as React.CSSProperties;
  const innerStyle = { "--cut": `calc(${cut}px - 0.42px)` } as React.CSSProperties;
  const width = fullWidth ? "w-full" : "";
  const base = `clip-cut group relative inline-flex min-w-0 select-none items-center justify-center font-medium whitespace-nowrap no-underline transition-colors duration-200 ease-[var(--ease-ui)] focus-visible:outline-none focus-inset disabled:opacity-50 ${width}`;

  let shell = "";
  let content: React.ReactNode = children;

  if (variant === "outline") {
    shell = `${base} bg-border p-px hover:bg-foreground/40 text-foreground`;
    content = (
      <span
        style={innerStyle}
        className={`clip-cut inline-flex min-w-0 items-center justify-center gap-2 bg-background transition-colors duration-200 ease-[var(--ease-ui)] group-hover:bg-muted ${SIZE_CLASS[size]} ${fullWidth ? "w-full" : ""}`}
      >
        {children}
      </span>
    );
  } else if (variant === "signal") {
    shell = `${base} gap-2 bg-signal-fill text-white hover:bg-signal-fill-hover ${SIZE_CLASS[size]}`;
  } else {
    shell = `${base} gap-2 bg-foreground text-background hover:bg-foreground/85 ${SIZE_CLASS[size]}`;
  }

  const classes = `${shell} ${className}`.trim();

  if (href && !disabled) {
    if (href.startsWith("/")) {
      return (
        <Link href={href} style={style} className={classes} onClick={onClick} {...aria}>
          {content}
        </Link>
      );
    }
    return (
      <a href={href} style={style} className={classes} onClick={onClick} {...aria}>
        {content}
      </a>
    );
  }

  return (
    <button type={type} style={style} className={classes} onClick={onClick} disabled={disabled} {...aria}>
      {content}
    </button>
  );
}
