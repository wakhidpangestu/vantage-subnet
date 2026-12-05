"use client";

import React from "react";
import { Moon, Sun } from "lucide-react";

const STORAGE_KEY = "vantage-theme";

/**
 * Light/dark switch. Both icons are always in the DOM and swapped with the `dark:` variant,
 * so server and client markup are identical and there is no hydration mismatch. The boot script in
 * layout.tsx applies the stored theme before first paint.
 */
export function ThemeToggle({ className = "" }: { className?: string }) {
  function toggle() {
    const root = document.documentElement;
    const nextDark = !root.classList.contains("dark");
    root.classList.toggle("dark", nextDark);
    root.style.colorScheme = nextDark ? "dark" : "light";
    try {
      window.localStorage.setItem(STORAGE_KEY, nextDark ? "dark" : "light");
    } catch {
      // Storage can be blocked (private mode). The theme still switches for this session.
    }
  }

  return (
    <button
      type="button"
      onClick={toggle}
      aria-label="Toggle light and dark theme"
      title="Toggle light and dark theme"
      className={`inline-flex size-[38px] shrink-0 items-center justify-center border border-border bg-background text-foreground transition-colors duration-200 hover:bg-muted ${className}`.trim()}
    >
      <Moon className="size-[17px] dark:hidden" strokeWidth={1.5} aria-hidden="true" />
      <Sun className="hidden size-[17px] dark:block" strokeWidth={1.5} aria-hidden="true" />
    </button>
  );
}
