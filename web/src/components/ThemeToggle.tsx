"use client";

import React from "react";
import { Moon, Sun } from "lucide-react";

const STORAGE_KEY = "vantage-theme";

/**
 * Light/dark switch. Both icons stay mounted and swap via `dark:` so server and client
 * markup match without hydration mismatch. The boot script in layout.tsx applies the
 * stored theme before first paint.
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
      // Storage may be blocked in private browsing; session theme still applies.
    }
  }

  return (
    <button
      type="button"
      onClick={toggle}
      aria-label="Toggle light and dark theme"
      title="Toggle light and dark theme"
      className={`inline-flex size-9 shrink-0 items-center justify-center rounded-[4px] border border-border bg-surface text-foreground transition-colors duration-150 hover:bg-muted ${className}`.trim()}
    >
      <Moon className="size-4 dark:hidden" strokeWidth={1.7} aria-hidden="true" />
      <Sun className="hidden size-4 dark:block" strokeWidth={1.7} aria-hidden="true" />
    </button>
  );
}
