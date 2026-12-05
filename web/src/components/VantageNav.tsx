"use client";

import React, { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Menu, X } from "lucide-react";
import type { HealthReadout } from "@/lib/use-live-data";
import { CutButton } from "@/components/rbp/CutButton";
import { ThemeToggle } from "@/components/rbp/ThemeToggle";

interface VantageNavProps {
  health: HealthReadout | null | undefined;
  engineLabel: string;
}

const NAV_LINKS = [
  { href: "#inspector", label: "Inspector" },
  { href: "#telemetry", label: "Telemetry" },
  { href: "#simulator", label: "Simulator" },
  { href: "#guard", label: "RPC Guard" },
  { href: "#architecture", label: "Architecture" },
];

export function VantageLogoMark() {
  return (
    <span
      className="clip-cut inline-flex size-7 shrink-0 items-center justify-center bg-foreground text-background"
      style={{ "--cut": "5px" } as React.CSSProperties}
      aria-hidden="true"
    >
      <svg width="14" height="14" viewBox="0 0 14 14" fill="none">
        <path
          d="M2.5 3.5L7 11L11.5 3.5"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="square"
          strokeLinejoin="miter"
        />
        <rect x="6" y="2.5" width="2" height="2" fill="var(--signal)" />
      </svg>
    </span>
  );
}

export function VantageNav({ health, engineLabel }: VantageNavProps) {
  const [scrolled, setScrolled] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setDrawerOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawerOpen]);

  const runtimeState =
    health === undefined ? "checking" : health ? "online" : "offline";
  const runtimeEngine = health?.engine || engineLabel;

  return (
    <header
      className={`fixed inset-x-0 top-0 z-50 h-[65px] border-b transition-colors duration-300 ease-[var(--ease-ui)] ${
        scrolled || drawerOpen
          ? "border-border bg-background/95 backdrop-blur-sm"
          : "border-transparent bg-transparent"
      }`}
    >
      <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-4 px-5 sm:px-8 lg:px-10">
        <div className="flex min-w-0 items-center gap-7">
          <a
            href="#top"
            className="inline-flex items-center gap-2.5 text-[15px] font-semibold tracking-tight text-foreground no-underline"
          >
            <VantageLogoMark />
            <span>Vantage</span>
          </a>

          <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
            {NAV_LINKS.map((link) => (
              <a
                key={link.href}
                href={link.href}
                className="px-3 py-1.5 text-[13px] font-medium text-foreground/75 no-underline transition-colors duration-150 hover:bg-muted hover:text-foreground"
              >
                {link.label}
              </a>
            ))}
          </nav>
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          <div
            className="hidden items-center gap-2 border border-border bg-background/80 px-2.5 py-1 font-mono text-[12px] text-muted-foreground lg:inline-flex"
            title="Live gateway runtime status"
          >
            <span className="text-foreground">{runtimeEngine}</span>
            <span className="text-border" aria-hidden="true">
              /
            </span>
            <span
              className={
                runtimeState === "online"
                  ? "text-status-pass-text"
                  : runtimeState === "offline"
                    ? "text-status-warn-text"
                    : "text-muted-foreground"
              }
            >
              {runtimeState}
            </span>
          </div>

          <ThemeToggle />

          <div className="hidden sm:block">
            <CutButton href="#inspector" variant="solid" size="sm">
              Scan URL
            </CutButton>
          </div>

          <button
            type="button"
            onClick={() => setDrawerOpen((prev) => !prev)}
            aria-label={drawerOpen ? "Close menu" : "Open menu"}
            aria-expanded={drawerOpen}
            aria-controls="vantage-mobile-drawer"
            className="inline-flex size-[38px] items-center justify-center border border-border bg-background text-foreground transition-colors duration-150 hover:bg-muted md:hidden"
          >
            {drawerOpen ? (
              <X className="size-[18px]" strokeWidth={1.5} aria-hidden="true" />
            ) : (
              <Menu className="size-[18px]" strokeWidth={1.5} aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      <AnimatePresence>
        {drawerOpen && (
          <motion.div
            id="vantage-mobile-drawer"
            initial={{ opacity: 0, y: -6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.18, ease: [0.4, 0, 0.2, 1] }}
            className="border-b border-border bg-background px-5 pt-3 pb-5 md:hidden"
          >
            <nav aria-label="Mobile" className="flex flex-col divide-y divide-border">
              {NAV_LINKS.map((link) => (
                <a
                  key={link.href}
                  href={link.href}
                  onClick={() => setDrawerOpen(false)}
                  className="py-3 text-[15px] font-medium text-foreground no-underline transition-colors duration-150 hover:text-signal-text"
                >
                  {link.label}
                </a>
              ))}
            </nav>

            <div className="mt-4 flex items-center justify-between border-t border-border pt-4">
              <span className="font-mono text-[12px] text-muted-foreground">
                {runtimeEngine} ({runtimeState})
              </span>
              <CutButton
                href="#inspector"
                variant="outline"
                size="sm"
                onClick={() => setDrawerOpen(false)}
              >
                Scan URL
              </CutButton>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
