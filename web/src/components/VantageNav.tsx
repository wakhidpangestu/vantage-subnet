"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import { ArrowRight, Menu, X } from "lucide-react";
import type { HealthReadout } from "@/lib/use-live-data";
import { VantageLogo } from "@/components/brand/VantageLogo";
import { ThemeToggle } from "@/components/ThemeToggle";

interface VantageNavProps {
  health: HealthReadout | null | undefined;
  engineLabel: string;
}

const PRIMARY_NAV_LINKS = [
  { id: "overview", href: "/", label: "Overview" },
  { id: "workbench", href: "/workbench", label: "Workbench" },
  { id: "architecture", href: "/architecture", label: "Architecture" },
] as const;

const WORKBENCH_SUB_LINKS = [
  { href: "/workbench?tab=inspector", label: "Cloaking Inspector" },
  { href: "/workbench?tab=telemetry", label: "Telemetry & Signal Map" },
  { href: "/workbench?tab=simulator", label: "Yuma CRv3 Simulator" },
  { href: "/workbench?tab=guard", label: "Pre-Click RPC Guard" },
] as const;

export function VantageNav({ health, engineLabel }: VantageNavProps) {
  const pathname = usePathname();
  const [drawerOpen, setDrawerOpen] = useState(false);

  useEffect(() => {
    if (!drawerOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setDrawerOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawerOpen]);

  function isLinkActive(id: (typeof PRIMARY_NAV_LINKS)[number]["id"]): boolean {
    if (id === "overview") return pathname === "/";
    if (id === "workbench") return pathname.startsWith("/workbench");
    if (id === "architecture") return pathname.startsWith("/architecture");
    return false;
  }

  const isOnline = Boolean(health);
  const isOffline = health === null;
  const runtimeEngine = health?.engine || engineLabel || "vantage-rs";

  return (
    <header className="fixed inset-x-0 top-0 z-50 h-16 border-b border-border bg-surface/95 backdrop-blur-sm">
      <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-4 px-5 sm:px-8 lg:px-10">
        <div className="flex h-full min-w-0 items-center gap-8">
          <Link
            href="/"
            onClick={() => setDrawerOpen(false)}
            className="inline-flex items-center no-underline"
          >
            <VantageLogo size={26} />
          </Link>

          <nav aria-label="Primary" className="hidden h-full items-center gap-1 md:flex">
            {PRIMARY_NAV_LINKS.map((link) => {
              const active = isLinkActive(link.id);
              return (
                <Link
                  key={link.id}
                  href={link.href}
                  aria-current={active ? "page" : undefined}
                  className={`relative inline-flex h-full items-center px-3.5 text-[14px] font-medium no-underline transition-colors duration-150 ${
                    active
                      ? "text-foreground"
                      : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  <span>{link.label}</span>
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-2 bottom-0 h-[2px] bg-signal"
                    />
                  )}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          <div
            className="hidden items-center gap-2 rounded-[4px] border border-border bg-background px-2.5 py-1.5 font-mono text-[12px] lg:inline-flex"
            title="Live gateway runtime status"
          >
            <span
              aria-hidden="true"
              className={`size-2 rounded-full ${
                isOnline
                  ? "bg-status-pass"
                  : isOffline
                    ? "bg-status-warn"
                    : "bg-muted-foreground/50"
              }`}
            />
            <span className="text-foreground">{runtimeEngine}</span>
            <span className="text-border" aria-hidden="true">
              &middot;
            </span>
            <span
              className={
                isOnline
                  ? "font-medium text-status-pass-text"
                  : isOffline
                    ? "font-medium text-status-warn-text"
                    : "text-muted-foreground"
              }
            >
              {isOnline ? "Online" : isOffline ? "Offline" : "Standby"}
            </span>
          </div>

          <ThemeToggle />

          <Link
            href="/workbench?tab=inspector"
            className="hidden h-9 items-center gap-1.5 rounded-[4px] bg-signal-fill px-3.5 text-[13px] font-semibold text-white no-underline transition-colors duration-150 hover:bg-signal-fill-hover sm:inline-flex"
          >
            <span>Open Workbench</span>
            <ArrowRight className="size-3.5" strokeWidth={1.8} aria-hidden="true" />
          </Link>

          <button
            type="button"
            onClick={() => setDrawerOpen((prev) => !prev)}
            aria-label={drawerOpen ? "Close menu" : "Open menu"}
            aria-expanded={drawerOpen}
            aria-controls="vantage-mobile-drawer"
            className="inline-flex size-9 items-center justify-center rounded-[4px] border border-border bg-surface text-foreground transition-colors duration-150 hover:bg-muted md:hidden"
          >
            {drawerOpen ? (
              <X className="size-[18px]" strokeWidth={1.7} aria-hidden="true" />
            ) : (
              <Menu className="size-[18px]" strokeWidth={1.7} aria-hidden="true" />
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
            transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
            className="border-b border-border bg-surface px-5 pt-3 pb-5 md:hidden"
          >
            <nav aria-label="Mobile" className="flex flex-col divide-y divide-border">
              {PRIMARY_NAV_LINKS.map((link) => {
                const active = isLinkActive(link.id);
                return (
                  <Link
                    key={link.id}
                    href={link.href}
                    onClick={() => setDrawerOpen(false)}
                    className={`flex items-center justify-between py-3 text-[15px] font-medium no-underline transition-colors duration-150 ${
                      active ? "text-signal-text" : "text-foreground hover:text-signal-text"
                    }`}
                  >
                    <span>{link.label}</span>
                    {active && (
                      <span className="font-mono text-[11px] font-medium text-signal-text">
                        Active
                      </span>
                    )}
                  </Link>
                );
              })}
            </nav>

            <div className="mt-3 border-t border-border pt-3">
              <div className="mb-2 text-[12px] font-medium text-muted-foreground">
                Workbench modules
              </div>
              <div className="grid grid-cols-2 gap-2">
                {WORKBENCH_SUB_LINKS.map((sub) => (
                  <Link
                    key={sub.href}
                    href={sub.href}
                    onClick={() => setDrawerOpen(false)}
                    className="rounded-[4px] border border-border bg-background px-2.5 py-2 text-[12px] font-medium text-foreground no-underline transition-colors hover:border-signal hover:text-signal-text"
                  >
                    {sub.label}
                  </Link>
                ))}
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between gap-3 border-t border-border pt-4">
              <span className="font-mono text-[12px] text-muted-foreground">
                {runtimeEngine} &middot; {isOnline ? "Online" : isOffline ? "Offline" : "Standby"}
              </span>
              <Link
                href="/workbench?tab=inspector"
                onClick={() => setDrawerOpen(false)}
                className="inline-flex h-9 items-center gap-1.5 rounded-[4px] bg-signal-fill px-3.5 text-[13px] font-semibold text-white no-underline hover:bg-signal-fill-hover"
              >
                <span>Open Workbench</span>
              </Link>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
