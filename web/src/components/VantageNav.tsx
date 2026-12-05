"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import { Menu, X } from "lucide-react";
import type { HealthReadout } from "@/lib/use-live-data";
import { VantageLogo, VantageMark } from "@/components/brand/VantageLogo";
import { CutButton } from "@/components/rbp/CutButton";
import { ThemeToggle } from "@/components/rbp/ThemeToggle";

interface VantageNavProps {
  health: HealthReadout | null | undefined;
  engineLabel: string;
}

const PRIMARY_NAV_LINKS = [
  { id: "overview", href: "/", label: "Overview" },
  { id: "workbench", href: "/workbench", label: "Workbench" },
  { id: "architecture", href: "/architecture", label: "Architecture" },
  { id: "faq", href: "/architecture#faq", label: "FAQ" },
] as const;

const WORKBENCH_SUB_LINKS = [
  { href: "/workbench?tab=inspector", label: "Inspector" },
  { href: "/workbench?tab=telemetry", label: "Signal Map & Telemetry" },
  { href: "/workbench?tab=simulator", label: "Yuma Simulator" },
  { href: "/workbench?tab=guard", label: "RPC Guard" },
] as const;

export function VantageLogoMark() {
  return <VantageMark size={26} className="text-foreground" />;
}

export function VantageNav({ health, engineLabel }: VantageNavProps) {
  const pathname = usePathname();
  const [scrolled, setScrolled] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [hash, setHash] = useState("");

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    const syncHash = () => setHash(window.location.hash || "");
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, [pathname]);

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
    if (id === "faq") return pathname.startsWith("/architecture") && hash === "#faq";
    if (id === "architecture") return pathname.startsWith("/architecture") && hash !== "#faq";
    return false;
  }

  const runtimeState =
    health === undefined ? "checking" : health ? "online" : "offline";
  const runtimeEngine = health?.engine || engineLabel;

  return (
    <header
      className={`fixed inset-x-0 top-0 z-50 h-[65px] border-b transition-colors duration-300 ease-[var(--ease-ui)] ${
        scrolled || drawerOpen || pathname !== "/"
          ? "border-border bg-background/95 backdrop-blur-sm"
          : "border-transparent bg-transparent"
      }`}
    >
      <div className="mx-auto flex h-full max-w-[1440px] items-center justify-between gap-4 px-5 sm:px-8 lg:px-10">
        <div className="flex min-w-0 items-center gap-7">
          <Link
            href="/"
            onClick={() => setDrawerOpen(false)}
            className="inline-flex items-center no-underline"
          >
            <VantageLogo size={26} />
          </Link>

          <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
            {PRIMARY_NAV_LINKS.map((link) => {
              const active = isLinkActive(link.id);
              return (
                <Link
                  key={link.id}
                  href={link.href}
                  onClick={() => {
                    if (link.id === "faq") setHash("#faq");
                    else if (link.id === "architecture") setHash("");
                  }}
                  aria-current={active ? "page" : undefined}
                  className={`relative px-3 py-1.5 text-[13px] font-medium no-underline transition-colors duration-150 ${
                    active
                      ? "bg-signal-tint/60 text-signal-text dark:bg-signal-tint/45"
                      : "text-foreground/75 hover:bg-muted hover:text-foreground"
                  }`}
                >
                  <span>{link.label}</span>
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-0 bottom-0 h-[2px] bg-signal"
                    />
                  )}
                </Link>
              );
            })}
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
            <CutButton href="/workbench?tab=inspector" variant="solid" size="sm">
              Launch Workbench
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
              <X className="size-[18px]" strokeWidth={1.6} aria-hidden="true" />
            ) : (
              <Menu className="size-[18px]" strokeWidth={1.6} aria-hidden="true" />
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
              {PRIMARY_NAV_LINKS.map((link) => {
                const active = isLinkActive(link.id);
                return (
                  <Link
                    key={link.id}
                    href={link.href}
                    onClick={() => {
                      if (link.id === "faq") setHash("#faq");
                      else if (link.id === "architecture") setHash("");
                      setDrawerOpen(false);
                    }}
                    className={`flex items-center justify-between py-3 text-[15px] font-medium no-underline transition-colors duration-150 ${
                      active ? "text-signal-text" : "text-foreground hover:text-signal-text"
                    }`}
                  >
                    <span>{link.label}</span>
                    {active && (
                      <span className="font-mono text-[11px] text-signal-text">active</span>
                    )}
                  </Link>
                );
              })}
            </nav>

            <div className="mt-3 border-t border-border pt-3">
              <div className="mb-2 font-mono text-[11px] text-muted-foreground">
                Workbench Tools
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {WORKBENCH_SUB_LINKS.map((sub) => (
                  <Link
                    key={sub.href}
                    href={sub.href}
                    onClick={() => setDrawerOpen(false)}
                    className="border border-border bg-muted/30 px-2.5 py-2 font-mono text-[12px] text-foreground no-underline transition-colors hover:border-signal hover:text-signal-text"
                  >
                    {sub.label}
                  </Link>
                ))}
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between border-t border-border pt-4">
              <span className="font-mono text-[12px] text-muted-foreground">
                {runtimeEngine} ({runtimeState})
              </span>
              <CutButton
                href="/workbench?tab=inspector"
                variant="outline"
                size="sm"
                onClick={() => setDrawerOpen(false)}
              >
                Launch Workbench
              </CutButton>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
