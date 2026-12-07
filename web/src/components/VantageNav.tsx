"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronRight, Menu, X } from "lucide-react";
import type { HealthReadout } from "@/lib/use-live-data";
import { VantageLogo, VantageMark } from "@/components/brand/VantageLogo";

interface VantageNavProps {
  health: HealthReadout | null | undefined;
  engineLabel: string;
}

const WORKBENCH_SUB_LINKS = [
  { href: "/workbench?tab=inspector", label: "Cloaking Inspector" },
  { href: "/workbench?tab=telemetry", label: "Telemetry & Globe" },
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

  const isHome = pathname === "/";
  const isWorkbench = pathname.startsWith("/workbench");
  const isArchitecture = pathname.startsWith("/architecture");

  const isOnline = Boolean(health);
  const isOffline = health === null;
  const runtimeEngine = health?.engine || engineLabel || "vantage-rs";

  const pillItems = [
    { id: "product", href: isHome ? "#product" : "/#product", label: "Product", active: isHome },
    {
      id: "how-it-works",
      href: isHome ? "#how-it-works" : "/#how-it-works",
      label: "How it works",
      active: false,
    },
    { id: "workbench", href: "/workbench", label: "Workbench", active: isWorkbench },
    { id: "docs", href: "/architecture", label: "Docs", active: isArchitecture },
  ];

  return (
    <header className="relative z-40">
      <nav className="relative z-20 mx-auto flex h-[76px] max-w-[1240px] items-center justify-between px-4 md:px-6">
        <Link
          href="/"
          onClick={() => setDrawerOpen(false)}
          aria-label="vantage home"
          className="inline-flex shrink-0 items-center no-underline"
        >
          <VantageLogo size={24} />
        </Link>

        {/* Centered floating glass nav pill matching LuoraSec geometry */}
        <ul className="absolute left-1/2 hidden -translate-x-1/2 items-center gap-0.5 rounded-full border border-white/[.08] bg-gradient-to-b from-white/[.07] to-white/[.02] p-1 shadow-[inset_0_1px_0_rgba(255,255,255,.08),0_10px_30px_rgba(0,0,0,.45)] md:flex">
          {pillItems.map((item) => (
            <li key={item.id}>
              <Link
                href={item.href}
                aria-current={item.active ? "page" : undefined}
                className={`flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[13px] no-underline transition-colors ${
                  item.active
                    ? "bg-white/[.1] text-fg shadow-[inset_0_1px_0_rgba(255,255,255,.1)]"
                    : "text-muted hover:text-fg"
                }`}
              >
                {item.label}
              </Link>
            </li>
          ))}
          <li>
            <a
              href="https://github.com/wakhidpangestu/vantage-subnet"
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-[13px] text-muted no-underline transition-colors hover:text-fg"
            >
              <svg viewBox="0 0 16 16" aria-hidden="true" className="size-3.5" fill="currentColor">
                <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
              </svg>
              <span>GitHub</span>
            </a>
          </li>
        </ul>

        <div className="flex shrink-0 items-center gap-2">
          <div
            className="hidden h-8 items-center gap-2 rounded-full border border-white/[.07] bg-white/[.03] px-3 font-mono text-[11.5px] text-muted xl:inline-flex"
            title="Live Rust gateway status"
          >
            <span
              aria-hidden="true"
              className={`size-1.5 rounded-full ${
                isOnline ? "bg-green shadow-[0_0_8px_var(--green)]" : isOffline ? "bg-yellow" : "bg-dim"
              }`}
            />
            <span className="text-text">{runtimeEngine}</span>
          </div>

          <Link
            href="/workbench?tab=inspector"
            className="group hdr-pill lit no-underline"
          >
            <VantageMark
              size={15}
              className="text-white transition-transform duration-500 group-hover:scale-110 group-hover:rotate-[12deg] motion-reduce:transition-none"
            />
            <span>Launch app</span>
            <ChevronRight className="size-3 text-dim" strokeWidth={2.2} aria-hidden="true" />
          </Link>

          <button
            type="button"
            onClick={() => setDrawerOpen((prev) => !prev)}
            aria-label={drawerOpen ? "Close menu" : "Open menu"}
            aria-expanded={drawerOpen}
            aria-controls="vantage-mobile-drawer"
            className="inline-flex size-9 items-center justify-center rounded-full border border-white/[.08] bg-raised text-fg transition-colors hover:bg-hover md:hidden"
          >
            {drawerOpen ? (
              <X className="size-4" strokeWidth={1.8} aria-hidden="true" />
            ) : (
              <Menu className="size-4" strokeWidth={1.8} aria-hidden="true" />
            )}
          </button>
        </div>

        {/* Iconic LuoraSec fade hairline + edge crosshairs */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-4 bottom-0 h-px bg-gradient-to-r from-transparent via-white/[.08] to-transparent md:inset-x-6"
        />
        <svg
          aria-hidden="true"
          viewBox="0 0 11 11"
          className="pointer-events-none absolute -bottom-[5px] left-6 hidden size-[11px] -translate-x-1/2 text-white/30 md:block"
          stroke="currentColor"
        >
          <path d="M0 5.5h11M5.5 0v11" />
        </svg>
        <svg
          aria-hidden="true"
          viewBox="0 0 11 11"
          className="pointer-events-none absolute -bottom-[5px] right-6 hidden size-[11px] translate-x-1/2 text-white/30 md:block"
          stroke="currentColor"
        >
          <path d="M0 5.5h11M5.5 0v11" />
        </svg>
      </nav>

      <AnimatePresence>
        {drawerOpen && (
          <motion.div
            id="vantage-mobile-drawer"
            initial={{ opacity: 0, y: -6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
            className="mx-4 mt-2 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-float md:hidden"
          >
            <nav aria-label="Mobile" className="flex flex-col divide-y divide-white/[.07]">
              {pillItems.map((item) => (
                <Link
                  key={item.id}
                  href={item.href}
                  onClick={() => setDrawerOpen(false)}
                  className={`flex items-center justify-between py-2.5 text-[14px] no-underline ${
                    item.active ? "font-medium text-fg" : "text-muted hover:text-fg"
                  }`}
                >
                  <span>{item.label}</span>
                  {item.active && <span className="font-mono text-[11px] text-green">Active</span>}
                </Link>
              ))}
              <a
                href="https://github.com/wakhidpangestu/vantage-subnet"
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center justify-between py-2.5 text-[14px] text-muted no-underline hover:text-fg"
              >
                <span>GitHub</span>
                <span className="font-mono text-[11px] text-dim">NetUID 682</span>
              </a>
            </nav>

            <div className="mt-3 border-t border-white/[.07] pt-3">
              <div className="mb-2 text-[12px] text-dim">Workbench modules</div>
              <div className="grid grid-cols-2 gap-1.5">
                {WORKBENCH_SUB_LINKS.map((sub) => (
                  <Link
                    key={sub.href}
                    href={sub.href}
                    onClick={() => setDrawerOpen(false)}
                    className="rounded-tile border border-white/[.07] bg-inset px-2.5 py-2 text-[12px] text-text no-underline transition-colors hover:border-border-strong"
                  >
                    {sub.label}
                  </Link>
                ))}
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between gap-2 border-t border-white/[.07] pt-3 font-mono text-[11.5px] text-muted">
              <span>
                {runtimeEngine} · {isOnline ? "Online" : isOffline ? "Offline" : "Standby"}
              </span>
              <Link
                href="/workbench?tab=inspector"
                onClick={() => setDrawerOpen(false)}
                className="rounded-full bg-primary px-3 py-1.5 font-sans text-[12px] font-medium text-primary-fg no-underline"
              >
                Open app
              </Link>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
