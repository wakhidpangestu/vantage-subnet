"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { BookOpen, ChevronRight, Layers, LayoutGrid } from "lucide-react";
import type { HealthReadout } from "@/lib/use-live-data";
import { VantageLogo, VantageMark } from "@/components/brand/VantageLogo";

interface VantageNavProps {
  health?: HealthReadout | null;
  engineLabel?: string;
}

function GitHubGlyph({ className = "size-3.5" }: { className?: string }) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className} fill="currentColor">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
}

export function VantageNav(_props: VantageNavProps) {
  const pathname = usePathname();

  const isHome = pathname === "/";
  const isWorkbench = pathname.startsWith("/workbench");
  const isDocs = pathname.startsWith("/architecture") || pathname.startsWith("/docs");

  const internalItems = [
    {
      id: "product",
      href: isHome ? "#product" : "/#product",
      label: "Product",
      active: isHome,
      Icon: LayoutGrid,
    },
    {
      id: "how-it-works",
      href: isHome ? "#how-it-works" : "/#how-it-works",
      label: "How it works",
      active: false,
      Icon: Layers,
    },
    {
      id: "docs",
      href: "/architecture",
      label: "Docs",
      active: isDocs,
      Icon: BookOpen,
    },
  ] as const;

  return (
    <>
      <header className="relative z-40">
        <nav
          aria-label="Primary"
          className="relative z-20 mx-auto flex h-[64px] max-w-[1240px] items-center justify-between px-4 md:h-[76px] md:px-6"
        >
          <Link
            href="/"
            aria-label="vantage home"
            className="inline-flex shrink-0 items-center no-underline"
          >
            <VantageLogo size={24} />
          </Link>

          {/* Desktop centered floating glass nav pill matching LuoraSec geometry */}
          <ul className="absolute left-1/2 hidden -translate-x-1/2 items-center gap-0.5 rounded-full border border-white/[.08] bg-gradient-to-b from-white/[.07] to-white/[.02] p-1 shadow-[inset_0_1px_0_rgba(255,255,255,.08),0_10px_30px_rgba(0,0,0,.45)] md:flex">
            {internalItems.map((item) => (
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
                <GitHubGlyph className="size-3.5" />
                <span>GitHub</span>
              </a>
            </li>
          </ul>

          {/* Desktop Launch App CTA (hidden on mobile where the split Liquid Glass dock carries Launch App) */}
          <div className="hidden shrink-0 items-center gap-2 md:flex">
            <Link
              href="/workbench?tab=inspector"
              aria-current={isWorkbench ? "page" : undefined}
              className="group hdr-pill lit no-underline"
            >
              <VantageMark
                size={15}
                className="text-white transition-transform duration-500 group-hover:scale-110 group-hover:rotate-[12deg] motion-reduce:transition-none"
              />
              <span>Launch app</span>
              <ChevronRight className="size-3 text-dim" strokeWidth={2.2} aria-hidden="true" />
            </Link>
          </div>

          {/* Hairline bottom divider + edge crosshairs */}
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
      </header>

      {/* Mobile: Apple iOS 26 Liquid Glass Split Floating Bottom Dock */}
      <div className="pointer-events-none fixed inset-x-3 bottom-[max(12px,env(safe-area-inset-bottom))] z-50 flex items-center gap-2.5 md:hidden">
        <nav
          aria-label="Mobile navigation"
          className="ios-liquid-glass pointer-events-auto grid h-[56px] flex-1 grid-cols-4 items-center rounded-full p-1"
        >
          {internalItems.map((item) => {
            const Icon = item.Icon;
            return (
              <Link
                key={item.id}
                href={item.href}
                aria-current={item.active ? "page" : undefined}
                className={`flex h-[48px] flex-col items-center justify-center gap-1 rounded-full px-1 no-underline transition-colors ${
                  item.active
                    ? "bg-white/[.12] text-white shadow-[inset_0_1px_0_rgba(255,255,255,.16)]"
                    : "text-white/80 hover:text-white"
                }`}
              >
                <Icon className="size-4 shrink-0" strokeWidth={1.85} aria-hidden="true" />
                <span className="whitespace-nowrap text-[10px] font-medium leading-none tracking-[-0.01em]">
                  {item.label}
                </span>
              </Link>
            );
          })}

          <a
            href="https://github.com/wakhidpangestu/vantage-subnet"
            target="_blank"
            rel="noopener noreferrer"
            className="flex h-[48px] flex-col items-center justify-center gap-1 rounded-full px-1 text-white/80 no-underline transition-colors hover:text-white"
          >
            <GitHubGlyph className="size-4 shrink-0" />
            <span className="whitespace-nowrap text-[10px] font-medium leading-none tracking-[-0.01em]">
              GitHub
            </span>
          </a>
        </nav>

        <Link
          href="/workbench?tab=inspector"
          aria-label="Launch App"
          title="Launch App"
          aria-current={isWorkbench ? "page" : undefined}
          className={`ios-liquid-glass pointer-events-auto grid size-[56px] shrink-0 place-items-center rounded-full no-underline transition-transform active:scale-95 ${
            isWorkbench ? "ring-1 ring-white/30" : ""
          }`}
        >
          <VantageMark size={22} className="text-white" />
        </Link>
      </div>
    </>
  );
}
