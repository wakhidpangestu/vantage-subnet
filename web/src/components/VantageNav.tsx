"use client";

import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { SfChevronDownIcon, SfChevronRightIcon } from "@/components/AppleIcons";
import type { HealthReadout } from "@/lib/use-live-data";
import { VantageLogo, VantageMark } from "@/components/brand/VantageLogo";
import { scrollToSection } from "@/components/motion/SmoothScroll";

interface VantageNavProps {
  health?: HealthReadout | null;
  engineLabel?: string;
}

type NavActiveKey = "product" | "how" | "docs" | "launch";
type HomeSection = "product" | "how";

function ProductSfIcon({ className = "size-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <rect x="2.75" y="2.75" width="8.25" height="8.25" rx="2.6" />
      <rect x="13" y="2.75" width="8.25" height="8.25" rx="2.6" fillOpacity="0.48" />
      <rect x="2.75" y="13" width="8.25" height="8.25" rx="2.6" />
      <rect x="13" y="13" width="8.25" height="8.25" rx="2.6" />
    </svg>
  );
}

function HowItWorksSfIcon({ className = "size-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M10.55 4.15Q12 3.4 13.45 4.15L18.75 6.8Q20.2 7.52 18.75 8.25L13.45 10.9Q12 11.65 10.55 10.9L5.25 8.25Q3.8 7.52 5.25 6.8Z"
        fill="currentColor"
      />
      <path
        d="M4.35 11.55L11.2 14.98Q12 15.38 12.8 14.98L19.65 11.55"
        stroke="currentColor"
        strokeOpacity="0.65"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M4.35 15.7L11.2 19.13Q12 19.53 12.8 19.13L19.65 15.7"
        stroke="currentColor"
        strokeOpacity="0.38"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function DocsSfIcon({ className = "size-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <path
        d="M2.9 6.1C2.9 5.05 3.85 4.35 4.9 4.55C7.4 5.02 9.48 5.65 10.72 6.32C11.12 6.53 11.3 6.85 11.3 7.32V17.48C11.3 18.02 10.8 18.36 10.28 18.14C8.76 17.48 6.72 17.02 4.35 16.92C3.52 16.88 2.9 16.22 2.9 15.38V6.1Z"
        fill="currentColor"
      />
      <path
        d="M21.1 6.1C21.1 5.05 20.15 4.35 19.1 4.55C16.6 5.02 14.52 5.65 13.28 6.32C12.88 6.53 12.7 6.85 12.7 7.32V17.48C12.7 18.02 13.2 18.36 13.72 18.14C15.24 17.48 17.28 17.02 19.65 16.92C20.48 16.88 21.1 16.22 21.1 15.38V6.1Z"
        fill="currentColor"
      />
      <path
        d="M3.4 19.1C6.55 19.2 9.35 19.72 11.35 20.55C11.77 20.72 12.23 20.72 12.65 20.55C14.65 19.72 17.45 19.2 20.6 19.1"
        stroke="currentColor"
        strokeOpacity="0.48"
        strokeWidth="1.9"
        strokeLinecap="round"
      />
    </svg>
  );
}

function GitHubGlyph({ className = "size-3.5" }: { className?: string }) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className} fill="currentColor">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
}

function TryAppsSfIcon({ className = "size-3.5" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="none">
      <rect x="3.5" y="3.5" width="7.25" height="7.25" rx="2.2" fill="currentColor" />
      <rect x="13.25" y="3.5" width="7.25" height="7.25" rx="2.2" fill="currentColor" fillOpacity="0.6" />
      <rect x="3.5" y="13.25" width="7.25" height="7.25" rx="2.2" fill="currentColor" fillOpacity="0.6" />
      <path
        d="M16.875 13.5v6.75M13.5 16.875h6.75"
        stroke="currentColor"
        strokeWidth="2.1"
        strokeLinecap="round"
      />
    </svg>
  );
}

function TelegramPaperPlaneIcon({ className = "size-5" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} fill="currentColor">
      <path d="M21.42 4.62a1.15 1.15 0 0 0-1.18-.18L3.02 11.46a1.1 1.1 0 0 0 .06 2.06l4.38 1.54 1.65 5.14a1.05 1.05 0 0 0 1.72.44l2.58-2.46 4.49 3.31a1.15 1.15 0 0 0 1.8-.69l2.6-15.11a1.15 1.15 0 0 0-.88-1.07ZM9.74 14.37l-.34 3.43-1.08-3.36 9.86-6.98-8.44 6.91Z" />
    </svg>
  );
}

function TryDropdown({
  pathname,
  compact = false,
}: {
  pathname: string;
  compact?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const telegramHref =
    process.env.NEXT_PUBLIC_TELEGRAM_BOT_URL?.trim() || "https://t.me/vantage_subnet_bot";
  const telegramExternal =
    telegramHref.startsWith("http://") || telegramHref.startsWith("https://");

  function handleDocsHashNav(hash: string) {
    setOpen(false);
    if (typeof window !== "undefined" && pathname === "/docs") {
      window.location.hash = hash;
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    }
  }

  return (
    <div ref={wrapRef} className="relative">
      <button
        type="button"
        aria-expanded={open}
        aria-haspopup="menu"
        data-testid={compact ? "nav-try-trigger-mobile" : "nav-try-trigger"}
        onClick={() => setOpen((prev) => !prev)}
        className={
          compact
            ? "hdr-pill sm cursor-pointer"
            : "hdr-pill cursor-pointer md:!px-3 md:text-[12.5px] lg:!px-[14px] lg:text-[13px]"
        }
      >
        <TryAppsSfIcon className={compact ? "size-[14px] shrink-0" : "size-[15px] shrink-0"} />
        <span>Try</span>
        <SfChevronDownIcon
          className={`size-3 text-dim transition-transform duration-200 ${open ? "rotate-180" : ""}`}
          aria-hidden="true"
        />
      </button>

      {open && (
        <div
          role="menu"
          aria-label="Try Vantage Guard"
          data-testid={compact ? "nav-try-menu-mobile" : "nav-try-menu"}
          className="absolute right-0 top-[calc(100%+10px)] z-50 w-[280px] max-w-[calc(100vw-24px)] overflow-hidden rounded-[18px] border border-white/[.14] bg-[#141417]/95 p-1.5 shadow-[0_24px_60px_rgba(0,0,0,0.85),inset_0_1px_0_rgba(255,255,255,0.22),inset_0_-1px_0_rgba(255,255,255,0.05)] backdrop-blur-2xl"
        >
          <div className="px-2.5 pt-1.5 pb-1 font-mono text-[10px] tracking-[0.08em] text-dim uppercase">
            Vantage Guard Clients
          </div>

          <Link
            href="/docs#chrome-mv3-rpc-guard"
            role="menuitem"
            onClick={() => handleDocsHashNav("chrome-mv3-rpc-guard")}
            className="flex items-center gap-3 rounded-[13px] p-2 no-underline transition-colors hover:bg-white/[.08]"
          >
            <span className="grid size-10 shrink-0 place-items-center rounded-[11px] border border-white/[.1] bg-white/[.05]">
              <img
                src="/logos/tools/chrome.svg"
                alt=""
                width={20}
                height={20}
                aria-hidden="true"
                className="size-5"
              />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-[13px] font-medium text-fg">
                Chrome Extension
              </span>
              <span className="block truncate text-[11.5px] text-dim">
                Install MV3 Guard
              </span>
            </span>
            <SfChevronRightIcon className="size-3.5 shrink-0 text-dim" aria-hidden="true" />
          </Link>

          {telegramExternal ? (
            <a
              href={telegramHref}
              target="_blank"
              rel="noopener noreferrer"
              role="menuitem"
              onClick={() => setOpen(false)}
              className="mt-0.5 flex items-center gap-3 rounded-[13px] p-2 no-underline transition-colors hover:bg-white/[.08]"
            >
              <span className="grid size-10 shrink-0 place-items-center rounded-[11px] border border-[#229ED9]/35 bg-[#229ED9]/15 text-[#38bdf8]">
                <TelegramPaperPlaneIcon className="size-5" />
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[13px] font-medium text-fg">
                  Telegram
                </span>
                <span className="block truncate text-[11.5px] text-dim">
                  Try Bot in Chat
                </span>
              </span>
              <SfChevronRightIcon className="size-3.5 shrink-0 text-dim" aria-hidden="true" />
            </a>
          ) : (
            <Link
              href={telegramHref}
              role="menuitem"
              onClick={() => handleDocsHashNav("telegram-bot")}
              className="mt-0.5 flex items-center gap-3 rounded-[13px] p-2 no-underline transition-colors hover:bg-white/[.08]"
            >
              <span className="grid size-10 shrink-0 place-items-center rounded-[11px] border border-[#229ED9]/35 bg-[#229ED9]/15 text-[#38bdf8]">
                <TelegramPaperPlaneIcon className="size-5" />
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-[13px] font-medium text-fg">
                  Telegram
                </span>
                <span className="block truncate text-[11.5px] text-dim">
                  Try Bot in Chat
                </span>
              </span>
              <SfChevronRightIcon className="size-3.5 shrink-0 text-dim" aria-hidden="true" />
            </Link>
          )}
        </div>
      )}
    </div>
  );
}

export function VantageNav(_props: VantageNavProps) {
  const pathname = usePathname();
  const [homeSection, setHomeSection] = useState<HomeSection | null>("product");
  const navLockRef = useRef<{ key: HomeSection; until: number; startedAt: number } | null>(null);

  const isHome = pathname === "/";
  const isWorkbench = pathname.startsWith("/workbench");
  const isDocs = pathname.startsWith("/docs") || pathname.startsWith("/architecture");

  const activeKey: NavActiveKey | null = isWorkbench
    ? "launch"
    : isDocs
      ? "docs"
      : homeSection;

  useEffect(() => {
    if (!isHome) {
      navLockRef.current = null;
      return;
    }

    let rafId = 0;
    let lockTimer = 0;

    const evaluateSection = () => {
      rafId = 0;
      const now = performance.now();
      if (navLockRef.current && now < navLockRef.current.until) {
        const lockedKey = navLockRef.current.key;
        setHomeSection((prev) => (prev === lockedKey ? prev : lockedKey));
        return;
      }
      navLockRef.current = null;

      const howEl = document.getElementById("how-it-works");
      if (!howEl) return;
      const howSpacer =
        howEl.closest<HTMLElement>(".pin-spacer") ??
        howEl.querySelector<HTMLElement>(":scope > .pin-spacer");
      const rect = (howSpacer ?? howEl).getBoundingClientRect();
      const threshold = Math.max(160, Math.round(window.innerHeight * 0.35));

      let next: HomeSection | null;
      if (rect.top > threshold) {
        next = "product";
      } else if (rect.bottom > threshold) {
        next = "how";
      } else {
        next = null;
      }
      setHomeSection((prev) => (prev === next ? prev : next));
    };

    const scheduleEval = () => {
      if (rafId) return;
      rafId = window.requestAnimationFrame(evaluateSection);
    };

    const setNavLock = (key: HomeSection, durationMs: number) => {
      const now = performance.now();
      navLockRef.current = { key, until: now + durationMs, startedAt: now };
      setHomeSection(key);
      if (lockTimer) window.clearTimeout(lockTimer);
      lockTimer = window.setTimeout(() => {
        lockTimer = 0;
        if (navLockRef.current && performance.now() >= navLockRef.current.until) {
          navLockRef.current = null;
        }
        scheduleEval();
      }, durationMs + 20);
    };

    const initialHash = window.location.hash;
    if (initialHash === "#how-it-works") {
      setNavLock("how", 1400);
    } else if (initialHash === "#product") {
      setNavLock("product", 1400);
    }

    const onManualInput = () => {
      if (navLockRef.current && performance.now() - navLockRef.current.startedAt > 150) {
        navLockRef.current = null;
        if (lockTimer) {
          window.clearTimeout(lockTimer);
          lockTimer = 0;
        }
        scheduleEval();
      }
    };

    const onSectionNavigate = (ev: Event) => {
      const customEv = ev as CustomEvent<{ id?: string }>;
      const id = customEv.detail?.id;
      if (id === "how-it-works") {
        setNavLock("how", 1250);
      } else if (id === "product") {
        setNavLock("product", 1250);
      }
    };

    const ro = new ResizeObserver(scheduleEval);
    ro.observe(document.body);

    evaluateSection();
    window.addEventListener("scroll", scheduleEval, { passive: true });
    window.addEventListener("resize", scheduleEval, { passive: true });
    window.addEventListener("wheel", onManualInput, { passive: true });
    window.addEventListener("touchstart", onManualInput, { passive: true });
    window.addEventListener("vantage:section-navigate", onSectionNavigate);
    window.addEventListener("vantage:layout-refresh", scheduleEval);

    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      if (lockTimer) window.clearTimeout(lockTimer);
      ro.disconnect();
      window.removeEventListener("scroll", scheduleEval);
      window.removeEventListener("resize", scheduleEval);
      window.removeEventListener("wheel", onManualInput);
      window.removeEventListener("touchstart", onManualInput);
      window.removeEventListener("vantage:section-navigate", onSectionNavigate);
      window.removeEventListener("vantage:layout-refresh", scheduleEval);
    };
  }, [isHome]);

  function handleSectionClick(
    e: React.MouseEvent<HTMLAnchorElement>,
    key: "product" | "how",
    sectionId: string,
  ) {
    if (!isHome) return;
    e.preventDefault();
    const now = performance.now();
    navLockRef.current = { key, until: now + 1250, startedAt: now };
    setHomeSection(key);
    void scrollToSection(sectionId);
  }

  const internalItems = [
    {
      id: "product",
      key: "product" as const,
      href: isHome ? "#product" : "/#product",
      sectionId: "product",
      label: "Product",
      active: isHome && activeKey === "product",
      Icon: ProductSfIcon,
    },
    {
      id: "how-it-works",
      key: "how" as const,
      href: isHome ? "#how-it-works" : "/#how-it-works",
      sectionId: "how-it-works",
      label: "How it works",
      active: isHome && activeKey === "how",
      Icon: HowItWorksSfIcon,
    },
    {
      id: "docs",
      key: "docs" as const,
      href: "/docs",
      sectionId: null,
      label: "Docs",
      active: activeKey === "docs",
      Icon: DocsSfIcon,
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

          {/* Desktop centered floating glass nav pill */}
          <ul className="hidden items-center gap-0.5 rounded-full border border-white/[.08] bg-gradient-to-b from-white/[.07] to-white/[.02] p-1 shadow-[inset_0_1px_0_rgba(255,255,255,.08),0_10px_30px_rgba(0,0,0,.45)] md:flex xl:absolute xl:left-1/2 xl:-translate-x-1/2">
            {internalItems.map((item) => {
              const Icon = item.Icon;
              return (
                <li key={item.id}>
                  <Link
                    href={item.href}
                    aria-current={item.active ? "page" : undefined}
                    onClick={
                      item.sectionId
                        ? (e) => handleSectionClick(e, item.key, item.sectionId)
                        : undefined
                    }
                    className={`flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-1.5 text-[12.5px] no-underline transition-colors lg:px-3.5 lg:text-[13px] ${
                      item.active
                        ? "bg-white/[0.11] text-[#FF5A33] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]"
                        : "text-white/65 hover:text-white/90"
                    }`}
                  >
                    <Icon className="size-[15px] shrink-0" />
                    <span>{item.label}</span>
                  </Link>
                </li>
              );
            })}
            <li>
              <a
                href="https://github.com/wakhidpangestu/vantage-subnet"
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-1.5 text-[12.5px] text-white/65 no-underline transition-colors hover:text-white/90 lg:px-3.5 lg:text-[13px]"
              >
                <GitHubGlyph className="size-[14px] shrink-0" />
                <span>GitHub</span>
              </a>
            </li>
          </ul>

          {/* Mobile top-right Try CTA */}
          <div className="flex shrink-0 items-center md:hidden">
            <TryDropdown pathname={pathname} compact />
          </div>

          {/* Desktop/Tablet right-side CTAs: Try + Launch app */}
          <div className="hidden shrink-0 items-center gap-1.5 md:flex lg:gap-2">
            <TryDropdown pathname={pathname} />
            <Link
              href="/workbench?tab=inspector"
              aria-current={activeKey === "launch" ? "page" : undefined}
              className={`group hdr-pill no-underline md:!px-3 md:text-[12.5px] lg:!px-[14px] lg:text-[13px] ${
                activeKey === "launch" ? "hdr-pill-orange font-medium" : "lit"
              }`}
            >
              <VantageMark
                size={15}
                dotColor={activeKey === "launch" ? "#FFFFFF" : undefined}
                className={`transition-transform duration-500 group-hover:scale-110 group-hover:rotate-[12deg] motion-reduce:transition-none ${
                  activeKey === "launch" ? "text-[#0B0B0D]" : "text-white"
                }`}
              />
              <span>Launch app</span>
              <SfChevronRightIcon
                className={`size-3 ${activeKey === "launch" ? "text-[#0B0B0D]/80" : "text-dim"}`}
                aria-hidden="true"
              />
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
                onClick={
                  item.sectionId
                    ? (e) => handleSectionClick(e, item.key, item.sectionId)
                    : undefined
                }
                className={`flex h-[48px] flex-col items-center justify-center gap-1 rounded-full px-1 no-underline transition-colors ${
                  item.active
                    ? "bg-white/[0.11] text-[#FF5A33] shadow-[inset_0_1px_0_rgba(255,255,255,0.16)]"
                    : "text-white/65 hover:text-white/90"
                }`}
              >
                <Icon className="size-[18px] shrink-0" />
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
            className="flex h-[48px] flex-col items-center justify-center gap-1 rounded-full px-1 text-white/65 no-underline transition-colors hover:text-white/90"
          >
            <GitHubGlyph className="size-[17px] shrink-0" />
            <span className="whitespace-nowrap text-[10px] font-medium leading-none tracking-[-0.01em]">
              GitHub
            </span>
          </a>
        </nav>

        <Link
          href="/workbench?tab=inspector"
          aria-label="Launch App"
          title="Launch App"
          aria-current={activeKey === "launch" ? "page" : undefined}
          className={`pointer-events-auto grid size-[56px] shrink-0 place-items-center rounded-full no-underline transition-transform active:scale-95 ${
            activeKey === "launch"
              ? "border border-white/25 bg-[#FF451A] shadow-[inset_0_1px_0_rgba(255,255,255,0.35),0_10px_28px_-6px_rgba(255,69,26,0.55)]"
              : "ios-liquid-glass"
          }`}
        >
          <VantageMark
            size={22}
            dotColor={activeKey === "launch" ? "#FFFFFF" : undefined}
            className={activeKey === "launch" ? "text-[#0B0B0D]" : "text-white"}
          />
        </Link>
      </div>
    </>
  );
}
