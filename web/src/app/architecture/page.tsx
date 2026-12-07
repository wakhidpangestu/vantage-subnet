"use client";

import React, { useState } from "react";
import { Search } from "lucide-react";
import { useHealth, useLiveData } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageNav } from "@/components/VantageNav";
import { ArchitectureOverview } from "@/components/ArchitectureOverview";
import { VantageFooter } from "@/components/VantageFooter";

interface DocNavItem {
  href: string;
  label: string;
}

interface DocNavGroup {
  group: string;
  items: readonly DocNavItem[];
}

const DOC_NAV_GROUPS: readonly DocNavGroup[] = [
  {
    group: "Start here",
    items: [
      { href: "#overview", label: "What is Vantage?" },
      { href: "#pipeline", label: "Execution pipeline" },
    ],
  },
  {
    group: "Protocol",
    items: [
      { href: "#runtime", label: "Runtime stack" },
      { href: "#math-registry", label: "Solidity & Yuma math" },
      { href: "#economics", label: "Unit economics" },
    ],
  },
  {
    group: "Readiness",
    items: [
      { href: "#security", label: "Checkpoint #2 vs Phase 4" },
      { href: "#faq", label: "Protocol FAQ" },
    ],
  },
];

export default function ArchitecturePage() {
  const health = useHealth();
  const { telemetry } = useLiveData(0);
  const [filterQuery, setFilterQuery] = useState("");
  const [activeHref, setActiveHref] = useState("#overview");

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  return (
    <div className="relative min-h-screen bg-[#0b0b0d] text-fg">
      <div aria-hidden="true" className="lp-backdrop" />
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content" className="mx-auto max-w-[1240px] px-4 py-10 md:px-6 md:py-12">
        <div className="grid grid-cols-1 gap-10 md:grid-cols-[230px_minmax(0,1fr)] md:gap-12">
          {/* Left Sticky Docs Sidebar matching luorasec.xyz/docs */}
          <aside className="hidden md:block">
            <div className="sticky top-8 space-y-6">
              <div className="flex h-9 items-center gap-2 rounded-tile border border-white/[.08] bg-[#131315] px-3">
                <Search className="size-3.5 shrink-0 text-dim" aria-hidden="true" />
                <input
                  aria-label="Filter docs navigation"
                  type="text"
                  value={filterQuery}
                  onChange={(e) => setFilterQuery(e.target.value)}
                  placeholder="Search docs"
                  className="min-w-0 flex-1 bg-transparent text-[13px] text-fg placeholder:text-dim focus:outline-none"
                />
                <span className="kbd">⌘K</span>
              </div>

              <nav aria-label="Architecture sections" className="space-y-6">
                {DOC_NAV_GROUPS.map((grp) => {
                  const filtered = grp.items.filter(
                    (it) =>
                      !filterQuery.trim() ||
                      it.label.toLowerCase().includes(filterQuery.toLowerCase()),
                  );
                  if (filtered.length === 0) return null;
                  return (
                    <div key={grp.group}>
                      <div className="px-2.5 text-[12px] font-medium text-fg">{grp.group}</div>
                      <ul className="mt-1.5 space-y-0.5">
                        {filtered.map((item) => {
                          const selected = activeHref === item.href;
                          return (
                            <li key={item.href}>
                              <a
                                href={item.href}
                                onClick={() => setActiveHref(item.href)}
                                className={`block rounded-tile px-2.5 py-2 text-[13.5px] no-underline transition-colors ${
                                  selected
                                    ? "bg-white/[.07] font-medium text-fg"
                                    : "text-muted hover:text-fg"
                                }`}
                              >
                                {item.label}
                              </a>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  );
                })}
              </nav>
            </div>
          </aside>

          {/* Right Editorial Docs Article Column */}
          <div className="min-w-0">
            <section id="overview" className="mb-10 scroll-mt-24">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h1 className="text-[32px] leading-[1.08] font-medium tracking-[-0.03em] text-fg sm:text-[40px]">
                  Hybrid Runtime &amp; Protocol
                </h1>
                <span className="hdr-pill sm font-mono text-[12px]">
                  <span className="size-1.5 rounded-full bg-green" />
                  {runtime.label}
                </span>
              </div>

              <p className="mt-2.5 text-[16px] text-dim sm:text-[18px]">
                How Vantage verifies geo-cloaked Web3 origins from residential exits down to -32000 RPC
                enforcement.
              </p>

              <p className="mt-5 max-w-[74ch] text-[15px] leading-relaxed text-body">
                Deterministic Rust hot path with hybrid PQC (<code className="font-mono text-[13px] text-fg">Ed25519 + ML-DSA-65</code>), PBQC relativistic RTT
                bounding (<code className="font-mono text-[13px] text-fg">200 km/ms</code>), zkTLS-ready 4-leaf Merkle commitments, Bittensor v11
                Commit-Reveal v3 on <code className="font-mono text-[13px] text-fg">NetUID 682</code>, and O(1) Solidity commitments.
              </p>

              {/* Mobile quick jump pills */}
              <div className="mt-5 flex gap-1.5 overflow-x-auto pb-1 md:hidden">
                {DOC_NAV_GROUPS.flatMap((g) => g.items).map((pill) => (
                  <a
                    key={pill.href}
                    href={pill.href}
                    onClick={() => setActiveHref(pill.href)}
                    className="shrink-0 rounded-full border border-white/[.08] bg-inset px-3 py-1.5 text-[12px] text-muted no-underline hover:text-fg"
                  >
                    {pill.label}
                  </a>
                ))}
              </div>
            </section>

            <ArchitectureOverview embedded />
          </div>
        </div>
      </main>

      <VantageFooter
        engineLabel={runtime.label}
        showCta
        ctaHeading="Test the subnet live in the workbench."
        ctaDescription="Probe cloaked local kits, inspect miner quorum attestations, stress-test Yuma CRv3 weights, and verify -32000 RPC blocks."
        primaryCtaLabel="Open Workbench"
        primaryCtaHref="/workbench"
        secondaryCtaLabel="Back to Overview"
        secondaryCtaHref="/"
      />
    </div>
  );
}
