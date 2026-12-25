"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  SfCheckCircleIcon,
  SfChevronDownIcon,
  SfClockIcon,
  SfListIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import { useHealth, useLiveData } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import {
  type EconomicsSummary,
  FALLBACK_ECONOMICS,
  fetchEconomicsWithFallback,
} from "@/lib/economics";
import { DOC_GROUPS, DOC_PAGES, type DocPageSpec } from "@/lib/vantage-docs";
import { VantageNav } from "@/components/VantageNav";
import { VantageFooter } from "@/components/VantageFooter";
import { PipelineGraph } from "@/components/motion/PipelineGraph";
import { DeveloperConsolePanel } from "@/components/DeveloperConsolePanel";
import { ExtensionAndMcpPanel } from "@/components/ExtensionAndMcpPanel";

const VERIFIED_LIVE_ITEMS = [
  "vantage-tlsn (2PC-TLS, tlsn 0.1.0-beta.1) + PBQC RTT: built and tested, not used in a NetUID 682 round yet. Rust miners and validators can notarize and score redacted <32 KB .presentation.tlsn witnesses (plus POST /v1/witness/tlsn/verify), bounded by 200 km/ms PBQC RTT (<= 25 ms) with one US-DC baseline against home regions (designed for 7, one has run), with fips204 ML-DSA-65 + Ed25519 internal inter-node signing.",
  "Bittensor Finney Testnet NetUID 682 Mechanism v2 + Residential CGNAT settlement of Dec 15, 2026 (last_step 8,664,943, head_block 8,664,964, LiquidAlphaOn=True, CommitReveal=True [period=1], Yuma=3, WeightsVersion=2010: Residential CGNAT UID 4 [AS142319, 1.0x via vantage relay] = 0.828061 [82.81%, 122.2236 TAO-alpha], Validator #1 + reserve_burn_uid UID 0 = 0.085161 [8.52% reserve burn, 160.1710 TAO-alpha], Azure Indonesia UID 6 [0.25x] = 0.083528, Azure HK UID 7 [0.25x] = 0.003220; 9 live blind canaries; Epoch 43 80.33% reserve-burn fallback).",
  "Hybrid Rust-First 3-Tier Runtime: Tier-0 revm 43.0.3 (EVM) + LiteSVM 0.18.4 (Solana) state-diff, Tier-1 rquickjs 0.15 (2 MiB QuickJS) + EIP-6963 honey-wallet + tract-onnx 0.23 origin signal, and Tier-2 UID 10001 Playwright BrowserPool (Lightpanda CDP-compatible, 18 iptables + 16 ip6tables OUTPUT rules, -53.5% peak RSS).",
  "CGNAT Outbound Pull Relay (vantage relay, vantage miner --relay-url, subnet/relay.py with strict miner_uid_bindings, E2E geo_score = 1.0), Subtensor EVM Testnet VantageThreatRegistry.sol v3 (0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F, Chain ID 945), and MCP Server (vantage_verify_tx).",
  "Empirical Corpus & CI Matrix: Live Top-20 DeFi (20/20 HTTP 200, 110 external JS, 240.40 ms p50 / 2,609.96 ms p95, 0/20 [0.0%] live DeFi FPR) + 20/20 held-out synthetic kit-pattern recall (F1 = 1.0), offline make prove-mechanism (16/16 attacks neutralized, 0 / 1,000,000 Py/Rust/TS drift), upgraded MV3 extension + @vantage_subnet_bot Telegram Guard, 77/77 Foundry tests, and 854 unique automated tests across 6 CI jobs.",
];

const PHASE4_ROADMAP_ITEMS = [
  "Core Library Primitive (Unit-Tested in vantage-core, Phase 4 Wire-Up): 4-leaf TranscriptCommitment Merkle runtime wire-up (blinded_prefix_nullifier is already wired in witness servers).",
  "TLSNotary witnesses from the Python miner and Phase 4 mainnet selective vantage-tlsn escalation for disputed high-value verdicts (Rust miners produce them; both Rust and Python validators verify and score them).",
  "zkVM STARK proofs (SP1 / RISC Zero) + Noir /24 set-membership proofs for verifiable consensus.",
  "Permissionless ZK verifier upgrade to VantageThreatRegistry removing trusted relayer assumptions.",
  "Gate 4 web portal runs 24/7 at https://vantage-subnet.vercel.app (live_gateway when the Azure gateway answers, live_finney_rpc + Dec 15 fallback snapshot when it does not); Gate 3 single-region Residential CGNAT (APAC-ID UID 4 1.0x vs 0.25x cloud) is proven live on-chain, while multi-region community residential expansion (LATAM-BR, EU-DE, etc.) and live x402 commercial billing (live_billing_enabled: false) remain planned.",
];

function resolvePageFromHash(hash: string, fallbackId: string = DOC_PAGES[0].id): string {
  const safeFallback = DOC_PAGES.some((p) => p.id === fallbackId)
    ? fallbackId
    : DOC_PAGES[0].id;
  const clean = hash.replace(/^#/, "").trim().toLowerCase();
  if (!clean) return safeFallback;
  const direct = DOC_PAGES.find(
    (p) => p.id === clean || p.aliases?.includes(clean),
  );
  return direct ? direct.id : safeFallback;
}

function DocsNavList({
  activeId,
  onSelect,
}: {
  activeId: string;
  onSelect: (id: string) => void;
}) {
  return (
    <nav aria-label="Docs" className="flex flex-col gap-5">
      {DOC_GROUPS.map((group) => {
        const items = DOC_PAGES.filter((p) => p.group === group);
        return (
          <div key={group}>
            <p className="mb-1.5 px-2.5 text-[13px] font-medium text-fg">{group}</p>
            <ul className="flex flex-col gap-0.5">
              {items.map((item) => {
                const active = item.id === activeId;
                return (
                  <li key={item.id}>
                    <a
                      href={`#${item.id}`}
                      aria-current={active ? "page" : undefined}
                      onClick={(e) => {
                        e.preventDefault();
                        onSelect(item.id);
                      }}
                      className={`block rounded-tile px-2.5 py-1.5 text-[13.5px] no-underline transition-colors ${
                        active
                          ? "bg-white/[.07] text-fg"
                          : "text-muted hover:text-fg"
                      }`}
                    >
                      {item.title}
                    </a>
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
    </nav>
  );
}

function DocsBottomLinks() {
  return (
    <div className="flex flex-col gap-0.5 border-t border-border pt-4">
      <Link
        href="/workbench?tab=inspector"
        className="flex items-center gap-2.5 rounded-tile px-2.5 py-1.5 text-[13.5px] text-muted no-underline transition-colors hover:text-fg"
      >
        <svg viewBox="0 0 16 16" aria-hidden="true" className="size-3.5 flex-none" fill="none" stroke="currentColor" strokeWidth="1.5">
          <path d="M2.5 3.5h11v9h-11zM5.5 6.5L7.5 8l-2 1.5M8.5 9.5h2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <span>Open Workbench</span>
      </Link>
      <a
        href="https://github.com/wakhidpangestu/vantage-subnet"
        target="_blank"
        rel="noopener noreferrer"
        className="flex items-center gap-2.5 rounded-tile px-2.5 py-1.5 text-[13.5px] text-muted no-underline transition-colors hover:text-fg"
      >
        <svg viewBox="0 0 16 16" aria-hidden="true" className="size-3.5 flex-none" fill="currentColor">
          <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
        </svg>
        <span>Star on GitHub</span>
      </a>
    </div>
  );
}

function SearchTrigger({ onOpen }: { onOpen: () => void }) {
  return (
    <button
      type="button"
      onClick={onOpen}
      className="flex min-h-[46px] w-full items-center gap-2.5 rounded-tile border border-border bg-inset px-3.5 text-left text-[14px] text-dim transition-colors hover:border-border-strong"
    >
      <svg aria-hidden="true" viewBox="0 0 16 16" className="size-4 flex-none" fill="none" stroke="currentColor" strokeWidth="1.6">
        <circle cx="7" cy="7" r="4.5" />
        <path d="M10.5 10.5L14 14" strokeLinecap="round" />
      </svg>
      <span className="flex-1">Search docs</span>
      <kbd className="rounded-[5px] border border-white/[.08] bg-white/[.04] px-1.5 py-0.5 font-mono text-[11px] text-muted">
        ⌘K
      </kbd>
    </button>
  );
}

export function VantageDocsShell({
  defaultPageId = DOC_PAGES[0].id,
}: {
  defaultPageId?: string;
} = {}) {
  const health = useHealth();
  const { telemetry } = useLiveData(0);
  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  const resolvedDefault = DOC_PAGES.some((p) => p.id === defaultPageId)
    ? defaultPageId
    : DOC_PAGES[0].id;
  const [activeId, setActiveId] = useState<string>(resolvedDefault);
  const [highlightInstall, setHighlightInstall] = useState(false);
  const [economics, setEconomics] = useState<EconomicsSummary>(FALLBACK_ECONOMICS);
  const [query, setQuery] = useState("");
  const [hitIdx, setHitIdx] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const syncHash = () => {
      const hash = window.location.hash;
      const nextId = resolvePageFromHash(hash, resolvedDefault);
      setActiveId(nextId);
      const isExtHash =
        hash === "#chrome-mv3-rpc-guard" || hash === "#rpc-guard" || hash === "#mcp";
      setHighlightInstall(isExtHash);
      if (isExtHash) {
        window.requestAnimationFrame(() => {
          const el = document.getElementById("chrome-mv3-rpc-guard-install");
          el?.scrollIntoView({ behavior: "smooth", block: "center" });
        });
      } else if (hash === "#telegram-bot") {
        window.requestAnimationFrame(() => {
          const el = document.getElementById("telegram-bot");
          el?.scrollIntoView({ behavior: "smooth", block: "center" });
        });
      }
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, [resolvedDefault]);

  useEffect(() => {
    const controller = new AbortController();
    void fetchEconomicsWithFallback(controller.signal).then((data) => {
      if (!controller.signal.aborted) setEconomics(data);
    });
    return () => controller.abort();
  }, []);

  const openSearch = useCallback(() => {
    setMobileMenuOpen(false);
    setQuery("");
    setHitIdx(0);
    const dlg = dialogRef.current;
    if (dlg && !dlg.open) {
      dlg.showModal();
      window.requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, []);

  const closeSearch = useCallback(() => {
    const dlg = dialogRef.current;
    if (dlg?.open) dlg.close();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && mobileMenuOpen) {
        setMobileMenuOpen(false);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (dialogRef.current?.open) closeSearch();
        else openSearch();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [openSearch, closeSearch, mobileMenuOpen]);

  const selectPage = useCallback((id: string) => {
    setActiveId(id);
    setMobileMenuOpen(false);
    if (typeof window !== "undefined") {
      window.history.replaceState(null, "", `#${id}`);
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }, []);

  const searchHits = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return DOC_PAGES;
    return DOC_PAGES.filter(
      (p) =>
        p.title.toLowerCase().includes(q) ||
        p.group.toLowerCase().includes(q) ||
        p.lead.toLowerCase().includes(q) ||
        p.blocks.some(
          (b) =>
            b.heading?.toLowerCase().includes(q) ||
            b.paragraphs?.some((t) => t.toLowerCase().includes(q)),
        ),
    );
  }, [query]);

  useEffect(() => {
    setHitIdx(0);
  }, [query]);

  const activeIdx = Math.max(
    0,
    DOC_PAGES.findIndex((p) => p.id === activeId),
  );
  const page: DocPageSpec = DOC_PAGES[activeIdx] ?? DOC_PAGES[0];
  const prevPage = activeIdx > 0 ? DOC_PAGES[activeIdx - 1] : null;
  const nextPage = activeIdx < DOC_PAGES.length - 1 ? DOC_PAGES[activeIdx + 1] : null;

  return (
    <div className="min-h-full bg-[#050506] text-fg">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <div
        data-tone="architecture"
        className="mx-auto flex max-w-[1240px] flex-col px-4 pt-5 md:px-6 md:pt-8 lg:flex-row lg:gap-14 lg:pt-10"
      >
        {/* Left Sticky Docs Sidebar */}
        <aside className="sticky top-6 hidden max-h-[calc(100dvh-48px)] w-[260px] flex-none flex-col gap-5 overflow-y-auto pb-6 lg:flex">
          <SearchTrigger onOpen={openSearch} />
          <DocsNavList activeId={page.id} onSelect={selectPage} />
          <DocsBottomLinks />
        </aside>

        {/* Mobile Docs Search + Compact Contents Bar */}
        <div className="mb-5 flex flex-col gap-2.5 lg:hidden">
          <SearchTrigger onOpen={openSearch} />
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            aria-expanded={mobileMenuOpen}
            aria-controls="docs-mobile-drawer"
            aria-haspopup="dialog"
            data-testid="docs-mobile-contents-trigger"
            className="flex h-11 w-full cursor-pointer items-center justify-between gap-3 rounded-tile border border-border bg-inner-grad px-3.5 text-left text-[13.5px] transition-colors hover:border-border-strong"
          >
            <span className="flex min-w-0 items-center gap-2">
              <SfListIcon className="size-4 flex-none text-dim" aria-hidden="true" />
              <span className="shrink-0 text-dim">Contents</span>
              <span aria-hidden="true" className="text-white/25">
                /
              </span>
              <span className="truncate font-medium text-fg">{page.title}</span>
            </span>
            <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-white/[.08] bg-white/[.04] px-2 py-0.5 text-[11.5px] text-muted">
              <span>Menu</span>
              <SfChevronDownIcon className="size-3.5 text-dim" aria-hidden="true" />
            </span>
          </button>
        </div>

        {/* Central Editorial Article Column */}
        <main id="main-content" className="min-w-0 flex-1 scroll-mt-24">
          <article className="min-w-0 max-w-[720px] pb-12 md:pb-16">
            <h1 className="text-[clamp(28px,3vw,36px)] leading-tight font-medium tracking-[-0.02em] text-fg">
              {page.title}
            </h1>
            <p className="mt-2 text-[17px] leading-relaxed text-dim">{page.lead}</p>

            <div className="mt-8 flex flex-col gap-5">
              {page.blocks.map((block, bIdx) => (
                <React.Fragment key={`${page.id}-${bIdx}`}>
                  {block.heading && (
                    <h2 className="scroll-mt-24 pt-6 text-[21px] font-medium tracking-[-0.01em] text-fg">
                      {block.heading}
                    </h2>
                  )}

                  {block.paragraphs?.map((text, pIdx) => (
                    <p key={pIdx} className="text-[15px] leading-[1.75] text-body">
                      {text}
                    </p>
                  ))}

                  {block.bullets && (
                    <ul className="flex flex-col gap-2 text-[15px] leading-[1.7] text-body">
                      {block.bullets.map((bullet, idx) => (
                        <li key={idx} className="flex gap-3">
                          <span className="mt-[0.7em] size-1 flex-none rounded-full bg-white/35" />
                          <span>
                            {bullet.lead && (
                              <strong className="font-medium text-fg">{bullet.lead} </strong>
                            )}
                            {bullet.text}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}

                  {block.codeBlock && (
                    <figure className="overflow-hidden rounded-card border border-border bg-[#0b0b0d] shadow-float">
                      <div className="flex items-center justify-between border-b border-border px-4 py-2.5 font-mono text-[12px] text-dim">
                        <span className="text-fg">{block.codeBlock.title}</span>
                        <span>{block.codeBlock.language}</span>
                      </div>
                      <pre className="overflow-x-auto p-4 font-mono text-[12.5px] leading-[1.7] text-body">
                        <code>{block.codeBlock.code}</code>
                      </pre>
                      <figcaption className="border-t border-border px-4 py-2.5 text-[13px] leading-normal text-dim">
                        {block.codeBlock.caption}
                      </figcaption>
                    </figure>
                  )}

                  {block.metrics && (
                    <figure className="overflow-hidden rounded-card border border-border bg-[#0b0b0d] shadow-float">
                      <div className="divide-y divide-border">
                        {block.metrics.rows.map((row) => (
                          <div
                            key={row.label}
                            className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-[13px]"
                          >
                            <div className="min-w-0">
                              <div className="font-medium text-fg">{row.label}</div>
                              <div className="text-[12px] text-dim">{row.note}</div>
                            </div>
                            <span
                              className={`shrink-0 font-mono text-[13px] font-medium ${
                                row.tone === "green"
                                  ? "text-green"
                                  : row.tone === "red"
                                    ? "text-red"
                                    : row.tone === "yellow"
                                      ? "text-yellow"
                                      : "text-fg"
                              }`}
                            >
                              {row.value}
                            </span>
                          </div>
                        ))}
                      </div>
                      <figcaption className="border-t border-border px-4 py-2.5 text-[13px] leading-normal text-dim">
                        {block.metrics.caption}
                      </figcaption>
                    </figure>
                  )}

                  {block.figureKind === "pipeline" && (
                    <figure className="overflow-hidden rounded-card border border-border bg-[#0b0b0d] shadow-float">
                      <PipelineGraph />
                      <figcaption className="border-t border-border px-4 py-2.5 text-[13px] leading-normal text-dim">
                        Hybrid Rust-first execution pipeline from SSRF-pinned fetch to pre-click -32000 RPC block.
                      </figcaption>
                    </figure>
                  )}

                  {block.figureKind === "developer_console" && (
                    <DeveloperConsolePanel />
                  )}

                  {block.figureKind === "extension_mcp" && (
                    <ExtensionAndMcpPanel highlighted={highlightInstall} />
                  )}

                  {block.figureKind === "economics" && (
                    <figure className="overflow-hidden rounded-card border border-border bg-[#0b0b0d] shadow-float">
                      <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:divide-x">
                        <div className="p-4">
                          <div className="text-[12px] text-dim">Fixed Gateway Ops</div>
                          <div className="mt-1 font-mono text-[20px] font-semibold text-fg tabular-nums">
                            ${economics.fixedOpsUsdMo.toLocaleString()}/mo
                          </div>
                          <div className="mt-1 text-[12px] text-muted">
                            Covered first before surplus split
                          </div>
                        </div>
                        <div className="p-4">
                          <div className="text-[12px] text-dim">Break-Even MRR</div>
                          <div className="mt-1 font-mono text-[20px] font-semibold text-fg tabular-nums">
                            ${economics.netSurplusBepMrrUsd.toLocaleString()}/mo
                          </div>
                          <div className="mt-1 font-mono text-[12px] text-muted tabular-nums">
                            {economics.bepScansMo.toLocaleString()} scans/mo
                          </div>
                        </div>
                        <div className="p-4">
                          <div className="text-[12px] text-dim">Net Surplus Policy</div>
                          <div className="mt-1 font-mono text-[20px] font-semibold text-green tabular-nums">
                            {Math.round(economics.revenueSplit.buybackLockDtaoAlpha * 100)}/
                            {Math.round(economics.revenueSplit.activePoolBonus * 100)}/
                            {Math.round(economics.revenueSplit.protocolTreasury * 100)}
                          </div>
                          <div className="mt-1 text-[12px] text-muted">
                            dTAO lock / active bonus / treasury
                          </div>
                        </div>
                        <div className="p-4">
                          <div className="text-[12px] text-dim">Local Demo Metering</div>
                          <div className="mt-1 font-mono text-[20px] font-semibold text-fg tabular-nums">
                            {economics.defaultApiCredits.toLocaleString()} credits
                          </div>
                          <div className="mt-1 font-mono text-[12px] text-muted tabular-nums">
                            live_billing_enabled: {String(economics.liveBillingEnabled)}
                          </div>
                        </div>
                      </div>
                      <figcaption className="border-t border-border px-4 py-2.5 text-[13px] leading-normal text-dim">
                        GET /v1/economics reference ({economics.billingStatus}).
                      </figcaption>
                    </figure>
                  )}

                  {block.figureKind === "comparison" && (
                    <figure className="overflow-hidden rounded-card border border-border bg-[#0b0b0d] shadow-float">
                      <div className="grid grid-cols-1 divide-y divide-border md:grid-cols-2 md:divide-x md:divide-y-0">
                        <div className="p-5">
                          <div className="flex items-center justify-between border-b border-border pb-3">
                            <span className="text-[14px] font-medium text-fg">
                              Built and tested
                            </span>
                            <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[11px] text-green">
                              CHECKPOINT #2
                            </span>
                          </div>
                          <ul className="mt-3 space-y-2.5 text-[13px] leading-relaxed text-body">
                            {VERIFIED_LIVE_ITEMS.map((item) => (
                              <li key={item} className="flex items-start gap-2">
                                <SfCheckCircleIcon className="mt-0.5 size-4 shrink-0 text-green" aria-hidden="true" />
                                <span>{item}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                        <div className="p-5">
                          <div className="flex items-center justify-between border-b border-border pb-3">
                            <span className="text-[14px] font-medium text-fg">
                              Phase 4 Mainnet Roadmap
                            </span>
                            <span className="rounded-chip border border-yellow/35 bg-yellow/[.08] px-2 py-0.5 font-mono text-[11px] text-yellow">
                              ROADMAP
                            </span>
                          </div>
                          <ul className="mt-3 space-y-2.5 text-[13px] leading-relaxed text-muted">
                            {PHASE4_ROADMAP_ITEMS.map((item) => (
                              <li key={item} className="flex items-start gap-2">
                                <SfClockIcon className="mt-0.5 size-4 shrink-0 text-yellow" aria-hidden="true" />
                                <span>{item}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      </div>
                      <figcaption className="border-t border-border px-4 py-2.5 text-[13px] leading-normal text-dim">
                        Strict separation between verified Checkpoint #2 capabilities and future Phase 4 Mainnet R&amp;D.
                      </figcaption>
                    </figure>
                  )}
                </React.Fragment>
              ))}
            </div>

            {/* Previous & Next Page Cards */}
            <nav
              aria-label="Previous and next page"
              className="mt-14 grid gap-3 border-t border-border pt-8 sm:grid-cols-2"
            >
              {prevPage ? (
                <a
                  href={`#${prevPage.id}`}
                  onClick={(e) => {
                    e.preventDefault();
                    selectPage(prevPage.id);
                  }}
                  className="rounded-inner border border-border px-4 py-3.5 no-underline transition-colors hover:border-border-strong"
                >
                  <span className="font-mono text-[11px] tracking-[0.08em] text-dim uppercase">
                    ← Previous
                  </span>
                  <span className="mt-1 block text-[14.5px] text-fg">{prevPage.title}</span>
                </a>
              ) : (
                <span />
              )}

              {nextPage ? (
                <a
                  href={`#${nextPage.id}`}
                  onClick={(e) => {
                    e.preventDefault();
                    selectPage(nextPage.id);
                  }}
                  className="rounded-inner border border-border px-4 py-3.5 text-right no-underline transition-colors hover:border-border-strong"
                >
                  <span className="font-mono text-[11px] tracking-[0.08em] text-dim uppercase">
                    Next →
                  </span>
                  <span className="mt-1 block text-[14.5px] text-fg">{nextPage.title}</span>
                </a>
              ) : (
                <span />
              )}
            </nav>
          </article>
        </main>
      </div>

      <VantageFooter engineLabel={runtime.label} showCta={false} />

      {/* Mobile Docs Contents Overlay Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-[60] flex items-start justify-center p-3 pt-[max(14px,env(safe-area-inset-top))] lg:hidden">
          <div
            aria-hidden="true"
            onClick={() => setMobileMenuOpen(false)}
            className="fixed inset-0 bg-black/75 backdrop-blur-sm"
          />
          <div
            id="docs-mobile-drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Docs navigation"
            className="relative z-10 flex max-h-[calc(100dvh-28px)] w-full max-w-[440px] flex-col overflow-hidden rounded-[22px] border border-white/[.12] bg-[#0e0e11]/95 shadow-[0_24px_80px_rgba(0,0,0,0.85)] backdrop-blur-xl"
          >
            <div className="flex items-center justify-between gap-3 border-b border-white/[.08] px-4 py-3.5">
              <div className="min-w-0">
                <div className="text-[11px] font-medium tracking-[0.06em] text-dim uppercase">
                  Docs Contents
                </div>
                <div className="truncate text-[14px] font-medium text-fg">{page.title}</div>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close docs menu"
                className="grid size-8 shrink-0 cursor-pointer place-items-center rounded-full border border-white/[.1] bg-white/[.05] text-muted transition-colors hover:text-fg"
              >
                <SfXIcon className="size-4" aria-hidden="true" />
              </button>
            </div>
            <div className="flex flex-col gap-5 overflow-y-auto overscroll-contain px-2.5 py-4 pb-6">
              <DocsNavList activeId={page.id} onSelect={selectPage} />
              <DocsBottomLinks />
            </div>
          </div>
        </div>
      )}

      {/* Interactive ⌘K Docs Search Dialog */}
      <dialog
        ref={dialogRef}
        aria-label="Search docs"
        onClick={(e) => {
          if (e.target === dialogRef.current) closeSearch();
        }}
        className="m-auto mt-[14vh] w-[min(720px,calc(100vw-32px))] overflow-hidden rounded-card border border-border bg-card-grad p-0 text-fg shadow-float backdrop:bg-black/60 backdrop:backdrop-blur-[3px]"
      >
        <label className="flex items-center gap-3 border-b border-border px-4">
          <svg
            aria-hidden="true"
            viewBox="0 0 16 16"
            className="size-4 flex-none text-dim"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
          >
            <circle cx="7" cy="7" r="4.5" />
            <path d="M10.5 10.5L14 14" strokeLinecap="round" />
          </svg>
          <input
            ref={inputRef}
            placeholder="Search docs..."
            aria-label="Search docs"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setHitIdx((i) => Math.min(searchHits.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setHitIdx((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter" && searchHits[hitIdx]) {
                e.preventDefault();
                selectPage(searchHits[hitIdx].id);
                closeSearch();
              }
            }}
            className="h-12 min-h-[48px] min-w-0 flex-1 bg-transparent text-[16px] text-fg outline-none placeholder:text-dim sm:text-[15px]"
          />
          {query.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setQuery("");
                inputRef.current?.focus();
              }}
              aria-label="Clear docs search"
              className="inline-flex size-7 shrink-0 items-center justify-center rounded-full text-dim transition-colors hover:bg-white/[.08] hover:text-fg"
            >
              <SfXIcon className="size-3.5" aria-hidden="true" />
            </button>
          )}
        </label>

        <ul className="max-h-[min(440px,55vh)] overflow-y-auto p-2">
          {searchHits.length === 0 ? (
            <li className="px-3 py-6 text-center text-[13.5px] text-dim">
              No matching documentation pages.
            </li>
          ) : (
            searchHits.map((hit, idx) => (
              <li key={hit.id}>
                <button
                  type="button"
                  data-hit={idx}
                  onMouseEnter={() => setHitIdx(idx)}
                  onClick={() => {
                    selectPage(hit.id);
                    closeSearch();
                  }}
                  className={`flex w-full items-center gap-3 rounded-tile px-3 py-2 text-left transition-colors ${
                    idx === hitIdx ? "bg-white/[.07]" : "hover:bg-white/[.04]"
                  }`}
                >
                  <svg
                    aria-hidden="true"
                    viewBox="0 0 16 16"
                    className="size-4 flex-none text-dim"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.3"
                  >
                    <path d="M4 1.5h5.5L12.5 4.5v10h-8.5zM9.5 1.5v3h3M6 8h5M6 11h4" />
                  </svg>
                  <span className="min-w-0 truncate text-[14.5px] text-fg">{hit.title}</span>
                  <span className="ml-auto shrink-0 truncate text-[13px] text-dim">{hit.group}</span>
                </button>
              </li>
            ))
          )}
        </ul>

        <div className="flex items-center justify-end gap-2 border-t border-border px-4 py-2.5 text-[12.5px] text-dim">
          <kbd className="rounded-[5px] border border-white/[.08] bg-white/[.04] px-1.5 py-0.5 font-mono text-[11px] text-muted">
            Enter
          </kbd>
          <span className="mr-2">Open</span>
          <kbd className="rounded-[5px] border border-white/[.08] bg-white/[.04] px-1.5 py-0.5 font-mono text-[11px] text-muted">
            Esc
          </kbd>
          <span className="mr-2">Close</span>
          <kbd className="rounded-[5px] border border-white/[.08] bg-white/[.04] px-1.5 py-0.5 font-mono text-[11px] text-muted">
            ↑↓
          </kbd>
          <span>Move</span>
        </div>
      </dialog>
    </div>
  );
}
