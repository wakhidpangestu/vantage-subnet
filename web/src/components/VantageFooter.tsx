"use client";

import React from "react";
import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { VantageLogo } from "@/components/brand/VantageLogo";

interface VantageFooterProps {
  engineLabel: string;
  showCta?: boolean;
  ctaHeading?: string;
  ctaDescription?: string;
  primaryCtaLabel?: string;
  primaryCtaHref?: string;
  secondaryCtaLabel?: string;
  secondaryCtaHref?: string;
}

export function VantageFooter({
  engineLabel,
  showCta = true,
  ctaHeading = "Inspect cloaked origins before users sign",
  ctaDescription = "Run live differential probes across APAC-ID, APAC-SG, LATAM-BR, and EU-DE or test pre-click JSON-RPC -32000 enforcement locally.",
  primaryCtaLabel = "Open Live Workbench",
  primaryCtaHref = "/workbench?tab=inspector",
  secondaryCtaLabel = "Read Protocol Spec",
  secondaryCtaHref = "/architecture",
}: VantageFooterProps) {
  return (
    <footer className="border-t border-border bg-surface">
      {showCta && (
        <div className="border-b border-border bg-background py-12 sm:py-14">
          <div className="mx-auto flex max-w-[1440px] flex-col justify-between gap-6 px-5 sm:px-8 lg:flex-row lg:items-center lg:px-10">
            <div className="max-w-2xl">
              <h2 className="text-[26px] leading-[1.12] font-bold tracking-[-0.025em] text-foreground sm:text-[32px]">
                {ctaHeading}
              </h2>
              <p className="mt-2.5 text-[15px] leading-[1.6] text-muted-foreground">
                {ctaDescription}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href={primaryCtaHref}
                className="inline-flex h-10 items-center gap-2 rounded-[4px] bg-signal-fill px-4 text-[14px] font-semibold text-white no-underline transition-colors duration-150 hover:bg-signal-fill-hover"
              >
                <span>{primaryCtaLabel}</span>
                <ArrowRight className="size-4" strokeWidth={1.8} aria-hidden="true" />
              </Link>
              {secondaryCtaLabel && secondaryCtaHref && (
                <Link
                  href={secondaryCtaHref}
                  className="inline-flex h-10 items-center rounded-[4px] border border-border bg-surface px-4 text-[14px] font-medium text-foreground no-underline transition-colors duration-150 hover:bg-muted"
                >
                  {secondaryCtaLabel}
                </Link>
              )}
            </div>
          </div>
        </div>
      )}

      <div className="mx-auto max-w-[1440px] px-5 py-10 sm:px-8 lg:px-10">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border pb-6">
          <Link href="/" className="inline-flex items-center no-underline">
            <VantageLogo size={24} />
          </Link>
          <div className="font-mono text-[12px] text-muted-foreground">
            Bittensor Track 1 Geo-Vantage Security Subnet &middot; NetUID 682
          </div>
        </div>

        <div className="mt-8 grid grid-cols-1 gap-8 sm:grid-cols-2 lg:grid-cols-4">
          <div className="min-w-0">
            <div className="text-[13px] font-semibold text-foreground">Workbench</div>
            <ul className="mt-3 space-y-2 text-[13px] text-muted-foreground">
              <li>
                <Link href="/" className="no-underline transition-colors hover:text-foreground">
                  Overview
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=inspector"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Cloaking Inspector
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=telemetry"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Telemetry &amp; Signal Map
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=simulator"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Yuma CRv3 Simulator
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=guard"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Pre-Click RPC Guard
                </Link>
              </li>
            </ul>
          </div>

          <div className="min-w-0">
            <div className="text-[13px] font-semibold text-foreground">Gateway API</div>
            <ul className="mt-3 space-y-2 font-mono text-[12px] text-muted-foreground">
              <li>
                <Link
                  href="/workbench?tab=inspector"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  POST /v1/scan
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=telemetry"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  GET /v1/telemetry
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=telemetry#threat-feed"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  GET /v1/feed
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=simulator"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  POST /v1/simulate
                </Link>
              </li>
              <li>
                <Link
                  href="/workbench?tab=guard"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  POST /v1/rpc &amp; GET /v1/check
                </Link>
              </li>
            </ul>
          </div>

          <div className="min-w-0">
            <div className="text-[13px] font-semibold text-foreground">Protocol Reference</div>
            <ul className="mt-3 space-y-2 text-[13px] text-muted-foreground">
              <li>
                <Link
                  href="/architecture#pipeline"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Hybrid Rust Pipeline
                </Link>
              </li>
              <li>
                <Link
                  href="/architecture#math-registry"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Yuma &amp; Threat Registry
                </Link>
              </li>
              <li>
                <Link
                  href="/architecture#economics"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Model A Unit Economics
                </Link>
              </li>
              <li>
                <Link
                  href="/architecture#security"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Checkpoint #2 vs Phase 4
                </Link>
              </li>
              <li>
                <Link
                  href="/architecture#faq"
                  className="no-underline transition-colors hover:text-foreground"
                >
                  Protocol FAQ
                </Link>
              </li>
            </ul>
          </div>

          <div className="min-w-0">
            <div className="text-[13px] font-semibold text-foreground">Runtime</div>
            <div className="mt-3 space-y-2 font-mono text-[12px] text-muted-foreground">
              <div className="text-foreground">{engineLabel}</div>
              <div>Regions: APAC-ID, APAC-SG, LATAM-BR, EU-DE</div>
              <div>PQC: Ed25519 + NIST FIPS 204 ML-DSA-65</div>
            </div>
          </div>
        </div>
      </div>
    </footer>
  );
}
