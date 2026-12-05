"use client";

import React, { useRef } from "react";
import Link from "next/link";
import { motion, useReducedMotion, useScroll, useTransform } from "framer-motion";
import { VantageLogo } from "@/components/brand/VantageLogo";
import { AsciiWaves } from "@/components/motion/AsciiWaves";
import { CornerPlus } from "@/components/rbp/CornerPlus";
import { CutButton } from "@/components/rbp/CutButton";

interface VantageFooterProps {
  engineLabel: string;
  showCta?: boolean;
  ctaHeadingLead?: string;
  ctaHeadingBold?: string;
  ctaDescription?: string;
  primaryCtaLabel?: string;
  primaryCtaHref?: string;
  secondaryCtaLabel?: string;
  secondaryCtaHref?: string;
}

export function VantageFooter({
  engineLabel,
  showCta = true,
  ctaHeadingLead = "Inspect cloaked origins",
  ctaHeadingBold = "before users sign",
  ctaDescription = "Run live differential probes across APAC-ID, APAC-SG, LATAM-BR, and EU-DE or test pre-click JSON-RPC -32000 enforcement locally.",
  primaryCtaLabel = "Launch Inspector",
  primaryCtaHref = "/workbench?tab=inspector",
  secondaryCtaLabel = "Read Architecture",
  secondaryCtaHref = "/architecture",
}: VantageFooterProps) {
  const ctaRef = useRef<HTMLDivElement | null>(null);
  const reduced = Boolean(useReducedMotion());

  const { scrollYProgress } = useScroll({
    target: ctaRef,
    offset: ["start end", "end end"],
  });
  const ctaScale = useTransform(scrollYProgress, [0, 1], [0.97, 1]);
  const wavesParallaxY = useTransform(scrollYProgress, [0, 1], [16, -12]);

  return (
    <footer className={showCta ? "pb-12" : "border-t border-border pt-10 pb-12"}>
      {/* Optional Final CTA with scroll-linked subtle scale lift & AsciiWaves parallax */}
      {showCta && (
        <div
          ref={ctaRef}
          className="relative isolate overflow-hidden border-t border-border py-12 sm:py-16"
        >
          <motion.div
            aria-hidden="true"
            style={reduced ? undefined : { y: wavesParallaxY }}
            className="pointer-events-none absolute inset-0"
          >
            <AsciiWaves strength={0.75} interactive={false} />
          </motion.div>
          <motion.div
            style={reduced ? undefined : { scale: ctaScale }}
            className="relative mx-auto max-w-3xl px-5 text-center sm:px-8"
          >
            <h2 className="text-[30px] leading-[1.08] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[40px]">
              {ctaHeadingLead}{" "}
              <span className="font-semibold text-foreground">{ctaHeadingBold}</span>
            </h2>
            <p className="mx-auto mt-4 max-w-xl text-[15px] leading-[1.65] text-muted-foreground">
              {ctaDescription}
            </p>
            <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
              <CutButton href={primaryCtaHref} variant="solid" size="md">
                {primaryCtaLabel}
              </CutButton>
              {secondaryCtaLabel && secondaryCtaHref && (
                <CutButton href={secondaryCtaHref} variant="outline" size="md">
                  {secondaryCtaLabel}
                </CutButton>
              )}
            </div>
          </motion.div>
        </div>
      )}

      {/* Architectural 4-Column Chamfered Footer */}
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        <div
          className="clip-cut relative bg-border p-px"
          style={{ "--cut": "16px" } as React.CSSProperties}
        >
          <div
            className="clip-cut relative bg-background"
            style={{ "--cut": "15.5px" } as React.CSSProperties}
          >
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border px-6 py-5 sm:px-8">
              <Link href="/" className="inline-flex items-center no-underline">
                <VantageLogo size={26} />
              </Link>
              <div className="font-mono text-[12px] text-muted-foreground">
                2026 Bittensor Global Hackathon / Track 1 Geo-Vantage Security Subnet
              </div>
            </div>

            <div className="relative grid grid-cols-1 divide-y divide-border sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
              <CornerPlus className="top-0 left-1/4 hidden -translate-x-1/2 -translate-y-1/2 lg:block" />
              <CornerPlus className="top-0 left-2/4 hidden -translate-x-1/2 -translate-y-1/2 lg:block" />
              <CornerPlus className="top-0 left-3/4 hidden -translate-x-1/2 -translate-y-1/2 lg:block" />

              <div className="min-w-0 p-6 sm:p-7">
                <div className="text-[13px] font-semibold text-foreground">Workbench</div>
                <ul className="mt-3 space-y-2 text-[13px] text-muted-foreground">
                  <li>
                    <Link href="/" className="no-underline transition-colors hover:text-foreground">
                      Overview &amp; Story
                    </Link>
                  </li>
                  <li>
                    <Link
                      href="/workbench?tab=inspector"
                      className="no-underline transition-colors hover:text-foreground"
                    >
                      Cloaking Diff Inspector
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
                      Yuma + CRv3 Simulator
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

              <div className="min-w-0 p-6 sm:p-7">
                <div className="text-[13px] font-semibold text-foreground">Endpoints</div>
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

              <div className="min-w-0 p-6 sm:p-7">
                <div className="text-[13px] font-semibold text-foreground">
                  Architecture &amp; FAQ
                </div>
                <ul className="mt-3 space-y-2 text-[13px] text-muted-foreground">
                  <li>
                    <Link
                      href="/architecture#pipeline"
                      className="no-underline transition-colors hover:text-foreground"
                    >
                      Option A Hybrid Pipeline
                    </Link>
                  </li>
                  <li>
                    <Link
                      href="/architecture#math-registry"
                      className="no-underline transition-colors hover:text-foreground"
                    >
                      Yuma &amp; VantageThreatRegistry.sol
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
                      Security &amp; Integrity Matrix
                    </Link>
                  </li>
                  <li>
                    <Link
                      href="/architecture#faq"
                      className="no-underline transition-colors hover:text-foreground"
                    >
                      Plain-English &amp; Judge FAQ
                    </Link>
                  </li>
                </ul>
              </div>

              <div className="min-w-0 p-6 sm:p-7">
                <div className="text-[13px] font-semibold text-foreground">Runtime</div>
                <div className="mt-3 space-y-2 font-mono text-[12px] text-muted-foreground">
                  <div className="text-foreground">{engineLabel}</div>
                  <div className="truncate">
                    API: {process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080"}
                  </div>
                  <div>Regions: APAC-ID, APAC-SG, LATAM-BR, EU-DE</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </footer>
  );
}
