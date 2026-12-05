"use client";

import React from "react";
import { VantageLogo } from "@/components/brand/VantageLogo";
import { AsciiWaves } from "@/components/motion/AsciiWaves";
import { CornerPlus } from "@/components/rbp/CornerPlus";
import { CutButton } from "@/components/rbp/CutButton";

interface VantageFooterProps {
  engineLabel: string;
}

export function VantageFooter({ engineLabel }: VantageFooterProps) {
  return (
    <footer className="pb-12">
      {/* Compact Final CTA */}
      <div className="relative isolate overflow-hidden border-t border-border py-20 sm:py-24">
        <AsciiWaves strength={0.75} interactive={false} />
        <div className="mx-auto max-w-3xl px-5 text-center sm:px-8">
          <h2 className="text-[30px] leading-[1.12] font-normal tracking-[-0.015em] text-foreground sm:text-[42px]">
            Inspect cloaked origins{" "}
            <span className="font-semibold">before users sign</span>
          </h2>
          <p className="mx-auto mt-4 max-w-xl text-[15px] leading-[1.65] text-muted-foreground">
            Run live differential probes across APAC-ID, APAC-SG, LATAM-BR, and EU-DE or test
            pre-click JSON-RPC -32000 enforcement locally.
          </p>
          <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
            <CutButton href="#inspector" variant="solid" size="md">
              Launch Inspector
            </CutButton>
            <CutButton href="#architecture" variant="outline" size="md">
              Read Architecture
            </CutButton>
          </div>
        </div>
      </div>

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
              <VantageLogo size={26} />
              <div className="font-mono text-[12px] text-muted-foreground">
                2026 Bittensor Global Hackathon / Track 1 Geo-Vantage Security Subnet
              </div>
            </div>

            <div className="relative grid grid-cols-1 divide-y divide-border sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
              <CornerPlus className="top-0 left-1/4 hidden -translate-x-1/2 -translate-y-1/2 lg:block" />
              <CornerPlus className="top-0 left-2/4 hidden -translate-x-1/2 -translate-y-1/2 lg:block" />
              <CornerPlus className="top-0 left-3/4 hidden -translate-x-1/2 -translate-y-1/2 lg:block" />

              <div className="min-w-0 p-6 sm:p-7">
                <div className="text-[13px] font-semibold text-foreground">Modules</div>
                <ul className="mt-3 space-y-2 text-[13px] text-muted-foreground">
                  <li>
                    <a href="#how-it-works" className="no-underline transition-colors hover:text-foreground">
                      How It Works
                    </a>
                  </li>
                  <li>
                    <a href="#inspector" className="no-underline transition-colors hover:text-foreground">
                      Cloaking Diff Inspector
                    </a>
                  </li>
                  <li>
                    <a href="#telemetry" className="no-underline transition-colors hover:text-foreground">
                      Subnet Telemetry &amp; Feed
                    </a>
                  </li>
                  <li>
                    <a href="#simulator" className="no-underline transition-colors hover:text-foreground">
                      Yuma + CRv3 Simulator
                    </a>
                  </li>
                  <li>
                    <a href="#guard" className="no-underline transition-colors hover:text-foreground">
                      Pre-Click RPC Guard
                    </a>
                  </li>
                </ul>
              </div>

              <div className="min-w-0 p-6 sm:p-7">
                <div className="text-[13px] font-semibold text-foreground">Endpoints</div>
                <ul className="mt-3 space-y-2 font-mono text-[12px] text-muted-foreground">
                  <li>POST /v1/scan</li>
                  <li>GET /v1/telemetry</li>
                  <li>GET /v1/feed</li>
                  <li>POST /v1/simulate</li>
                  <li>POST /v1/rpc &amp; GET /v1/check</li>
                </ul>
              </div>

              <div className="min-w-0 p-6 sm:p-7">
                <div className="text-[13px] font-semibold text-foreground">Governance</div>
                <ul className="mt-3 space-y-2 text-[13px] text-muted-foreground">
                  <li>/24 Sybil 1/k Decay</li>
                  <li>0.25x Datacenter Cap</li>
                  <li>0.000000 Canary Slash</li>
                  <li>VantageThreatRegistry.sol</li>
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
