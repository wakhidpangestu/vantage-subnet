"use client";

import type { ApiMode } from "@/lib/types";

interface TopNavProps {
  apiMode: ApiMode;
}

export function TopNav({ apiMode }: TopNavProps) {
  const isSubnet = apiMode === "subnet";
  const isCanary = apiMode === "canary";
  const label = isSubnet
    ? "Live Subnet Miners"
    : isCanary
    ? "Single-Host Canary Probe"
    : "Simulated Fallback";

  return (
    <header className="sticky top-0 z-30 border-b border-[#111113]/10 bg-[#FAF7F2]/88 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 py-3.5 sm:px-8">
        {/* Editorial trust divider bar matching the reference banner */}
        <div className="flex flex-wrap items-center gap-3 text-[#111113]">
          <a href="#" className="inline-flex items-center gap-2 font-semibold tracking-tight">
            <svg
              width="20"
              height="20"
              viewBox="0 0 24 24"
              fill="none"
              aria-hidden="true"
              className="text-[#111113]"
            >
              <path
                d="M12 2V7M12 17V22M4.93 4.93L8.46 8.46M15.54 15.54L19.07 19.07M2 12H7M17 12H22M4.93 19.07L8.46 15.54M15.54 8.46L19.07 4.93"
                stroke="currentColor"
                strokeWidth="2.1"
                strokeLinecap="round"
              />
              <circle cx="12" cy="12" r="3.2" fill="#F97316" stroke="#111113" strokeWidth="1.6" />
            </svg>
            <span className="text-[17px] font-bold tracking-tight">Vantage</span>
          </a>

          <span className="h-4 w-px bg-[#111113]/20" aria-hidden="true" />
          <span className="text-[13px] font-medium tracking-tight text-[#111113]/80">
            Bittensor Track 1
          </span>

          <span className="hidden h-4 w-px bg-[#111113]/20 sm:inline-block" aria-hidden="true" />
          <span className="hidden text-[13px] font-semibold tracking-wide text-[#111113]/85 uppercase sm:inline-block">
            Geo-Vantage Threat Intel
          </span>
        </div>

        {/* Navigation + Live/Offline Mode Badge */}
        <div className="flex items-center gap-5">
          <nav className="hidden items-center gap-5 text-[13px] font-medium text-[#111113]/75 md:flex">
            <a href="#inspector" className="transition-colors hover:text-[#111113]">
              Inspector
            </a>
            <a href="#telemetry" className="transition-colors hover:text-[#111113]">
              Yuma Telemetry
            </a>
            <a href="#architecture" className="transition-colors hover:text-[#111113]">
              Math & Registry
            </a>
          </nav>

          <div
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-[12px] font-semibold ${
              isSubnet
                ? "border-emerald-700/25 bg-emerald-50 text-emerald-900"
                : isCanary
                ? "border-sky-700/25 bg-sky-50 text-sky-900"
                : "border-[#F97316]/40 bg-[#FF8A3D]/15 text-[#111113]"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                isSubnet ? "bg-emerald-600" : isCanary ? "bg-sky-600" : "bg-[#F97316]"
              }`}
            />
            <span>{label}</span>
          </div>
        </div>
      </div>
    </header>
  );
}
