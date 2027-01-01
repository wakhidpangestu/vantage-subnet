"use client";

import React, { useEffect, useState } from "react";

interface PublicCheckResult {
  ok: boolean;
  host?: string;
  verdict?: string;
  reason?: string;
  detail?: string;
  compared_from_home_network?: boolean;
  residential_comparison?: {
    requested?: boolean;
    region?: string;
    status?: string;
    detail?: string;
    opened_from_home_network?: boolean;
    is_cloaked?: boolean;
    cloaking_delta?: number;
  };
  lists?: { name: string; entries: number; fetched_at: string | null }[];
}

const TONES: Record<string, { box: string; text: string; label: string }> = {
  BLOCKED_PUBLIC_BLOCKLIST: {
    box: "border-red/35 bg-[#241316]",
    text: "text-red",
    label: "Listed phishing site. Do not connect a wallet.",
  },
  BLOCKED_CLOAKED_DRAINER: {
    box: "border-red/35 bg-[#241316]",
    text: "text-red",
    label: "Cloaked drainer confirmed via residential relay.",
  },
  CAUTION_LOOKALIKE_DOMAIN: {
    box: "border-yellow/40 bg-[#292011]",
    text: "text-yellow",
    label: "Suspicious name. Check the address twice.",
  },
  REVIEW_DISPUTED_LISTING: {
    box: "border-yellow/40 bg-[#292011]",
    text: "text-yellow",
    label: "Disputed listing",
  },
  UNKNOWN_UNSCANNED: {
    box: "border-white/[.12] bg-inset",
    text: "text-fg",
    label: "No public report found",
  },
};

/** Instant answer from the two public phishing lists, with optional residential relay comparison. */
export function PublicCheckStrip({
  url,
  residential = false,
  region = "APAC-ID",
  className = "",
}: {
  url: string | null;
  residential?: boolean;
  region?: string;
  className?: string;
}) {
  const [state, setState] = useState<{ key: string; result: PublicCheckResult } | null>(null);
  const queryKey = url ? `${url}|${residential ? "1" : "0"}|${region}` : "";

  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    const qs = new URLSearchParams({ url });
    if (residential) {
      qs.set("residential", "1");
      qs.set("region", region);
    }
    fetch(`/api/check?${qs.toString()}`, { signal: controller.signal })
      .then((res) => res.json())
      .then((result: PublicCheckResult) => setState({ key: queryKey, result }))
      .catch(() => {
        if (!controller.signal.aborted) {
          setState({
            key: queryKey,
            result: { ok: false, detail: "The public lists could not be reached. Try again." },
          });
        }
      });
    return () => controller.abort();
  }, [url, residential, region, queryKey]);

  if (!url) return null;
  const result = state?.key === queryKey ? state.result : null;
  const tone = TONES[result?.verdict ?? ""] ?? TONES.UNKNOWN_UNSCANNED;
  const total = result?.lists?.reduce((sum, list) => sum + list.entries, 0) ?? 0;

  return (
    <div
      role="status"
      data-testid="public-check-strip"
      className={`min-w-0 max-w-full overflow-hidden rounded-inner border px-4 py-3 text-[13px] ${tone.box} ${className}`}
    >
      {!result ? (
        <span className="text-muted">
          {residential
            ? "Checking public phishing lists and residential relay..."
            : "Checking the public phishing lists..."}
        </span>
      ) : !result.ok ? (
        <span className="text-muted">{result.detail}</span>
      ) : (
        <>
          <div className={`font-medium break-words [overflow-wrap:anywhere] ${tone.text}`}>
            {result.host}: {tone.label}
          </div>
          <p className="mt-0.5 leading-relaxed text-muted">{result.reason}</p>
          {result.residential_comparison?.requested && (
            <p className="mt-1 font-mono text-[11px] text-fg/80">
              Residential relay ({result.residential_comparison.region || region}):{" "}
              {result.residential_comparison.detail || result.residential_comparison.status}
            </p>
          )}
          {total > 0 && (
            <p className="mt-1 font-mono text-[11px] text-dim">
              Checked against {total.toLocaleString("en-US")} entries from MetaMask and Scam Sniffer.
            </p>
          )}
        </>
      )}
    </div>
  );
}
