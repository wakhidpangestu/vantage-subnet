"use client";

import React, { useEffect, useState } from "react";

interface PublicCheckResult {
  ok: boolean;
  host?: string;
  verdict?: string;
  reason?: string;
  detail?: string;
  lists?: { name: string; entries: number; fetched_at: string | null }[];
}

const TONES: Record<string, { box: string; text: string; label: string }> = {
  BLOCKED_PUBLIC_BLOCKLIST: {
    box: "border-red/35 bg-[#241316]",
    text: "text-red",
    label: "Listed phishing site. Do not connect a wallet.",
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

/** Instant answer from the two public phishing lists. Works while the subnet gateway is offline. */
export function PublicCheckStrip({ url, className = "" }: { url: string | null; className?: string }) {
  const [state, setState] = useState<{ url: string; result: PublicCheckResult } | null>(null);

  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    fetch(`/api/check?url=${encodeURIComponent(url)}`, { signal: controller.signal })
      .then((res) => res.json())
      .then((result: PublicCheckResult) => setState({ url, result }))
      .catch(() => {
        if (!controller.signal.aborted) {
          setState({ url, result: { ok: false, detail: "The public lists could not be reached. Try again." } });
        }
      });
    return () => controller.abort();
  }, [url]);

  if (!url) return null;
  const result = state?.url === url ? state.result : null;
  const tone = TONES[result?.verdict ?? ""] ?? TONES.UNKNOWN_UNSCANNED;
  const total = result?.lists?.reduce((sum, list) => sum + list.entries, 0) ?? 0;

  return (
    <div
      role="status"
      data-testid="public-check-strip"
      className={`min-w-0 max-w-full overflow-hidden rounded-inner border px-4 py-3 text-[13px] ${tone.box} ${className}`}
    >
      {!result ? (
        <span className="text-muted">Checking the public phishing lists...</span>
      ) : !result.ok ? (
        <span className="text-muted">{result.detail}</span>
      ) : (
        <>
          <div className={`font-medium break-words [overflow-wrap:anywhere] ${tone.text}`}>
            {result.host}: {tone.label}
          </div>
          <p className="mt-0.5 leading-relaxed text-muted">{result.reason}</p>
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
