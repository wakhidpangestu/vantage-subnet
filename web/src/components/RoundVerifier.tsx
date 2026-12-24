"use client";

import React, { useCallback, useEffect, useState } from "react";
import { VantageFooter } from "@/components/VantageFooter";
import { VantageNav } from "@/components/VantageNav";
import { recomputeWeights, weightsMatch, type PublicRoundLog } from "@/lib/round-log";

interface RoundEntry {
  epoch: number;
  file: string;
  sha256: string;
  metagraph_block: number | null;
  observations: number;
  weights: Record<string, number>;
}

interface RoundCheck extends RoundEntry {
  state: "match" | "mismatch" | "unread";
  detail: string;
}

const FIRST_BATCH = 24;
const PARALLEL = 4;

async function sha256Hex(data: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function checkRound(entry: RoundEntry): Promise<RoundCheck> {
  try {
    const res = await fetch(`/api/rounds/${entry.file}`);
    if (!res.ok) return { ...entry, state: "unread", detail: "The file could not be read" };
    const data = await res.arrayBuffer();
    if ((await sha256Hex(data)) !== entry.sha256) {
      return { ...entry, state: "mismatch", detail: "The file differs from the SHA-256 in the index" };
    }
    const log = JSON.parse(new TextDecoder().decode(data)) as PublicRoundLog;
    const recomputed = recomputeWeights(log);
    if (!weightsMatch(log.weights, recomputed) || !weightsMatch(entry.weights, recomputed)) {
      return { ...entry, state: "mismatch", detail: "The weights do not follow from the observations" };
    }
    return { ...entry, state: "match", detail: "Same weights" };
  } catch (error) {
    return { ...entry, state: "unread", detail: error instanceof Error ? error.message : "Not readable" };
  }
}

function shareText(weights: Record<string, number>): string {
  const paid = Object.entries(weights)
    .filter(([, weight]) => weight > 0)
    .sort((a, b) => b[1] - a[1]);
  if (paid.length === 0) return "No weight set";
  return paid
    .map(([uid, weight]) => `${uid === "0" ? "Burned" : `UID ${uid}`} ${(weight * 100).toFixed(1)}%`)
    .join(" · ");
}

const TONES: Record<RoundCheck["state"], { text: string; tone: string }> = {
  match: { text: "MATCH", tone: "border-green/35 bg-[#16261c] text-green" },
  mismatch: { text: "MISMATCH", tone: "border-red/35 bg-[#2a1719] text-red" },
  unread: { text: "NOT READ", tone: "border-white/[.1] bg-white/[.04] text-muted" },
};

export function RoundVerifier() {
  const [rounds, setRounds] = useState<RoundEntry[] | null>(null);
  const [checks, setChecks] = useState<RoundCheck[]>([]);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const run = useCallback(async (entries: RoundEntry[]) => {
    setBusy(true);
    for (let i = 0; i < entries.length; i += PARALLEL) {
      const batch = await Promise.all(entries.slice(i, i + PARALLEL).map(checkRound));
      setChecks((prev) => [...prev, ...batch]);
    }
    setBusy(false);
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/rounds/index.json")
      .then(async (res) => {
        if (!res.ok) throw new Error("The validator does not answer right now. Try again in a few minutes.");
        const index = (await res.json()) as { rounds: RoundEntry[] };
        if (cancelled) return;
        const newestFirst = [...index.rounds].sort((a, b) => b.epoch - a.epoch);
        setRounds(newestFirst);
        await run(newestFirst.slice(0, FIRST_BATCH));
      })
      .catch((reason: unknown) => {
        if (cancelled) return;
        setError(reason instanceof Error ? reason.message : "The round list could not be read.");
        setBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [run]);

  const matched = checks.filter((c) => c.state === "match").length;
  const mismatched = checks.filter((c) => c.state === "mismatch").length;
  const left = (rounds?.length ?? 0) - checks.length;

  return (
    <div className="relative min-h-screen dot-grid-veil text-fg">
      <VantageNav health={undefined} engineLabel="vantage-rs" />
      <main id="main-content" data-tone="workbench" className="mx-auto max-w-[1240px] px-4 pt-8 pb-16 md:px-6 md:pt-12">
        <h1 className="text-[26px] leading-[1.12] font-medium tracking-[-0.025em] text-fg sm:text-[36px]">
          Check the payouts yourself
        </h1>
        <p className="mt-3 max-w-[680px] text-[14px] leading-relaxed text-muted sm:text-[15px]">
          The validator publishes what every miner answered. Your browser downloads those answers, scores
          them again and compares the result with the weights the validator set.
        </p>

        <div className="mt-6 grid grid-cols-3 gap-2.5 sm:gap-4" aria-live="polite">
          {[
            ["Public rounds", rounds ? String(rounds.length) : "--"],
            ["Match", String(matched)],
            ["Mismatch", String(mismatched)],
          ].map(([label, value]) => (
            <div key={label} className="rounded-card border border-white/[.08] bg-card-grad p-3.5 sm:p-5">
              <p className="text-[12px] text-dim sm:text-[13px]">{label}</p>
              <p
                className={`mt-1 font-mono text-[22px] tabular-nums sm:text-[28px] ${
                  label === "Mismatch" && mismatched > 0 ? "text-red" : "text-fg"
                }`}
              >
                {value}
              </p>
            </div>
          ))}
        </div>

        {error && (
          <p role="alert" className="mt-5 rounded-inner border border-red/35 bg-[#2a1719] px-4 py-3 text-[14px] text-red">
            {error}
          </p>
        )}

        {rounds && (
          <div className="mt-5 overflow-hidden rounded-card border border-white/[.08] bg-card-grad">
            <ul className="divide-y divide-white/[.06]">
              {checks.map((check) => (
                <li
                  key={check.file}
                  className="flex flex-col gap-1.5 px-4 py-3 sm:flex-row sm:items-center sm:gap-5 sm:px-5"
                >
                  <div className="flex items-center justify-between gap-3 sm:w-[210px] sm:shrink-0">
                    <span className="font-mono text-[13px] text-fg tabular-nums">Round {check.epoch}</span>
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[11px] ${TONES[check.state].tone}`}
                    >
                      {TONES[check.state].text}
                    </span>
                  </div>
                  <span className="min-w-0 flex-1 text-[13px] text-muted">
                    {check.state === "match" ? shareText(check.weights) : check.detail}
                  </span>
                  <a
                    href={`/api/rounds/${check.file}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label={`Open the log of round ${check.epoch}`}
                    className="shrink-0 font-mono text-[12px] text-dim no-underline transition-colors hover:text-fg"
                  >
                    {check.observations} {check.observations === 1 ? "answer" : "answers"}
                  </a>
                </li>
              ))}
            </ul>
            {(busy || left > 0) && (
              <div className="border-t border-white/[.06] px-4 py-3.5 sm:px-5">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void run(rounds.slice(checks.length))}
                  className="hdr-pill sm disabled:opacity-60"
                >
                  {busy ? "Checking..." : `Check the other ${left}`}
                </button>
              </div>
            )}
          </div>
        )}

        <div className="mt-6 max-w-[680px] space-y-2 text-[13px] leading-relaxed text-dim">
          <p>
            A match proves that the weights follow from the published answers. It does not prove that the
            validator wrote down those answers honestly. Rounds appear about three hours late, because
            weights stay sealed on chain until then.
          </p>
          <p>
            Prefer your own machine? Run{" "}
            <code className="font-mono text-muted">python -m scripts.ops.recompute_round --from &lt;url&gt;</code>{" "}
            from the{" "}
            <a
              href="https://github.com/wakhidpangestu/vantage-subnet/blob/main/docs/operations.md"
              target="_blank"
              rel="noopener noreferrer"
              className="text-muted underline underline-offset-2 hover:text-fg"
            >
              operations guide
            </a>
            .
          </p>
        </div>
      </main>
      <VantageFooter engineLabel="Rust Engine (vantage-rs)" showCta={false} />
    </div>
  );
}
