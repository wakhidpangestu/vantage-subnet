"use client";

import React, { useCallback, useEffect, useState } from "react";
import { VantageFooter } from "@/components/VantageFooter";
import { VantageNav } from "@/components/VantageNav";
import { recomputeWeights, weightsMatch, type PublicRoundLog } from "@/lib/round-log";
import { useSubnetStatus } from "@/lib/use-live-data";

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

function formatLiveUtc(iso: string | null | undefined): string {
  if (!iso) return "--";
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return "--";
  return parsed.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

const TONES: Record<RoundCheck["state"], { text: string; tone: string }> = {
  match: { text: "MATCH", tone: "border-green/35 bg-[#16261c] text-green" },
  mismatch: { text: "MISMATCH", tone: "border-red/35 bg-[#2a1719] text-red" },
  unread: { text: "NOT READ", tone: "border-white/[.1] bg-white/[.04] text-muted" },
};

export function RoundVerifier() {
  const subnetStatus = useSubnetStatus(30000);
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
  const liveNeurons = subnetStatus?.metagraph?.neurons ?? [];
  const activeNeurons = liveNeurons.filter((n) => n.active || n.weight > 0 || n.incentive > 0);

  return (
    <div className="relative min-h-screen dot-grid-veil text-fg">
      <VantageNav health={undefined} engineLabel={subnetStatus?.gateway?.engine ?? "vantage-rs"} />
      <main id="main-content" data-tone="workbench" className="mx-auto max-w-[1240px] px-4 pt-8 pb-16 md:px-6 md:pt-12">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
          <div>
            <h1 className="text-[26px] leading-[1.12] font-medium tracking-[-0.025em] text-fg sm:text-[36px]">
              Check the payouts yourself
            </h1>
            <p className="mt-3 max-w-[680px] text-[14px] leading-relaxed text-muted sm:text-[15px]">
              The validator publishes what every miner answered. Your browser downloads those answers, scores
              them again and compares the result with the weights the validator set.
            </p>
          </div>
          {subnetStatus && (
            <div className="shrink-0 rounded-chip border border-white/[.1] bg-[#141417] px-3 py-1.5 font-mono text-[11.5px] text-muted">
              Checked {formatLiveUtc(subnetStatus.checkedAt)}
            </div>
          )}
        </div>

        {/* Live Finney NetUID 682 Metagraph & Weights Strip */}
        <section
          aria-label="Live Finney NetUID 682 metagraph stream"
          data-testid="verify-live-metagraph"
          className="mt-6 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-3">
            <div className="flex items-center gap-2">
              <span
                className={`size-2 rounded-full ${
                  subnetStatus?.statusMode === "live_gateway" || subnetStatus?.statusMode === "live_finney_rpc"
                    ? "bg-green shadow-[0_0_8px_var(--green)]"
                    : "bg-yellow"
                }`}
                aria-hidden="true"
              />
              <span className="text-[14px] font-medium text-fg">
                Live Finney NetUID 682 Metagraph
              </span>
              <span className="rounded-chip border border-white/[.1] bg-[#0b0b0d] px-2 py-0.5 font-mono text-[11px] text-muted">
                {subnetStatus?.statusMode === "live_gateway"
                  ? "Gateway + Finney RPC"
                  : subnetStatus?.statusMode === "live_finney_rpc"
                    ? "Finney RPC Direct"
                    : subnetStatus
                      ? "Offline"
                      : "Connecting..."}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-3 font-mono text-[12px] text-dim tabular-nums">
              <span>
                Block{" "}
                <strong className="text-fg">
                  {subnetStatus?.blockNumber ? `#${subnetStatus.blockNumber.toLocaleString("en-US")}` : "--"}
                </strong>
              </span>
              <span>
                Epoch{" "}
                <strong className="text-fg">
                  {subnetStatus?.epoch !== null && subnetStatus?.epoch !== undefined
                    ? `#${subnetStatus.epoch}`
                    : "--"}
                </strong>
              </span>
              <span>
                UIDs <strong className="text-fg">{liveNeurons.length || subnetStatus?.minersCount || "--"}</strong>
              </span>
              {subnetStatus?.explorerUrl && (
                <a
                  href={subnetStatus.explorerUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-fg underline underline-offset-2 hover:text-green"
                >
                  Finney Explorer
                </a>
              )}
            </div>
          </div>

          {activeNeurons.length > 0 ? (
            <div className="mt-3.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              {activeNeurons.map((neuron) => (
                <div
                  key={neuron.uid}
                  className="rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3 font-mono text-[11.5px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-fg">
                      UID #{neuron.uid} · {neuron.hotkeyPrefix || "--"}
                    </span>
                    <span
                      className={`rounded-chip border px-1.5 py-0.5 text-[10px] ${
                        neuron.weight > 0
                          ? "border-green/35 bg-[#16261c] text-green"
                          : "border-white/[.08] bg-white/[.04] text-dim"
                      }`}
                    >
                      {(neuron.weight * 100).toFixed(2)}%
                    </span>
                  </div>
                  <div className="mt-1 truncate text-[11px] text-muted">{neuron.role}</div>
                  <div className="mt-1.5 flex items-center justify-between gap-2 text-[10.5px] text-dim tabular-nums">
                    <span>{neuron.axon || (neuron.region !== "unobserved" ? neuron.region : "No axon")}</span>
                    <span>
                      {neuron.emissionAlpha !== null
                        ? `${neuron.emissionAlpha.toFixed(2)} alpha`
                        : `inc ${(neuron.incentive * 100).toFixed(1)}%`}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 font-mono text-[12px] text-dim">
              {subnetStatus
                ? "Metagraph neurons unavailable right now from Finney RPC."
                : "Streaming live Finney NetUID 682 metagraph neurons..."}
            </p>
          )}
        </section>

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
                  <div className="flex items-center justify-between gap-3 sm:w-[230px] sm:shrink-0">
                    <span className="font-mono text-[13px] text-fg tabular-nums">
                      Round {check.epoch}
                      {check.metagraph_block ? (
                        <span className="ml-1.5 text-[11px] text-dim">
                          #{check.metagraph_block.toLocaleString("en-US")}
                        </span>
                      ) : null}
                    </span>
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
      <VantageFooter engineLabel={subnetStatus?.gateway?.engine ?? "Rust Engine (vantage-rs)"} showCta={false} />
    </div>
  );
}
