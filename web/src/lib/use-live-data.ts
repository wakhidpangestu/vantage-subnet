"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { FeedPayload, TelemetryPayload } from "./types";
import { fetchFeedWithFallback, fetchTelemetryWithFallback, getGatewayUrl } from "./vantage-data";

export interface LiveData {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
  refreshing: boolean;
  reload: () => Promise<void>;
}

/** Shared telemetry + threat feed state, re-fetched whenever `refreshTrigger` changes. */
export function useLiveData(refreshTrigger: number): LiveData {
  const [telemetry, setTelemetry] = useState<TelemetryPayload | null>(null);
  const [feed, setFeed] = useState<FeedPayload | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const seqRef = useRef(0);

  const reload = useCallback(async () => {
    const seq = ++seqRef.current;
    setRefreshing(true);
    try {
      const [tel, fd] = await Promise.all([fetchTelemetryWithFallback(), fetchFeedWithFallback()]);
      if (seq !== seqRef.current) return;
      setTelemetry(tel);
      setFeed(fd);
    } finally {
      if (seq === seqRef.current) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [refreshTrigger, reload]);

  return { telemetry, feed, refreshing, reload };
}

export interface HealthReadout {
  engine: string | null;
  status: string | null;
  netuid: number | null;
  storage: string | null;
  minerCount: number | null;
  epoch: number | null;
  verifiedGeoCount: number | null;
  egressVerifiedCount: number | null;
  executionMode: string | null;
}

function asFiniteOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Polls GET /v1/network/health (falling back to GET /health). `null` means gateway unreachable; `undefined` means initial check pending. */
export function useHealth(intervalMs = 30000): HealthReadout | null | undefined {
  const [health, setHealth] = useState<HealthReadout | null | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    async function poll() {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      try {
        let res = await fetch(getGatewayUrl("/v1/network/health"), {
          signal: controller.signal,
          cache: "no-store",
        });
        if (res.status === 404) {
          res = await fetch(getGatewayUrl("/health"), {
            signal: controller.signal,
            cache: "no-store",
          });
        }
        if (!res.ok) throw new Error(`health ${res.status}`);
        const data = (await res.json()) as Record<string, unknown>;
        if (cancelled) return;
        if (data.gateway_reachable === false || data.execution_mode === "offline_replay") {
          setHealth(null);
          return;
        }
        setHealth({
          engine: typeof data.engine === "string" ? data.engine : null,
          status: typeof data.status === "string" ? data.status : null,
          netuid: asFiniteOrNull(data.netuid),
          storage: typeof data.storage === "string" ? data.storage : null,
          minerCount: asFiniteOrNull(data.miner_count),
          epoch: asFiniteOrNull(data.epoch),
          verifiedGeoCount: asFiniteOrNull(data.verified_geo_count),
          egressVerifiedCount: asFiniteOrNull(data.egress_verified_count),
          executionMode: typeof data.execution_mode === "string" ? data.execution_mode : null,
        });
      } catch {
        if (!cancelled) setHealth(null);
      } finally {
        clearTimeout(timer);
      }
    }
    void poll();
    const id = window.setInterval(() => void poll(), intervalMs);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [intervalMs]);

  return health;
}

export interface TestnetStatusReadout {
  checkedAt: string;
  finney: {
    reachable: boolean;
    network: string;
    netuid: number;
    rpcUrl: string;
    blockNumber: number | null;
    parentHash: string | null;
  };
  evm: {
    reachable: boolean;
    chainId: number;
    network: string;
    rpcUrl: string;
    blockNumber: number | null;
    registryAddress: string;
    contractDeployed: boolean;
    attesterCount: number | null;
    quorumThreshold: number | null;
    sampleReportFlagged: boolean | null;
  };
}

/** Fetches read-only live Finney (NetUID 682) and Subtensor EVM (Chain 945) state from /api/testnet. */
export function useTestnetStatus(intervalMs = 45000): TestnetStatusReadout | null | undefined {
  const [status, setStatus] = useState<TestnetStatusReadout | null | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4500);
      try {
        const res = await fetch("/api/testnet", {
          signal: controller.signal,
          cache: "no-store",
        });
        if (!res.ok) throw new Error(`testnet ${res.status}`);
        const data = (await res.json()) as TestnetStatusReadout;
        if (!cancelled) setStatus(data);
      } catch {
        if (!cancelled) setStatus(null);
      } finally {
        clearTimeout(timer);
      }
    }
    void load();
    const id = intervalMs > 0 ? window.setInterval(() => void load(), intervalMs) : 0;
    return () => {
      cancelled = true;
      if (id) window.clearInterval(id);
    };
  }, [intervalMs]);

  return status;
}
