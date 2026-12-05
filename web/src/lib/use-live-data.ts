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
}

/** Polls GET /health. `null` means the gateway is unreachable; `undefined` means the first request is still pending. */
export function useHealth(intervalMs = 30000): HealthReadout | null | undefined {
  const [health, setHealth] = useState<HealthReadout | null | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    async function poll() {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      try {
        const res = await fetch(getGatewayUrl("/health"), { signal: controller.signal, cache: "no-store" });
        if (!res.ok) throw new Error(`health ${res.status}`);
        const data = (await res.json()) as Record<string, unknown>;
        if (cancelled) return;
        setHealth({
          engine: typeof data.engine === "string" ? data.engine : null,
          status: typeof data.status === "string" ? data.status : null,
          netuid: typeof data.netuid === "number" ? data.netuid : null,
          storage: typeof data.storage === "string" ? data.storage : null,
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
