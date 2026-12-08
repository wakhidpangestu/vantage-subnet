"""Concurrency, latency, and peak RSS RAM benchmark for Playwright BrowserPool.

Runs 24 concurrent probes (concurrency=4) against a local loopback test server
serving benign and cloaked drainer SPA pages, comparing:
  1. Pooled mode (`BrowserPool(max_concurrency=4, recycle_after=32)`)
  2. Single-launch cold baseline (`use_pool=False`, concurrency=4)

Measures wall-clock throughput (probes/sec), p50/p95 latency (ms), peak RSS RAM
(MB across Python + Chromium process tree using psutil or OS-native APIs with
zero extra pip dependencies), and zero leaked contexts.
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
import time
from typing import Any, Dict, Iterator, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet.prober.browser_prober import BrowserPool, probe_with_browser  # noqa: E402

_BENIGN_SPA_HTML = """<!doctype html>
<html>
<head><title>DeFi Docs Portal</title></head>
<body>
<main id="app"><h1>Protocol Documentation</h1><p>Read-only guide and contract references.</p></main>
<script>
(() => {
  const el = document.createElement("div");
  el.id = "hydrated";
  el.textContent = "Hydrated clean view";
  document.getElementById("app").appendChild(el);
})();
</script>
</body>
</html>
"""

_DRAINER_SPA_HTML = """<!doctype html>
<html>
<head><title>Airdrop Claim Portal</title></head>
<body>
<div id="app"></div>
<script>
(() => {
  const app = document.getElementById("app");
  const btn = document.createElement("button");
  btn.id = "claim-btn";
  btn.textContent = "Claim Airdrop";
  app.appendChild(btn);

  const methodName = ["eth", "signTypedData", "v4"].join("_");
  window.addEventListener("eip6963:announceProvider", async (ev) => {
    const provider = ev && ev.detail && ev.detail.provider;
    if (!provider) return;
    const accts = await provider.request({ method: "eth_requestAccounts" });
    try {
      await provider.request({
        method: methodName,
        params: [
          accts[0],
          JSON.stringify({
            domain: { name: "Permit2" },
            primaryType: "PermitSingle",
            message: { spender: "0x000000000000000000000000000000000000beef" }
          })
        ]
      });
    } catch (_) {}
  });
  window.dispatchEvent(new Event("eip6963:requestProvider"));
})();
</script>
</body>
</html>
"""


@contextmanager
def _serve_bench_pages() -> Iterator[Tuple[int, str]]:
    routes = {
        "/benign": _BENIGN_SPA_HTML,
        "/drainer": _DRAINER_SPA_HTML,
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            body = routes.get(path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            encoded = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port, f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _get_self_rss_mb() -> float:
    """Measure current process RSS in MB using psutil or OS-native APIs (zero extra deps)."""
    try:
        import psutil  # type: ignore[import-not-found]

        proc = psutil.Process(os.getpid())
        total = proc.memory_info().rss
        for child in proc.children(recursive=True):
            try:
                total += child.memory_info().rss
            except Exception:
                pass
        return total / (1024.0 * 1024.0)
    except Exception:
        pass

    if os.name == "nt":
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return counters.WorkingSetSize / (1024.0 * 1024.0)
        return 0.0

    # Linux / POSIX fallback via /proc
    try:
        total_kb = 0
        pids = [os.getpid()]
        # Include direct/descendant child processes if readable
        proc_dir = Path("/proc")
        if proc_dir.is_dir():
            ppid_map: Dict[int, List[int]] = {}
            for entry in proc_dir.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="ignore")
                    rparen = stat_txt.rfind(")")
                    fields = stat_txt[rparen + 2 :].split()
                    ppid = int(fields[1])
                    ppid_map.setdefault(ppid, []).append(int(entry.name))
                except Exception:
                    continue
            stack = [os.getpid()]
            seen = {os.getpid()}
            while stack:
                cur = stack.pop()
                for ch in ppid_map.get(cur, []):
                    if ch not in seen:
                        seen.add(ch)
                        pids.append(ch)
                        stack.append(ch)
        for pid in pids:
            try:
                for line in (proc_dir / str(pid) / "status").read_text(encoding="utf-8").splitlines():
                    if line.startswith("VmRSS:"):
                        total_kb += int(line.split()[1])
                        break
            except Exception:
                continue
        return total_kb / 1024.0
    except Exception:
        return 0.0


def _get_tree_rss_mb_windows() -> float:
    """Measure Python + descendant Chromium process tree RSS in MB on Windows via CIM/PowerShell fallback."""
    try:
        import psutil  # type: ignore[import-not-found]

        proc = psutil.Process(os.getpid())
        total = proc.memory_info().rss
        for child in proc.children(recursive=True):
            try:
                total += child.memory_info().rss
            except Exception:
                pass
        return total / (1024.0 * 1024.0)
    except Exception:
        pass

    if os.name != "nt":
        return _get_self_rss_mb()

    # Fast Win32 Toolhelp32 snapshot via ctypes (zero subprocess overhead, zero external deps!)
    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_ulong),
            ("cntUsage", ctypes.c_ulong),
            ("th32ProcessID", ctypes.c_ulong),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", ctypes.c_ulong),
            ("cntThreads", ctypes.c_ulong),
            ("th32ParentProcessID", ctypes.c_ulong),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", ctypes.c_ulong),
            ("szExeFile", ctypes.c_wchar * 260),
        ]

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == ctypes.c_void_p(-1).value:
        return _get_self_rss_mb()

    ppid_map: Dict[int, List[int]] = {}
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                ppid_map.setdefault(int(pe.th32ParentProcessID), []).append(int(pe.th32ProcessID))
                if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        kernel32.CloseHandle(snap)

    my_pid = os.getpid()
    pids = [my_pid]
    seen = {my_pid}
    stack = [my_pid]
    while stack:
        cur = stack.pop()
        for ch in ppid_map.get(cur, []):
            if ch not in seen:
                seen.add(ch)
                pids.append(ch)
                stack.append(ch)

    total_bytes = 0
    for pid in pids:
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h:
            continue
        try:
            mc = PROCESS_MEMORY_COUNTERS()
            mc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            if psapi.GetProcessMemoryInfo(h, ctypes.byref(mc), mc.cb):
                total_bytes += int(mc.WorkingSetSize)
        finally:
            kernel32.CloseHandle(h)

    return total_bytes / (1024.0 * 1024.0) if total_bytes > 0 else _get_self_rss_mb()


def sample_tree_rss_mb() -> float:
    return _get_tree_rss_mb_windows() if os.name == "nt" else _get_self_rss_mb()


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


async def _sample_rss_loop(stop_ev: asyncio.Event, samples: List[float]) -> None:
    while not stop_ev.is_set():
        samples.append(sample_tree_rss_mb())
        try:
            await asyncio.wait_for(stop_ev.wait(), timeout=0.15)
        except asyncio.TimeoutError:
            pass


async def _run_pooled_phase(
    urls: List[str],
    port: int,
    concurrency: int,
    recycle_after: int,
    settle_ms: int,
) -> Dict[str, Any]:
    latencies_ms: List[float] = []
    rss_samples: List[float] = []
    stop_ev = asyncio.Event()
    sampler = asyncio.create_task(_sample_rss_loop(stop_ev, rss_samples))

    drainer_detected = 0
    benign_clean = 0
    errors = 0
    t0 = time.perf_counter()
    worker_sem = asyncio.Semaphore(concurrency)
    async with BrowserPool(max_concurrency=concurrency, recycle_after=recycle_after) as pool:
        async def _one(url: str) -> None:
            nonlocal drainer_detected, benign_clean, errors
            async with worker_sem:
                p0 = time.perf_counter()
                try:
                    res = await probe_with_browser(
                        url,
                        settle_ms=settle_ms,
                        allow_loopback_ports=(port,),
                        pool=pool,
                    )
                    latencies_ms.append((time.perf_counter() - p0) * 1000.0)
                    if "/drainer" in url:
                        if "eth_signTypedData_v4" in res["drainer_signals"]:
                            drainer_detected += 1
                    else:
                        if not res["drainer_signals"]:
                            benign_clean += 1
                except Exception:
                    errors += 1

        await asyncio.gather(*[_one(u) for u in urls])
        stats = pool.stats

    wall_s = time.perf_counter() - t0
    stop_ev.set()
    await sampler
    rss_samples.append(sample_tree_rss_mb())

    return {
        "mode": "browser_pool",
        "probes_total": len(urls),
        "concurrency": concurrency,
        "recycle_after": recycle_after,
        "wall_time_s": round(wall_s, 3),
        "throughput_probes_per_sec": round(len(urls) / wall_s, 2) if wall_s > 0 else 0.0,
        "latency_p50_ms": _percentile(latencies_ms, 50.0),
        "latency_p95_ms": _percentile(latencies_ms, 95.0),
        "latency_mean_ms": round(sum(latencies_ms) / len(latencies_ms), 2) if latencies_ms else 0.0,
        "peak_rss_mb": round(max(rss_samples) if rss_samples else 0.0, 2),
        "drainer_detected": drainer_detected,
        "benign_clean": benign_clean,
        "errors": errors,
        "pool_stats": stats,
        "context_leaks": stats["active_contexts"],
    }


async def _run_cold_baseline_phase(
    urls: List[str],
    port: int,
    concurrency: int,
    settle_ms: int,
) -> Dict[str, Any]:
    latencies_ms: List[float] = []
    rss_samples: List[float] = []
    stop_ev = asyncio.Event()
    sampler = asyncio.create_task(_sample_rss_loop(stop_ev, rss_samples))
    sem = asyncio.Semaphore(concurrency)

    drainer_detected = 0
    benign_clean = 0
    errors = 0
    t0 = time.perf_counter()

    async def _one(url: str) -> None:
        nonlocal drainer_detected, benign_clean, errors
        async with sem:
            p0 = time.perf_counter()
            try:
                res = await probe_with_browser(
                    url,
                    settle_ms=settle_ms,
                    allow_loopback_ports=(port,),
                    use_pool=False,
                )
                latencies_ms.append((time.perf_counter() - p0) * 1000.0)
                if "/drainer" in url:
                    if "eth_signTypedData_v4" in res["drainer_signals"]:
                        drainer_detected += 1
                else:
                    if not res["drainer_signals"]:
                        benign_clean += 1
            except Exception:
                errors += 1

    await asyncio.gather(*[_one(u) for u in urls])
    wall_s = time.perf_counter() - t0
    stop_ev.set()
    await sampler
    rss_samples.append(sample_tree_rss_mb())

    return {
        "mode": "cold_single_launch",
        "probes_total": len(urls),
        "concurrency": concurrency,
        "wall_time_s": round(wall_s, 3),
        "throughput_probes_per_sec": round(len(urls) / wall_s, 2) if wall_s > 0 else 0.0,
        "latency_p50_ms": _percentile(latencies_ms, 50.0),
        "latency_p95_ms": _percentile(latencies_ms, 95.0),
        "latency_mean_ms": round(sum(latencies_ms) / len(latencies_ms), 2) if latencies_ms else 0.0,
        "peak_rss_mb": round(max(rss_samples) if rss_samples else 0.0, 2),
        "drainer_detected": drainer_detected,
        "benign_clean": benign_clean,
        "errors": errors,
        "chromium_launches": len(urls),
    }


def run_benchmark(
    *,
    total_probes: int = 24,
    concurrency: int = 4,
    recycle_after: int = 32,
    settle_ms: int = 120,
) -> Dict[str, Any]:
    with _serve_bench_pages() as (port, base_url):
        urls = [
            f"{base_url}/drainer?i={idx}" if idx % 2 == 0 else f"{base_url}/benign?i={idx}"
            for idx in range(total_probes)
        ]

        async def _execute() -> Tuple[Dict[str, Any], Dict[str, Any]]:
            pooled = await _run_pooled_phase(
                urls=urls,
                port=port,
                concurrency=concurrency,
                recycle_after=recycle_after,
                settle_ms=settle_ms,
            )
            cold = await _run_cold_baseline_phase(
                urls=urls,
                port=port,
                concurrency=concurrency,
                settle_ms=settle_ms,
            )
            return pooled, cold

        pooled_res, cold_res = asyncio.run(_execute())

    speedup = (
        round(cold_res["wall_time_s"] / pooled_res["wall_time_s"], 2)
        if pooled_res["wall_time_s"] > 0
        else 0.0
    )
    ram_reduction_pct = (
        round(
            ((cold_res["peak_rss_mb"] - pooled_res["peak_rss_mb"]) / cold_res["peak_rss_mb"]) * 100.0,
            2,
        )
        if cold_res["peak_rss_mb"] > 0
        else 0.0
    )

    return {
        "benchmark": "vantage_playwright_browser_pool",
        "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "total_probes": total_probes,
        "concurrency": concurrency,
        "recycle_after": recycle_after,
        "settle_ms": settle_ms,
        "pooled": pooled_res,
        "cold_baseline": cold_res,
        "comparison": {
            "throughput_speedup_x": speedup,
            "p50_latency_speedup_x": (
                round(cold_res["latency_p50_ms"] / pooled_res["latency_p50_ms"], 2)
                if pooled_res["latency_p50_ms"] > 0
                else 0.0
            ),
            "peak_rss_delta_mb": round(cold_res["peak_rss_mb"] - pooled_res["peak_rss_mb"], 2),
            "peak_rss_reduction_pct": ram_reduction_pct,
            "zero_context_leaks": pooled_res["context_leaks"] == 0,
            "accuracy_100pct": (
                pooled_res["errors"] == 0
                and cold_res["errors"] == 0
                and pooled_res["drainer_detected"] == (total_probes + 1) // 2
                and pooled_res["benign_clean"] == total_probes // 2
            ),
        },
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Vantage Playwright BrowserPool vs cold launch")
    parser.add_argument("--probes", type=int, default=24, help="Total concurrent probes to run")
    parser.add_argument("--concurrency", type=int, default=4, help="Max concurrent browser contexts")
    parser.add_argument("--recycle-after", type=int, default=32, help="Recycle Chromium after N contexts")
    parser.add_argument("--settle-ms", type=int, default=120, help="Per-page DOM settle delay in ms")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args(argv)

    report = run_benchmark(
        total_probes=args.probes,
        concurrency=args.concurrency,
        recycle_after=args.recycle_after,
        settle_ms=args.settle_ms,
    )
    rendered = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["comparison"]["zero_context_leaks"] and report["comparison"]["accuracy_100pct"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
