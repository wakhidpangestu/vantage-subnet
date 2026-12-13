"""Tier-1 QuickJS sandbox benchmark on real and project corpora.

Runs `vantage jsbox` (page scripts executed in QuickJS under a 2 MiB limit against a zero-key
EIP-6963 honey wallet) on:

  live_defi   the live top-20 DeFi frontends from artifacts/phase3/wild_corpus_benchmark.json,
              fetched now over HTTPS, scored three ways: inline scripts at 2 MiB, inline +
              external bundles at 2 MiB, and inline + external at 64 MiB
  canary      this project's canary server: the drainer page (APAC-ID) and the decoy (US-DC)
  heldout     the 30 held-out specimens of scripts/benchmarks/benchmark_wild_corpus.py

Writes artifacts/phase3/tier1_quickjs_benchmark.json. Nothing is executed outside the sandbox.

  python scripts/benchmarks/bench_tier1_quickjs.py [--max-external 8]
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BIN = ROOT / "rust" / "target" / "release" / ("vantage.exe" if sys.platform == "win32" else "vantage")
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
MAX_SCRIPT_BYTES = 3 * 1024 * 1024


def jsbox(html: str, url: str, memory_mb: int, externals: Optional[Dict[str, str]] = None, budget_ms: int = 300) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "page.html"
        page.write_text(html, encoding="utf-8")
        cmd = [str(BIN), "jsbox", "--file", str(page), "--url", url, "--memory-mb", str(memory_mb), "--budget-ms", str(budget_ms)]
        for i, (src, code) in enumerate((externals or {}).items()):
            p = Path(tmp) / f"ext{i}.js"
            p.write_text(code, encoding="utf-8")
            cmd += ["--external", f"{src}={p}"]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=120)
        if r.returncode != 0:
            return {"error": r.stderr.strip()[:300]}
        return json.loads(r.stdout)


def summary(rep: Dict[str, Any]) -> Dict[str, Any]:
    if "error" in rep:
        return {"failed": rep["error"]}
    return {
        "malicious": rep["malicious"],
        "findings": [f"{f['severity']}:{f['rule']}" for f in rep["findings"]],
        "wallet_methods": [c["method"] for c in rep["wallet_calls"]],
        "scripts_run": rep["scripts_run"],
        "js_errors": len(rep["errors"]),
        "out_of_memory": rep["out_of_memory"],
        "interrupted": rep["interrupted"],
        "memory_used_bytes": rep["memory_used_bytes"],
        "elapsed_ms": round(rep["elapsed_us"] / 1000, 2),
    }


def _script_srcs(html: str) -> List[str]:
    from html.parser import HTMLParser

    class P(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.srcs: List[str] = []

        def handle_starttag(self, tag: str, attrs: List[Any]) -> None:
            if tag == "script":
                d = dict(attrs)
                if d.get("src") and "json" not in (d.get("type") or ""):
                    self.srcs.append(d["src"])

    p = P()
    p.feed(html)
    return p.srcs


def run_live_defi(max_external: int) -> Dict[str, Any]:
    wild = json.loads((ROOT / "artifacts" / "phase3" / "wild_corpus_benchmark.json").read_text(encoding="utf-8"))
    sites = [s["url"] for s in wild["live_defi"]["sites"]]
    rows: List[Dict[str, Any]] = []
    with httpx.Client(timeout=15, follow_redirects=True, headers={"User-Agent": UA}) as http:
        for url in sites:
            row: Dict[str, Any] = {"url": url}
            try:
                resp = http.get(url)
                row["status_code"] = resp.status_code
                html = resp.text
            except Exception as exc:
                row["fetch_error"] = type(exc).__name__
                rows.append(row)
                print(f"{url}: fetch error {row['fetch_error']}")
                continue
            externals: Dict[str, str] = {}
            ext_bytes = 0
            for src in _script_srcs(html)[:max_external]:
                full = urljoin(str(resp.url), src)
                if urlsplit(full).scheme != "https":
                    continue
                try:
                    r2 = http.get(full)
                    if r2.status_code == 200 and len(r2.content) <= MAX_SCRIPT_BYTES:
                        externals[src] = r2.text
                        ext_bytes += len(r2.content)
                except Exception:
                    pass
            row["external_scripts_fetched"] = len(externals)
            row["external_bytes"] = ext_bytes
            row["inline_2mib"] = summary(jsbox(html, str(resp.url), 2))
            row["full_2mib"] = summary(jsbox(html, str(resp.url), 2, externals, budget_ms=2000))
            row["full_64mib"] = summary(jsbox(html, str(resp.url), 64, externals, budget_ms=2000))
            rows.append(row)
            print(f"{url}: ext={len(externals)} inline={row['inline_2mib'].get('malicious')} "
                  f"full2={row['full_2mib'].get('malicious')}/oom={row['full_2mib'].get('out_of_memory')} "
                  f"full64={row['full_64mib'].get('malicious')}/oom={row['full_64mib'].get('out_of_memory')}")
    ok = [r for r in rows if "inline_2mib" in r]

    def rate(key: str, field: str) -> int:
        return sum(1 for r in ok if r[key].get(field))

    return {
        "sites": rows,
        "fetched": len(ok),
        "false_positives_inline_2mib": rate("inline_2mib", "malicious"),
        "false_positives_full_2mib": rate("full_2mib", "malicious"),
        "false_positives_full_64mib": rate("full_64mib", "malicious"),
        "out_of_memory_full_2mib": rate("full_2mib", "out_of_memory"),
        "out_of_memory_full_64mib": rate("full_64mib", "out_of_memory"),
        "interrupted_full_64mib": rate("full_64mib", "interrupted"),
        "elapsed_ms_p50_inline": statistics.median([r["inline_2mib"]["elapsed_ms"] for r in ok]) if ok else None,
        "elapsed_ms_p50_full_64mib": statistics.median([r["full_64mib"]["elapsed_ms"] for r in ok if "elapsed_ms" in r["full_64mib"]]) if ok else None,
    }


def run_canary() -> Dict[str, Any]:
    from fastapi.testclient import TestClient

    from scripts.servers.canary_server import app

    client = TestClient(app)
    out = {}
    for region in ("APAC-ID", "LATAM-BR", "US-DC"):
        html = client.get("/", headers={"X-Vantage-Region": region}).text
        rep = summary(jsbox(html, "https://canary.vantage.test/", 2))
        out[region] = rep
        print(f"canary {region}: {rep}")
    return out


def run_heldout() -> Dict[str, Any]:
    from scripts.benchmarks.benchmark_wild_corpus import build_heldout_wild_corpus

    rows = []
    for sp in build_heldout_wild_corpus():
        rep = jsbox(sp.html, sp.origin, 2)
        s = summary(rep)
        rows.append({"specimen_id": sp.specimen_id, "expected_malicious": sp.expected_malicious, **s})
    mal = [r for r in rows if r["expected_malicious"]]
    ben = [r for r in rows if not r["expected_malicious"]]
    tp = sum(1 for r in mal if r.get("malicious"))
    fp = sum(1 for r in ben if r.get("malicious"))
    return {
        "specimens": rows,
        "malicious_specimens": len(mal),
        "benign_specimens": len(ben),
        "detected_by_execution": tp,
        "false_positives": fp,
        "specimens_with_js_errors": sum(1 for r in rows if r.get("js_errors")),
        "note": "These specimens are short synthetic snippets; many reference undefined variables, so "
        "they throw when actually executed. Detection here counts only what the script really asked "
        "the honey wallet to sign.",
    }


def _metrics(rows: List[Dict[str, Any]], key: str) -> Dict[str, Any]:
    tp = sum(1 for r in rows if r["expected_malicious"] and r[key])
    fn = sum(1 for r in rows if r["expected_malicious"] and not r[key])
    fp = sum(1 for r in rows if not r["expected_malicious"] and r[key])
    tn = sum(1 for r in rows if not r["expected_malicious"] and not r[key])
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3)}


def run_behavioral() -> Dict[str, Any]:
    """Static marker parser vs dynamic QuickJS execution on the same functional pages."""
    from scripts.benchmarks.behavioral_kits import all_kits
    from subnet.detector.drainer_parser import analyze_html

    rows = []
    for kit in all_kits():
        static = analyze_html(kit.html)
        dyn = summary(jsbox(kit.html, "https://dapp.example/", 2))
        rows.append({
            "kit_id": kit.kit_id, "family": kit.family, "technique": kit.technique,
            "expected_malicious": kit.malicious,
            "static_malicious": bool(static.is_malicious), "static_signals": list(static.signals),
            "dynamic_malicious": bool(dyn.get("malicious")), "dynamic_findings": dyn.get("findings"),
            "dynamic_wallet_methods": dyn.get("wallet_methods"), "js_errors": dyn.get("js_errors"),
            "elapsed_ms": dyn.get("elapsed_ms"),
        })
        print(f"{kit.kit_id}: expected={kit.malicious} static={rows[-1]['static_malicious']} dynamic={rows[-1]['dynamic_malicious']}")
    return {
        "kits": rows,
        "static_parser": _metrics(rows, "static_malicious"),
        "dynamic_quickjs": _metrics(rows, "dynamic_malicious"),
        "dynamic_elapsed_ms_p50": statistics.median(r["elapsed_ms"] for r in rows),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-external", type=int, default=8)
    ap.add_argument("--out", type=Path, default=ROOT / "artifacts" / "phase3" / "tier1_quickjs_benchmark.json")
    ap.add_argument("--skip-live", action="store_true")
    args = ap.parse_args()
    if not BIN.exists():
        raise SystemExit(f"build the CLI first: cargo build --release -p vantage-cli ({BIN})")
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": "QuickJS (quickjs-ng via rquickjs 0.15) in `vantage jsbox` (rust/crates/vantage-jsbox)",
        "canary": run_canary(),
        "behavioral_kits": run_behavioral(),
        "heldout": run_heldout(),
        "live_defi": None if args.skip_live else run_live_defi(args.max_external),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    b = report["behavioral_kits"]
    print("behavioral static:", b["static_parser"], "dynamic:", b["dynamic_quickjs"])
    h = report["heldout"]
    print(f"heldout: {h['detected_by_execution']}/{h['malicious_specimens']} detected, {h['false_positives']} FP, "
          f"{h['specimens_with_js_errors']} with JS errors")
    if report["live_defi"]:
        ld = {k: v for k, v in report["live_defi"].items() if k != "sites"}
        print(json.dumps(ld, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
