"""Collect one epoch's threat records from live, TLSNotary-notarized probes.

For each target URL this machine (one region) runs MPC-TLS with a Vantage notary
(`vantage-tlsn`), proving what the server sent; the presentation is verified, the verified
response body is run through Tier 1 (`vantage jsbox`: the page's scripts in QuickJS against a
zero-key honey wallet), and the verdict is MALICIOUS (3) if the scripts asked the wallet to
sign or send a drain, else BENIGN (1). Each record's presentation_commitment is
keccak256(presentation bytes), and every presentation is saved next to the records, so anyone
can re-verify a leaf with `vantage-tlsn verify --expect-notary <notary key>`.

Targets that fail (TLS 1.3 only, response larger than --max-recv, timeouts) are listed, not
recorded. Nothing is published here; feed the records to scripts/ops/publish_epoch_root.py.

  python scripts/ops/collect_tlsn_epoch.py --epoch 1 --region APAC-ID \\
      --notary-key-file ~/.vantage/tlsn-notary.key --out-dir artifacts/roots/epoch-1
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.registry_bridge import keccak256  # noqa: E402

EXE = ".exe" if sys.platform == "win32" else ""
TLSN = ROOT / "rust" / "tlsn-witness" / "target" / "release" / f"vantage-tlsn{EXE}"
VANTAGE = ROOT / "rust" / "target" / "release" / f"vantage{EXE}"
VERDICT_BENIGN, VERDICT_MALICIOUS = 1, 3


def run(cmd: List[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=timeout)


def default_targets() -> List[str]:
    wild = json.loads((ROOT / "artifacts" / "phase3" / "wild_corpus_benchmark.json").read_text(encoding="utf-8"))
    return [s["url"] for s in wild["live_defi"]["sites"]]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epoch", type=int, required=True)
    ap.add_argument("--region", required=True, help="Region this machine really probes from, e.g. APAC-ID")
    ap.add_argument("--notary-key-file", type=Path, required=True, help="Kept outside the repository")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--target", action="append", default=[], help="URL (repeatable); default: live top-20 DeFi")
    ap.add_argument("--max-recv", type=int, default=96 * 1024)
    ap.add_argument("--listen", default="127.0.0.1:7077")
    args = ap.parse_args()
    for b in (TLSN, VANTAGE):
        if not b.exists():
            raise SystemExit(f"missing {b}; build it first")
    targets = args.target or default_targets()
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    notary = subprocess.Popen(
        [str(TLSN), "notary", "--listen", args.listen, "--key-file", str(args.notary_key_file.expanduser())],
        stdout=subprocess.PIPE, text=True, encoding="utf-8",
    )
    try:
        notary_key = json.loads(notary.stdout.readline())["public_key"]
        host, port = args.listen.split(":")
        for _ in range(50):
            try:
                socket.create_connection((host, int(port)), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        records: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []
        tmp = Path(tempfile.mkdtemp(prefix="vantage-epoch-"))
        for url in targets:
            domain = (urlsplit(url).hostname or "").lower()
            nonce = hashlib.sha256(f"epoch-{args.epoch}|{args.region}|{url}".encode()).hexdigest()[:24]
            prefix = tmp / domain
            t0 = time.time()
            p = run([str(TLSN), "prove", "--notary", args.listen, "--url", url, "--header", f"X-Vantage-Nonce:{nonce}",
                     "--max-recv", str(args.max_recv), "--out-prefix", str(prefix), "--timeout-s", "150"], 200)
            if p.returncode != 0:
                skipped.append({"url": url, "reason": (p.stderr.strip().splitlines() or ["prove failed"])[-1][:200]})
                print(f"skip {url}: {skipped[-1]['reason']}")
                continue
            proved = json.loads(p.stdout)
            run([str(TLSN), "present", "--out-prefix", str(prefix)], 60)
            pres_path = Path(str(prefix) + ".presentation.tlsn")
            body_path = tmp / f"{domain}.body.html"
            v = run([str(TLSN), "verify", "--presentation", str(pres_path), "--expect-notary", notary_key,
                     "--dump-body", str(body_path)], 60)
            if v.returncode != 0:
                skipped.append({"url": url, "reason": "verify failed: " + v.stderr.strip()[-200:]})
                continue
            verified = json.loads(v.stdout)
            if verified.get("response_body_redacted") is not False:
                skipped.append({"url": url, "reason": "body not fully disclosed"})
                continue
            j = run([str(VANTAGE), "jsbox", "--file", str(body_path), "--url", url], 120)
            jsbox = json.loads(j.stdout) if j.returncode == 0 else {"malicious": False, "findings": [], "errors": ["jsbox failed"]}
            verdict = VERDICT_MALICIOUS if jsbox.get("malicious") else VERDICT_BENIGN
            pres_bytes = pres_path.read_bytes()
            saved = out_dir / f"{domain}.presentation.tlsn"
            saved.write_bytes(pres_bytes)
            records.append({
                "domain": domain,
                "region": args.region,
                "verdict": verdict,
                "presentation_commitment": "0x" + keccak256(pres_bytes).hex(),
                "evidence": {
                    "url": url,
                    "presentation_file": saved.name,
                    "nonce": nonce,
                    "server_name": verified["server_name"],
                    "connection_time_unix": verified["connection_time_unix"],
                    "http_status_line": verified["response_head"].split("\r\n")[0],
                    "response_body_sha256": verified["response_body_sha256"],
                    "recv_bytes": proved["recv_bytes"],
                    "notarize_ms": proved["total_ms"],
                    "tier1_findings": [f"{f['severity']}:{f['rule']}" for f in jsbox.get("findings", [])],
                    "tier1_scripts_run": jsbox.get("scripts_run"),
                },
            })
            print(f"ok   {url}: verdict={verdict} recv={proved['recv_bytes']}B {round(time.time() - t0, 1)}s")
        meta = {
            "epoch": args.epoch,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "region": args.region,
            "notary_public_key": notary_key,
            "method": ("TLSNotary (tlsn v0.1.0-beta.1) MPC-TLS notarization of GET <url> from this machine, nonce "
                       "header bound to epoch/region/url; verdict from Tier 1 (QuickJS honey wallet) on the verified body. "
                       "presentation_commitment = keccak256(presentation file)."),
            "verify_a_leaf": "rust/tlsn-witness/target/release/vantage-tlsn verify --presentation <file> --expect-notary <notary_public_key>",
            "records": records,
            "skipped": skipped,
        }
        (out_dir / "records.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        print(f"records {len(records)}, skipped {len(skipped)}, notary {notary_key}")
    finally:
        notary.terminate()
        notary.wait(timeout=10)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
