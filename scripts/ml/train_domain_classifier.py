"""Train the Tier-1 phishing-origin classifier and export it to ONNX for Rust and web inference.

Data, all from public Git repositories and recorded with commit or SHA-256 in the output:
  phishing  MetaMask eth-phishing-detect and Scam Sniffer scam-database, every daily snapshot up to
            CUTOFF (see scripts/ops/blocklist_study.py, which downloads and pins them)
  benign    Chrome UX Report top-1M sites (zakird/crux-top-lists), plus real crypto project sites from
            ethereum-lists/chains and trustwallet/assets, weighted up so the model does not learn
            "looks like crypto" = phishing

Split, so that the reported numbers look like production:
  phishing test  domains that first appeared on either list AFTER the cutoff, whose site is not in training
  benign test    15% of benign sites, held out by site. Another 15% picks the threshold.

Features (identical in rust/crates/vantage-ml and web/src/lib/origin-model.mjs, pinned by
tests/parity.json): host normalized (lower case, no scheme/path/port, no leading "www.", no trailing
dot), wrapped as "^host$"; character 3-, 4- and 5-grams hashed with 32-bit FNV-1a into 65536 buckets,
counted and L2-normalized; then 6 numeric features: length/64, digit ratio, hyphens/5, dots/5, punycode
flag, character entropy/5 (each capped at 1).
Model: L2 logistic regression, exported as MatMul + Add + Sigmoid (plain ONNX opset 13).

  python scripts/ml/train_domain_classifier.py --snapshots DIR --cutoff 2026-12-13 --crux current.csv.gz \
      --chains-repo chains --trustwallet-repo assets
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import math
from multiprocessing import Pool
from pathlib import Path
import random
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Sequence, Set, Tuple

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
from onnx.reference import ReferenceEvaluator
from scipy import sparse
from sklearn.linear_model import SGDClassifier

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.blocklist_study import entries  # noqa: E402
from scripts.ops.field_study import site_of, wilson_interval  # noqa: E402

CRATE = ROOT / "rust" / "crates" / "vantage-ml"
WEB_MODEL = ROOT / "web" / "data" / "origin-model.json"
BUCKETS = 65536
NGRAMS = (3, 4, 5)
N_NUMERIC = 6
FEATURES = BUCKETS + N_NUMERIC
SEED = 42
CRYPTO_WEIGHT = 8.0
CRUX_TRAIN = 450_000
CRUX_EVAL = 100_000
MAX_CRYPTO_FPR = 0.01


def normalize(host: str) -> str:
    h = host.strip().lower()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in h:
        h = h.rsplit("@", 1)[1]
    if h.startswith("[") or h.count(":") == 1:
        h = h.split(":", 1)[0] if not h.startswith("[") else h
    h = h.rstrip(".")
    if h.startswith("www."):
        h = h[4:]
    return h


def fnv1a(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def featurize(host: str) -> Tuple[Dict[int, float], List[float]]:
    h = normalize(host)
    s = f"^{h}$".encode("utf-8")
    counts: Dict[int, float] = {}
    for n in NGRAMS:
        for i in range(0, max(0, len(s) - n + 1)):
            idx = fnv1a(s[i : i + n]) % BUCKETS
            counts[idx] = counts.get(idx, 0.0) + 1.0
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    grams = {k: v / norm for k, v in counts.items()}
    length = len(h)
    digits = sum(c.isdigit() for c in h)
    freq: Dict[str, int] = {}
    for c in h:
        freq[c] = freq.get(c, 0) + 1
    entropy = -sum((v / length) * math.log2(v / length) for v in freq.values()) if length else 0.0
    numeric = [
        min(length, 64) / 64.0,
        digits / length if length else 0.0,
        min(h.count("-"), 5) / 5.0,
        min(h.count("."), 5) / 5.0,
        1.0 if "xn--" in h else 0.0,
        min(entropy / 5.0, 1.0),
    ]
    return grams, numeric


def dense(host: str) -> np.ndarray:
    grams, numeric = featurize(host)
    x = np.zeros(FEATURES, dtype=np.float32)
    for k, v in grams.items():
        x[k] = v
    x[BUCKETS:] = numeric
    return x


def export_onnx(coef: np.ndarray, intercept: float, path: Path) -> None:
    w = numpy_helper.from_array(coef.astype(np.float32).reshape(FEATURES, 1), "W")
    b = numpy_helper.from_array(np.array([intercept], dtype=np.float32), "B")
    graph = helper.make_graph(
        [
            helper.make_node("MatMul", ["x", "W"], ["z0"]),
            helper.make_node("Add", ["z0", "B"], ["z"]),
            helper.make_node("Sigmoid", ["z"], ["p"]),
        ],
        "vantage_domain_phishing",
        [helper.make_tensor_value_info("x", TensorProto.FLOAT, ["N", FEATURES])],
        [helper.make_tensor_value_info("p", TensorProto.FLOAT, ["N", 1])],
        [w, b],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], producer_name="vantage")
    model.ir_version = 8
    onnx.checker.check_model(model)
    path.write_bytes(model.SerializeToString())


def _csr_part(hosts: Sequence[str]) -> Tuple[List[int], List[int], List[float]]:
    indptr, cols, vals = [0], [], []
    for host in hosts:
        grams, numeric = featurize(host)
        cols.extend(grams)
        vals.extend(grams.values())
        for j, v in enumerate(numeric):
            if v:
                cols.append(BUCKETS + j)
                vals.append(v)
        indptr.append(len(cols))
    return indptr, cols, vals


def _csr(hosts: Sequence[str]) -> sparse.csr_matrix:
    indptr, cols, vals = _csr_part(hosts)
    return sparse.csr_matrix((np.array(vals, dtype=np.float32), cols, indptr), shape=(len(hosts), FEATURES))


def matrix(hosts: Sequence[str]) -> sparse.csr_matrix:
    chunks = [hosts[i : i + 5000] for i in range(0, len(hosts), 5000)]
    if len(chunks) < 4:
        return _csr(hosts)
    with Pool() as pool:
        return sparse.vstack(pool.map(_csr, chunks)).tocsr()


def listed_hosts(paths: Iterable[Path]) -> Set[str]:
    """Listed hosts. Entries that name one page of a larger site are not a label for the site."""
    return {normalize(e) for p in paths for e in entries(p.read_text(encoding="utf-8")) if "/" not in e}


def crypto_sites(chains: Path, trustwallet: Path) -> Set[str]:
    urls: List[Any] = []
    for path in chains.glob("_data/chains/*.json"):
        chain = json.loads(path.read_text(encoding="utf-8"))
        urls += [chain.get("infoURL"), *(e.get("url") for e in chain.get("explorers", []))]
    for path in trustwallet.glob("blockchains/*/info/info.json"):
        info = json.loads(path.read_text(encoding="utf-8"))
        urls += [info.get("website"), info.get("explorer")]
    hosts = {normalize(u) for u in urls if isinstance(u, str)}
    return {h for h in hosts if "." in h and h != "github.com"}


def git_head(repo: Path) -> str:
    return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()


def rate(p: np.ndarray, threshold: float) -> Dict[str, Any]:
    hits = int((p >= threshold).sum())
    return {"n": len(p), "flagged": hits, "share": round(hits / len(p), 4), "ci95": wilson_interval(hits, len(p))}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshots", type=Path, required=True, help="Directory filled by blocklist_study download.")
    ap.add_argument("--cutoff", required=True, help="Last snapshot date (YYYY-MM-DD) used for training.")
    ap.add_argument("--crux", type=Path, required=True)
    ap.add_argument("--chains-repo", type=Path, required=True)
    ap.add_argument("--trustwallet-repo", type=Path, required=True)
    ap.add_argument("--metrics-out", type=Path, default=ROOT / "artifacts" / "real_world" / "origin_model.json")
    args = ap.parse_args()

    lists = ("metamask", "scamsniffer")
    days = {name: sorted((args.snapshots / name).glob("*.json")) for name in lists}
    phish = listed_hosts(p for name in lists for p in days[name] if p.stem <= args.cutoff)
    phish_sites = {site_of(h) for h in phish}
    later = {
        name: sorted(h for h in listed_hosts(p for p in days[name] if p.stem > args.cutoff) - phish if site_of(h) not in phish_sites)
        for name in lists
    }
    listed = phish.union(*later.values())
    config = json.loads(days["metamask"][-1].read_text(encoding="utf-8"))
    allow = {normalize(d) for d in config["whitelist"] + config["fuzzylist"]}

    crux = [normalize(r.rsplit(",", 1)[0]) for r in gzip.decompress(args.crux.read_bytes()).decode("utf-8").splitlines()[1:]]
    crypto = crypto_sites(args.chains_repo, args.trustwallet_repo) - listed
    popular = sorted(set(crux) - listed - crypto)
    wild = json.loads((ROOT / "artifacts" / "phase3" / "wild_corpus_benchmark.json").read_text(encoding="utf-8"))
    live = sorted({normalize(s["url"]) for s in wild["live_defi"]["sites"]})
    live_sites = {site_of(h) for h in live}

    rng = random.Random(SEED)
    sites = sorted({site_of(h) for h in crypto.union(popular)} - live_sites)
    rng.shuffle(sites)
    cut = len(sites) * 15 // 100
    calibration, test = set(sites[:cut]), set(sites[cut : 2 * cut])
    rng.shuffle(popular)

    def pick(hosts: Iterable[str], where: Set[str], limit: int = sys.maxsize) -> List[str]:
        return [h for h in hosts if site_of(h) in where][:limit]

    train_sites = set(sites[2 * cut :])
    crypto_sorted = sorted(crypto)
    pop_train, crypto_train = pick(popular, train_sites, CRUX_TRAIN), pick(crypto_sorted, train_sites)
    held = {
        "crypto_calibration": pick(crypto_sorted, calibration),
        "crypto_test": pick(crypto_sorted, test),
        "popular_test": pick(popular, test, CRUX_EVAL),
        "live_defi": live,
        **{f"new_{name}": hosts for name, hosts in later.items()},
    }

    positives = sorted(phish)
    negatives = pop_train + sorted(allow - phish - set(live))
    hosts = positives + negatives + crypto_train
    y = np.array([1] * len(positives) + [0] * (len(negatives) + len(crypto_train)))
    weights = np.array([1.0] * (len(positives) + len(negatives)) + [CRYPTO_WEIGHT] * len(crypto_train))
    clf = SGDClassifier(loss="log_loss", alpha=1e-7, max_iter=12, tol=None, average=True, random_state=SEED)
    clf.fit(matrix(hosts), y, sample_weight=weights)
    coef, intercept = clf.coef_[0].astype(np.float32), float(clf.intercept_[0])

    model_path = CRATE / "model" / "domain_phishing.onnx"
    export_onnx(coef, intercept, model_path)
    sess = ReferenceEvaluator(str(model_path))

    def score(names: Sequence[str]) -> np.ndarray:
        return clf.predict_proba(matrix(names))[:, 1]

    p = {name: score(names) for name, names in held.items()}
    # Smallest threshold that flags at most 1% of the crypto sites kept aside for this choice.
    ranked = np.sort(p["crypto_calibration"])[::-1]
    threshold = float(np.nextafter(np.float32(ranked[int(len(ranked) * MAX_CRYPTO_FPR)]), np.float32(1.0)))

    probe = [h for hosts_ in held.values() for h in hosts_[:12]]
    probe += ["https://www.app.uniswap.org/swap?x=1", "XN--80AK6AA92E.COM.", "claim-airdrop-uniswap.io", "metamask-wallet-restore.app"]
    parity = [{"input": h, "normalized": normalize(h), "p": float(sess.run(None, {"x": dense(h)[None, :]})[0][0, 0])} for h in probe]
    max_diff = float(np.max(np.abs(np.array([x["p"] for x in parity]) - score(probe))))
    assert max_diff < 1e-4, max_diff
    (CRATE / "tests" / "parity.json").write_text(json.dumps(parity, indent=1) + "\n", encoding="utf-8")

    meta = {
        "model": "logistic regression over hashed character n-grams",
        "buckets": BUCKETS, "ngrams": list(NGRAMS), "numeric_features": N_NUMERIC, "features": FEATURES,
        "hash": "fnv1a32(utf8 n-gram of '^host$') % buckets",
        "threshold_high_risk": round(threshold, 6),
        "trained_on_lists_up_to": args.cutoff,
    }
    (CRATE / "model" / "domain_phishing.meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    WEB_MODEL.parent.mkdir(parents=True, exist_ok=True)
    web = {**meta, "intercept": intercept, "weights_f32le_base64": base64.b64encode(coef.astype("<f4").tobytes()).decode("ascii")}
    WEB_MODEL.write_text(json.dumps(web) + "\n", encoding="utf-8")

    threshold = meta["threshold_high_risk"]
    report = {
        "schema": "vantage-origin-model/2",
        "data": {
            "phishing": f"metamask and scamsniffer daily snapshots {days['metamask'][0].stem} to {args.cutoff}, pinned in blocklist_manifest.json",
            "crux_sha256": hashlib.sha256(args.crux.read_bytes()).hexdigest(),
            "ethereum_lists_chains_commit": git_head(args.chains_repo),
            "trustwallet_assets_commit": git_head(args.trustwallet_repo),
            "train": {"phishing": len(positives), "popular": len(negatives), "crypto_sites": len(crypto_train)},
            "phishing_test_window": [args.cutoff, days["metamask"][-1].stem],
        },
        "model": {**meta, "onnx_bytes": model_path.stat().st_size, "onnx_vs_sklearn_max_abs_diff": max_diff},
        "at_high_risk_threshold": {name: rate(v, threshold) for name, v in p.items() if name != "crypto_calibration"},
        "live_defi_flagged": [h for h, v in zip(live, p["live_defi"]) if v >= threshold],
        "limits": [
            "The score reads the domain name only. It cannot see page content.",
            "Bucket count and regularisation were compared on this same phishing test window. Re-test on later domains.",
            "The list operators' own choices decide what counts as phishing here.",
            "A score is a caution, never a block on its own.",
        ],
    }
    args.metrics_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
