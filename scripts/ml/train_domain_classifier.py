"""Train the Tier-1 phishing-origin classifier and export it to ONNX for Rust inference.

Data (both public, recorded with their SHA-256 in the output):
  phishing  MetaMask eth-phishing-detect `src/config.json` blacklist (curated wallet-phishing domains)
  benign    Tranco top-1M research ranking, ranks 1..BENIGN_MAX_RANK, minus anything on the blacklist,
            plus every protocol homepage listed by DefiLlama (api.llama.fi/protocols), weighted up so
            the model does not learn "looks like crypto" = phishing. The live top-20 DeFi frontends
            used as a check are removed from training by registrable domain.

Features (identical in rust/crates/vantage-ml, pinned by tests/parity.json there):
  host normalized (lower case, no scheme/path/port, no leading "www.", no trailing dot), wrapped as
  "^host$"; character 3-, 4- and 5-grams hashed with 32-bit FNV-1a into 16384 buckets, counted and
  L2-normalized; then 6 numeric features: length/64, digit ratio, hyphens/5, dots/5, punycode flag,
  character entropy/5 (each capped at 1).
Model: L2 logistic regression, exported as MatMul + Add + Sigmoid (plain ONNX opset 13).

  python scripts/ml/train_domain_classifier.py --phishing-json config.json --tranco-zip top-1m.csv.zip \
      --defillama-json protocols.json
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import random
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
from onnx.reference import ReferenceEvaluator
from scipy import sparse
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[2]
CRATE = ROOT / "rust" / "crates" / "vantage-ml"
BUCKETS = 16384
NGRAMS = (3, 4, 5)
N_NUMERIC = 6
FEATURES = BUCKETS + N_NUMERIC
BENIGN_MAX_RANK = 300_000
SEED = 42
DEFI_WEIGHT = 8.0
CRYPTO_WORDS = ("swap", "wallet", "finance", "bridge", "dex", "nft", "chain", "defi", "coin", "token", "crypto", "stake", "airdrop", "claim")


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


def registrable(host: str) -> str:
    parts = normalize(host).split(".")
    return ".".join(parts[-2:])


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


def matrix(hosts: Sequence[str]) -> sparse.csr_matrix:
    rows, cols, vals = [], [], []
    for r, host in enumerate(hosts):
        grams, numeric = featurize(host)
        for k, v in grams.items():
            rows.append(r)
            cols.append(k)
            vals.append(v)
        for j, v in enumerate(numeric):
            if v:
                rows.append(r)
                cols.append(BUCKETS + j)
                vals.append(v)
    return sparse.csr_matrix((np.array(vals, dtype=np.float32), (rows, cols)), shape=(len(hosts), FEATURES))


def dense(host: str) -> np.ndarray:
    grams, numeric = featurize(host)
    x = np.zeros(FEATURES, dtype=np.float32)
    for k, v in grams.items():
        x[k] = v
    x[BUCKETS:] = numeric
    return x


def metrics(y: np.ndarray, p: np.ndarray, thr: float) -> Dict[str, float]:
    pred = (p >= thr).astype(int)
    pr, rc, f1, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    neg = y == 0
    return {
        "threshold": round(thr, 4),
        "precision": round(float(pr), 4),
        "recall": round(float(rc), 4),
        "f1": round(float(f1), 4),
        "false_positive_rate": round(float(pred[neg].mean()) if neg.any() else 0.0, 5),
        "roc_auc": round(float(roc_auc_score(y, p)), 4) if len(set(y.tolist())) == 2 else None,
        "n": int(len(y)),
    }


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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phishing-json", type=Path, required=True)
    ap.add_argument("--tranco-zip", type=Path, required=True)
    ap.add_argument("--defillama-json", type=Path, required=True)
    ap.add_argument("--metrics-out", type=Path, default=ROOT / "artifacts" / "phase3" / "tier1_domain_classifier.json")
    args = ap.parse_args()

    raw_phish = args.phishing_json.read_bytes()
    raw_tranco = args.tranco_zip.read_bytes()
    raw_llama = args.defillama_json.read_bytes()
    cfg = json.loads(raw_phish)
    phish = sorted({normalize(d) for d in cfg["blacklist"] if normalize(d)})
    phish_set = set(phish)
    allow = sorted({normalize(d) for d in cfg.get("whitelist", []) + cfg.get("fuzzylist", [])})
    with zipfile.ZipFile(io.BytesIO(raw_tranco)) as z:
        lines = z.read(z.namelist()[0]).decode().splitlines()
    benign_all = []
    for line in lines[:BENIGN_MAX_RANK]:
        d = normalize(line.split(",", 1)[1])
        if d and d not in phish_set:
            benign_all.append(d)
    wild = json.loads((ROOT / "artifacts" / "phase3" / "wild_corpus_benchmark.json").read_text(encoding="utf-8"))
    live = sorted({normalize(s["url"]) for s in wild["live_defi"]["sites"]})
    live_reg = {registrable(h) for h in live}
    defi = sorted({
        normalize(p["url"]) for p in json.loads(raw_llama)
        if isinstance(p.get("url"), str) and p["url"].startswith("http")
    } - phish_set)
    defi = [d for d in defi if d and "." in d and registrable(d) not in live_reg]
    defi_set = set(defi)
    rng = random.Random(SEED)
    tranco = set(rng.sample(benign_all, min(len(phish), len(benign_all))))
    benign = sorted((tranco | set(allow) | defi_set) - {h for h in tranco if registrable(h) in live_reg})
    hosts = phish + benign
    y = np.array([1] * len(phish) + [0] * len(benign))
    weights = np.array([1.0] * len(phish) + [DEFI_WEIGHT if h in defi_set else 1.0 for h in benign])
    print(f"phishing {len(phish)}  benign {len(benign)} (tranco sample, {len(allow)} allowlisted, {len(defi)} DefiLlama)")

    idx = np.arange(len(hosts))
    tr, te = train_test_split(idx, test_size=0.2, random_state=SEED, stratify=y)
    X = matrix(hosts)
    clf = LogisticRegression(C=8.0, solver="liblinear", max_iter=300)  # liblinear: deterministic
    clf.fit(X[tr], y[tr], sample_weight=weights[tr])
    p_te = clf.predict_proba(X[te])[:, 1]
    y_te = y[te]

    # Threshold for at most 1% false positives, chosen on the training split only.
    p_tr = clf.predict_proba(X[tr])[:, 1]
    thr_1pct = float(np.quantile(p_tr[y[tr] == 0], 0.99))

    test_hosts = [hosts[i] for i in te]
    crypto_benign = [i for i, h in enumerate(test_hosts) if y_te[i] == 0 and any(w in h for w in CRYPTO_WORDS)]
    defi_test = [i for i, h in enumerate(test_hosts) if y_te[i] == 0 and h in defi_set]
    live_p = clf.predict_proba(matrix(live))[:, 1]

    coef = clf.coef_[0].astype(np.float32)
    intercept = float(clf.intercept_[0])
    model_path = CRATE / "model" / "domain_phishing.onnx"
    model_path.parent.mkdir(parents=True, exist_ok=True)
    export_onnx(coef, intercept, model_path)

    # The ONNX graph must reproduce the trained model exactly.
    sess = ReferenceEvaluator(str(model_path))
    probe = test_hosts[:256]
    xs = np.stack([dense(h) for h in probe])
    p_onnx = sess.run(None, {"x": xs})[0][:, 0]
    p_skl = clf.predict_proba(matrix(probe))[:, 1]
    max_diff = float(np.max(np.abs(p_onnx - p_skl)))
    assert max_diff < 1e-4, max_diff

    parity_hosts = probe[:48] + live[:8] + ["https://www.app.uniswap.org/swap?x=1", "XN--80AK6AA92E.COM.", "claim-airdrop-uniswap.io", "metamask-wallet-restore.app"]
    parity = [{"input": h, "normalized": normalize(h), "p": float(sess.run(None, {"x": dense(h)[None, :]})[0][0, 0])} for h in parity_hosts]
    (CRATE / "tests").mkdir(parents=True, exist_ok=True)
    (CRATE / "tests" / "parity.json").write_text(json.dumps(parity, indent=1) + "\n", encoding="utf-8")

    meta = {
        "model": "logistic regression over hashed character n-grams",
        "buckets": BUCKETS, "ngrams": list(NGRAMS), "numeric_features": N_NUMERIC, "features": FEATURES,
        "hash": "fnv1a32(utf8 n-gram of '^host$') % buckets", "threshold_default": 0.5,
        "threshold_fpr_1pct": round(thr_1pct, 4),
    }
    (CRATE / "model" / "domain_phishing.meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data": {
            "phishing_source": "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json (blacklist)",
            "phishing_sha256": hashlib.sha256(raw_phish).hexdigest(),
            "benign_source": f"https://tranco-list.eu/top-1m.csv.zip ranks 1..{BENIGN_MAX_RANK}, random sample, minus blacklist; plus eth-phishing-detect whitelist/fuzzylist",
            "benign_sha256": hashlib.sha256(raw_tranco).hexdigest(),
            "defi_benign_source": f"https://api.llama.fi/protocols homepage hosts, sample weight {DEFI_WEIGHT}",
            "defi_benign_sha256": hashlib.sha256(raw_llama).hexdigest(),
            "defi_benign": len(defi),
            "excluded_from_training": sorted(live_reg),
            "phishing": len(phish), "benign": len(benign),
            "split": "stratified 80/20, seed 42",
        },
        "model": {**meta, "onnx_bytes": model_path.stat().st_size, "onnx_vs_sklearn_max_abs_diff": max_diff},
        "heldout_threshold_0_5": metrics(y_te, p_te, 0.5),
        "heldout_threshold_fpr_1pct": metrics(y_te, p_te, thr_1pct),
        "heldout_crypto_keyword_benign": {
            "n": len(crypto_benign),
            "false_positive_rate_0_5": round(float((p_te[crypto_benign] >= 0.5).mean()), 4) if crypto_benign else None,
            "false_positive_rate_fpr_1pct": round(float((p_te[crypto_benign] >= thr_1pct).mean()), 4) if crypto_benign else None,
            "note": "benign test domains containing " + ", ".join(CRYPTO_WORDS),
        },
        "heldout_defillama_benign": {
            "n": len(defi_test),
            "false_positive_rate_0_5": round(float((p_te[defi_test] >= 0.5).mean()), 4) if defi_test else None,
            "false_positive_rate_fpr_1pct": round(float((p_te[defi_test] >= thr_1pct).mean()), 4) if defi_test else None,
        },
        "live_top20_defi": {h: round(float(p), 4) for h, p in zip(live, live_p)},
        "live_top20_defi_flagged_0_5": int((live_p >= 0.5).sum()),
        "live_top20_defi_flagged_fpr_1pct": int((live_p >= thr_1pct).sum()),
        "caveat": "Benign domains are popular sites and phishing domains are curated lookalikes, so a "
        "random split is easier than the open web. The crypto-keyword slice and the live DeFi hosts "
        "are the harder checks; scores are a risk signal, not a block decision on their own.",
    }
    args.metrics_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("heldout_threshold_0_5", "heldout_threshold_fpr_1pct", "heldout_crypto_keyword_benign", "heldout_defillama_benign", "live_top20_defi_flagged_0_5", "live_top20_defi_flagged_fpr_1pct")}, indent=2))
    print("onnx max diff", max_diff, "bytes", model_path.stat().st_size)
    return 0


if __name__ == "__main__":
    sys.exit(main())
