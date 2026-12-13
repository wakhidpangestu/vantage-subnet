"""Publish one epoch's threat Merkle root to VantageThreatRegistry.

This is the validator-side step that turns verified scans into an on-chain root that wallets
can check with the free ``verifyThreat`` eth_call.

Flow:
  1. Read the registry: chain id, latestEpoch, quorumThreshold, strictQuorumOnly, paused.
  2. Load the batch records, either from a gateway (``GET /v1/merkle/latest?epoch=N``, which
     only uses verified, non-simulated scans) or from a JSON file.
  3. Build the OpenZeppelin-layout tree with ``api.threat_merkle`` and save the batch (records,
     root, proofs, calldata) to ``--out``. Keep this file: proofs for this epoch are rebuilt from
     these exact records, not from the gateway database, which keeps changing.
  4. Single-attester registries: send ``publishRoot`` with ``cast send`` (the signer comes from an
     encrypted Foundry keystore; this script never sees a key).
     Quorum registries: ``--print-digest`` gives the EIP-712 digest every validator signs with
     ``cast wallet sign --no-hash``; pass the results back as ``--signature ADDRESS:SIG``.
  5. Read back ``getEpochRoot`` and run ``verifyThreat`` on every leaf.

Examples:
  python -m scripts.ops.publish_epoch_root --registry 0x29dD... --gateway http://127.0.0.1:8080 --dry-run
  python -m scripts.ops.publish_epoch_root --registry 0x29dD... --gateway http://127.0.0.1:8080 --account vantage-deployer
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.registry_bridge import compute_domain_hash, function_selector  # noqa: E402
from api.threat_merkle import (  # noqa: E402
    build_epoch_batch,
    compute_publish_root_digest,
    encode_publish_root_call,
    encode_publish_root_quorum_call,
    encode_verify_threat_call,
)

DEFAULT_RPC = "https://test.chain.opentensor.ai"
TRUE_WORD = "0x" + "0" * 63 + "1"


class PublishError(RuntimeError):
    """A precondition failed; nothing was sent."""


# ---------------------------------------------------------------- RPC helpers


def rpc(rpc_url: str, method: str, params: List[Any], client: Optional[httpx.Client] = None) -> Any:
    own = client is None
    http = client or httpx.Client(timeout=30.0)
    try:
        resp = http.post(rpc_url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        resp.raise_for_status()
        body = resp.json()
    finally:
        if own:
            http.close()
    if "error" in body:
        raise PublishError(f"{method} failed: {body['error']}")
    return body["result"]


def eth_call(rpc_url: str, to: str, data: bytes, client: Optional[httpx.Client] = None) -> str:
    return rpc(rpc_url, "eth_call", [{"to": to, "data": "0x" + data.hex()}, "latest"], client)


def _word(raw: str, index: int = 0) -> int:
    hexed = raw[2:] if raw.startswith("0x") else raw
    return int(hexed[index * 64 : (index + 1) * 64] or "0", 16)


def read_registry_state(rpc_url: str, registry: str, client: Optional[httpx.Client] = None) -> Dict[str, Any]:
    def call(sig: str) -> str:
        return eth_call(rpc_url, registry, function_selector(sig), client)

    return {
        "chain_id": int(rpc(rpc_url, "eth_chainId", [], client), 16),
        "latest_epoch": _word(call("latestEpoch()")),
        "quorum_threshold": _word(call("quorumThreshold()")),
        "strict_quorum_only": bool(_word(call("strictQuorumOnly()"))),
        "paused": bool(_word(call("paused()"))),
        "max_epoch_gap": _word(call("MAX_EPOCH_GAP()")),
    }


def read_epoch_root(rpc_url: str, registry: str, epoch: int, client: Optional[httpx.Client] = None) -> Dict[str, Any]:
    data = function_selector("getEpochRoot(uint64)") + int(epoch).to_bytes(32, "big")
    raw = eth_call(rpc_url, registry, data, client)
    # EpochRoot(bytes32 root, uint32 leafCount, uint40 publishedAt, uint16 signers, bool revoked, address publisher)
    return {
        "root": "0x" + (raw[2:66] if raw.startswith("0x") else raw[:64]),
        "leaf_count": _word(raw, 1),
        "revoked": bool(_word(raw, 4)),
    }


# ---------------------------------------------------------------- batch building


def normalize_records(raw_records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for item in raw_records:
        dh = item.get("domain_hash")
        if not dh and item.get("domain"):
            dh = "0x" + compute_domain_hash(str(item["domain"])).hex()
        if not dh or not item.get("presentation_commitment") or not item.get("region"):
            raise PublishError("each record needs domain/domain_hash, presentation_commitment and region")
        rec = {
            "domain_hash": dh,
            "presentation_commitment": item["presentation_commitment"],
            "region": str(item["region"]),
            "verdict": int(item.get("verdict", 3)),
        }
        if item.get("domain"):
            rec["domain"] = str(item["domain"])
        out.append(rec)
    return out


def load_records_from_gateway(gateway: str, epoch: int, client: Optional[httpx.Client] = None) -> List[Dict[str, Any]]:
    own = client is None
    http = client or httpx.Client(timeout=30.0)
    try:
        resp = http.get(gateway.rstrip("/") + "/v1/merkle/latest", params={"epoch": epoch})
        resp.raise_for_status()
        body = resp.json()
    finally:
        if own:
            http.close()
    return normalize_records(body.get("records") or [])


def choose_epoch(state: Dict[str, Any], requested: Optional[int]) -> int:
    latest = int(state["latest_epoch"])
    epoch = latest + 1 if requested is None else int(requested)
    if epoch <= latest:
        raise PublishError(f"epoch {epoch} must be greater than latestEpoch {latest}")
    if epoch - latest > int(state["max_epoch_gap"]):
        raise PublishError(f"epoch {epoch} is more than MAX_EPOCH_GAP ({state['max_epoch_gap']}) past {latest}")
    return epoch


def is_quorum_mode(state: Dict[str, Any]) -> bool:
    return bool(state["strict_quorum_only"]) or int(state["quorum_threshold"]) > 1


def parse_signatures(items: Sequence[str]) -> List[bytes]:
    """``ADDRESS:SIGNATURE`` pairs, returned sorted by signer address as the contract requires."""
    pairs: List[Tuple[int, bytes]] = []
    for item in items:
        if ":" not in item:
            raise PublishError("--signature must be ADDRESS:SIGNATURE")
        addr, sig = item.split(":", 1)
        sig_hex = sig[2:] if sig.lower().startswith("0x") else sig
        sig_bytes = bytes.fromhex(sig_hex)
        if len(sig_bytes) != 65:
            raise PublishError("each signature must be 65 bytes")
        pairs.append((int(addr, 16), sig_bytes))
    if len({a for a, _ in pairs}) != len(pairs):
        raise PublishError("duplicate signer")
    return [s for _, s in sorted(pairs)]


def build_publication(
    state: Dict[str, Any],
    registry: str,
    epoch: int,
    records: Sequence[Dict[str, Any]],
    signatures: Sequence[bytes] = (),
) -> Dict[str, Any]:
    if not records:
        raise PublishError("no verified records for this epoch; nothing to publish")
    batch = build_epoch_batch(records, epoch)
    digest = compute_publish_root_digest(
        chain_id=state["chain_id"],
        verifying_contract=registry,
        epoch=epoch,
        root=batch["root"],
        leaf_count=batch["leaf_count"],
        prev_epoch=state["latest_epoch"],
    )
    quorum = is_quorum_mode(state)
    if quorum:
        calldata = (
            encode_publish_root_quorum_call(epoch, batch["root"], batch["leaf_count"], signatures)
            if signatures
            else None
        )
    else:
        calldata = encode_publish_root_call(epoch, batch["root"], batch["leaf_count"])
    return {
        "registry": registry,
        "chain_id": state["chain_id"],
        "epoch": epoch,
        "prev_epoch": state["latest_epoch"],
        "mode": "quorum" if quorum else "single_attester",
        "quorum_threshold": state["quorum_threshold"],
        "root": batch["root"],
        "leaf_count": batch["leaf_count"],
        "publish_root_digest": "0x" + digest.hex(),
        "calldata": None if calldata is None else "0x" + calldata.hex(),
        "records": list(records),
        "proofs": batch["proofs"],
    }


def verify_on_chain(rpc_url: str, pub: Dict[str, Any], client: Optional[httpx.Client] = None) -> Dict[str, Any]:
    stored = read_epoch_root(rpc_url, pub["registry"], pub["epoch"], client)
    leaves_ok = 0
    for rec, proof in zip(pub["records"], pub["proofs"]):
        data = encode_verify_threat_call(
            pub["epoch"], rec["domain_hash"], rec["presentation_commitment"], rec["region"], rec["verdict"], proof["proof"]
        )
        if eth_call(rpc_url, pub["registry"], data, client) == TRUE_WORD:
            leaves_ok += 1
    return {
        "root_matches": stored["root"].lower() == pub["root"].lower() and not stored["revoked"],
        "leaf_count_matches": stored["leaf_count"] == pub["leaf_count"],
        "verify_threat_true": f"{leaves_ok}/{len(pub['records'])}",
    }


# ---------------------------------------------------------------- CLI


def _cast() -> str:
    found = shutil.which("cast") or str(Path.home() / ".foundry" / "bin" / ("cast.exe" if sys.platform == "win32" else "cast"))
    if not Path(found).exists() and not shutil.which("cast"):
        raise PublishError("Foundry `cast` not found; install Foundry or add ~/.foundry/bin to PATH")
    return found


def main(argv: Optional[Sequence[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Publish an epoch threat Merkle root to VantageThreatRegistry.")
    p.add_argument("--registry", required=True, help="VantageThreatRegistry address")
    p.add_argument("--rpc-url", default=DEFAULT_RPC)
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--gateway", help="Gateway base URL; records come from GET /v1/merkle/latest")
    src.add_argument("--records", type=Path, help="JSON file: a list of records, or {'records': [...]}")
    p.add_argument("--epoch", type=int, help="Epoch to publish (default latestEpoch + 1)")
    p.add_argument("--out", type=Path, help="Where to save the batch (default artifacts/roots/epoch-<N>.json)")
    p.add_argument("--account", default="vantage-deployer", help="Foundry keystore account for cast send")
    p.add_argument("--signer-arg", action="append", default=[], help="Extra cast signer flag (repeatable), replaces --account")
    p.add_argument("--signature", action="append", default=[], help="Quorum mode: ADDRESS:SIGNATURE (repeatable)")
    p.add_argument("--print-digest", action="store_true", help="Quorum mode: print the digest validators sign, then stop")
    p.add_argument("--dry-run", action="store_true", help="Build and save the batch, send nothing")
    p.add_argument("--yes", action="store_true", help="Do not ask for confirmation before sending")
    args = p.parse_args(argv)

    try:
        state = read_registry_state(args.rpc_url, args.registry)
        if state["paused"]:
            raise PublishError("registry is paused")
        epoch = choose_epoch(state, args.epoch)
        if args.gateway:
            records = load_records_from_gateway(args.gateway, epoch)
        else:
            raw = json.loads(args.records.read_text(encoding="utf-8"))
            records = normalize_records(raw["records"] if isinstance(raw, dict) else raw)
        pub = build_publication(state, args.registry, epoch, records, parse_signatures(args.signature))

        out = args.out or ROOT / "artifacts" / "roots" / f"epoch-{epoch}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(pub, indent=2) + "\n", encoding="utf-8")
        print(f"registry   : {args.registry} (chain {state['chain_id']}, {pub['mode']}, threshold {state['quorum_threshold']})")
        print(f"epoch      : {epoch} (prev {state['latest_epoch']})")
        print(f"root       : {pub['root']}  leaves {pub['leaf_count']}")
        print(f"batch file : {out}")

        if pub["mode"] == "quorum" and (args.print_digest or not args.signature):
            print(f"digest     : {pub['publish_root_digest']}")
            print("Each validator signs it with: cast wallet sign --no-hash <digest> --account <validator>")
            print("Then rerun with --signature ADDRESS:SIGNATURE for at least the threshold.")
            return 0
        if args.dry_run:
            print(f"calldata   : {pub['calldata']}")
            print("Dry run only; nothing sent.")
            return 0
        if not args.yes and input(f"Publish epoch {epoch} root? Type YES to continue: ").strip() != "YES":
            print("Cancelled; nothing sent.")
            return 1

        signer = args.signer_arg or ["--account", args.account]
        cmd = [_cast(), "send", args.registry, pub["calldata"], "--rpc-url", args.rpc_url, "--legacy", *signer]
        # Inherit the terminal so cast can prompt for the keystore password itself.
        if subprocess.run(cmd).returncode != 0:
            raise PublishError("cast send failed; see the output above")

        result = verify_on_chain(args.rpc_url, pub)
        pub["on_chain_verification"] = result
        out.write_text(json.dumps(pub, indent=2) + "\n", encoding="utf-8")
        print(f"verified   : {json.dumps(result)}")
        if not (result["root_matches"] and result["leaf_count_matches"]):
            raise PublishError("on-chain root does not match the published batch")
        print(f"\nDONE. Epoch {epoch} root is on-chain.")
        return 0
    except PublishError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
