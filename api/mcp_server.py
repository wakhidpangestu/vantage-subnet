"""Spec-compliant Model Context Protocol (MCP) JSON-RPC 2.0 server for autonomous AI agents.

Transports:
- Stdio JSON-RPC 2.0 loop (`python -m api.mcp_server`)
- In-process request dispatcher (`handle_mcp_request`) also mountable over HTTP (`POST /mcp`).

Exposed tools (`tools/list` and `tools/call`):
1. `vantage_verify_tx`: validates EVM or Solana tx calldata/payload + optional origin +
   claimed UI intent; runs Tier-0 local simulation, State-Diff, Intent Mismatch, and
   domain-less Calldata/Graph firewall; returns verdict (`ALLOW` / `WARN` / `BLOCK`),
   JSON-RPC `-32000` error payload when blocked, state diff, and latency metrics.
2. `vantage_check_origin`: checks domain geo-cloaking status, 8-region 2PC-TLS witness quorum,
   and risk telemetry from SQLite or provided observations.
3. `vantage_verify_merkle_threat`: integrates directly with `api/threat_merkle.py` to build
   and verify OpenZeppelin StandardMerkleTree inclusion proofs matching `VantageThreatRegistry` v3.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Sequence, TextIO

from api.registry_bridge import compute_domain_hash, normalize_domain
from api.threat_merkle import (
    VERDICT_BENIGN,
    VERDICT_MALICIOUS,
    VERDICT_SUSPICIOUS,
    build_epoch_batch,
    compute_threat_leaf,
    encode_verify_threat_call,
    verify_threat_proof,
)
from api.tier0_guard import simulate_tier0_local
from subnet.mutator import CANONICAL_REGIONS

MCP_PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_BODY_BYTES = 256 * 1024
MAX_MCP_STDIO_LINE_BYTES = 256 * 1024
MAX_MCP_BATCH_RECORDS = 50
MAX_MCP_WITNESS_REPORTS = 32
MAX_MCP_PROOF_DEPTH = 64

logger = logging.getLogger(__name__)

SERVER_INFO = {
    "name": "vantage-mcp-guard",
    "version": "1.0.0",
}

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "vantage_verify_tx",
        "description": (
            "Pre-sign transaction security guard for EVM and Solana. Runs Tier-0 local "
            "simulation, asset State-Diff, Intent Mismatch detection, and domain-less "
            "Calldata/Graph firewall (including address poisoning detection)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "description": "JSON-RPC method (e.g. eth_sendTransaction, eth_signTypedData_v4, solana_signAllTransactions)"},
                "params": {"description": "JSON-RPC params array or object"},
                "origin": {"type": "string", "description": "Optional dApp origin URL (omit for WalletConnect / Telegram Mini App / domain-less checks)"},
                "claimed_intent": {"type": "string", "description": "Optional UI claimed action (e.g. 'Claim Airdrop', 'Swap USDC to ETH')"},
                "known_counterparties": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional known recipient addresses for vanity address-poisoning detection",
                },
            },
            "required": ["method"],
        },
    },
    {
        "name": "vantage_check_origin",
        "description": (
            "Check domain geo-cloaking status, 8-region 2PC-TLS witness quorum coverage, "
            "and risk telemetry across canonical Vantage regions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "origin": {"type": "string", "description": "Domain or URL to inspect"},
                "region": {"type": "string", "description": "Target region (default APAC-ID)"},
                "witness_reports": {
                    "type": "array",
                    "description": "Optional regional witness observations to evaluate quorum",
                    "items": {"type": "object"},
                },
            },
            "required": ["origin"],
        },
    },
    {
        "name": "vantage_verify_merkle_threat",
        "description": (
            "Build and/or verify OpenZeppelin StandardMerkleTree inclusion proofs matching "
            "VantageThreatRegistry.sol v3 (per-epoch Merkle threat registry)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "epoch": {"type": "integer", "description": "Registry epoch number"},
                "domain": {"type": "string", "description": "Domain name (hashed with keccak256 if domain_hash omitted)"},
                "domain_hash": {"type": "string", "description": "Optional 0x-prefixed bytes32 domainHash"},
                "presentation_commitment": {"type": "string", "description": "0x-prefixed bytes32 2PC-TLS presentation commitment"},
                "region": {"type": "string", "description": "Region code e.g. APAC-ID"},
                "verdict": {"type": "integer", "description": "1=benign, 2=suspicious, 3=malicious"},
                "root": {"type": "string", "description": "Optional published epoch Merkle root (0x bytes32)"},
                "proof": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional Merkle sibling proof nodes (0x bytes32[])",
                },
                "batch_records": {
                    "type": "array",
                    "description": "Optional epoch threat records to construct root & inclusion proof directly",
                    "items": {"type": "object"},
                },
            },
            "required": ["epoch"],
        },
    },
]


def _extract_domain(origin_or_domain: str) -> str:
    raw = str(origin_or_domain or "").strip()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split(":", 1)[0]
    return normalize_domain(raw)


def _tool_verify_tx(args: Dict[str, Any]) -> Dict[str, Any]:
    method = str(args.get("method") or "").strip()
    if not method:
        raise ValueError("method is required")
    params = args.get("params", [])
    origin = args.get("origin")
    claimed_intent = args.get("claimed_intent")
    known = args.get("known_counterparties") or []

    sim = simulate_tier0_local(
        method=method,
        params=params,
        origin=origin,
        claimed_intent=claimed_intent,
        known_counterparties=known if isinstance(known, list) else [],
    )
    out: Dict[str, Any] = {
        "verdict": sim["verdict"],
        "blocked": sim["blocked"],
        "allowed": not sim["blocked"],
        "chain": sim["chain"],
        "vector": sim["vector"],
        "risk_score": sim["risk_score"],
        "tier_executed": sim["tier_executed"],
        "state_diff": sim["state_diff"],
        "intent_mismatch": sim["intent_mismatch"],
        "domainless_firewall": sim["domainless_firewall"],
        "reasons": sim["reasons"],
        "latency_us": sim["latency_us"],
    }
    if sim["blocked"]:
        out["jsonrpc_error"] = {
            "code": -32000,
            "message": f"Vantage MCP Guard BLOCKED: {'; '.join(sim['reasons']) or 'High-risk transaction'}",
        }
    return out


def _tool_check_origin(args: Dict[str, Any], db_path: Optional[Path] = None) -> Dict[str, Any]:
    raw_origin = str(args.get("origin") or "").strip()
    if not raw_origin:
        raise ValueError("origin is required")
    domain = _extract_domain(raw_origin)
    target_region = str(args.get("region") or "APAC-ID").strip().upper()
    domain_hash = "0x" + compute_domain_hash(domain).hex()

    region_status: Dict[str, Dict[str, Any]] = {
        reg: {
            "region": reg,
            "status": "UNOBSERVED",
            "zktls_verified": False,
            "cloaking_delta": 0.0,
            "source": "none",
        }
        for reg in CANONICAL_REGIONS
    }

    # Load verified observations from SQLite if available
    if db_path is not None and db_path.is_file():
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT target_region, is_cloaked, cloaking_delta, risk_score, drainer_signals, evidence_hash
                FROM scans
                WHERE domain = ? AND is_simulated = 0
                ORDER BY last_seen_at DESC, id DESC
                LIMIT 32
                """,
                (domain,),
            ).fetchall()
            for row in rows:
                reg = str(row["target_region"]).upper()
                if reg in region_status and region_status[reg]["status"] == "UNOBSERVED":
                    region_status[reg] = {
                        "region": reg,
                        "status": "MALICIOUS_CLOAKED" if bool(row["is_cloaked"]) else "CLEAN",
                        "zktls_verified": bool(row["evidence_hash"]),
                        "cloaking_delta": float(row["cloaking_delta"]),
                        "risk_score": float(row["risk_score"]),
                        "signals": json.loads(row["drainer_signals"] or "[]"),
                        "source": "verified_sqlite_scan",
                    }
        except Exception as exc:
            logger.warning("MCP SQLite lookup failed for domain=%s path=%s: %s", domain, db_path, exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception as close_exc:
                    logger.warning("MCP SQLite close failed for path=%s: %s", db_path, close_exc)

    # Record caller-supplied witness reports strictly as untrusted/unverified claims.
    # Caller claims can never set zktls_verified=True or trigger MALICIOUS_CLOAKED/BLOCK.
    witness_reports = args.get("witness_reports") or []
    unverified_caller_reports: List[Dict[str, Any]] = []
    unverified_malicious_claims = False
    if isinstance(witness_reports, list):
        if len(witness_reports) > MAX_MCP_WITNESS_REPORTS:
            raise ValueError(
                f"witness_reports exceeds maximum allowed size of {MAX_MCP_WITNESS_REPORTS}"
            )
        for rep in witness_reports:
            if not isinstance(rep, dict):
                continue
            reg = str(rep.get("region") or "").strip().upper()
            if not reg:
                continue
            claimed_mal = bool(rep.get("reported_malicious") or rep.get("is_cloaked"))
            if claimed_mal:
                unverified_malicious_claims = True
            entry = {
                "region": reg,
                "status": "UNVERIFIED_CALLER_SUPPLIED",
                "claimed_malicious": claimed_mal,
                "zktls_verified": False,
                "cloaking_delta": float(rep.get("cloaking_delta", 0.0)),
                "risk_score": float(rep.get("risk_score", 0.0)),
                "source": "unverified_caller_supplied",
            }
            unverified_caller_reports.append(entry)
            if reg in region_status and region_status[reg]["status"] == "UNOBSERVED":
                region_status[reg] = entry

    convicted_regions = [
        r
        for r, info in region_status.items()
        if info["status"] == "MALICIOUS_CLOAKED"
        and info["zktls_verified"]
        and info.get("source") == "verified_sqlite_scan"
    ]
    verified_unattested_malicious = any(
        info["status"] == "MALICIOUS_CLOAKED" and info.get("source") == "verified_sqlite_scan"
        for info in region_status.values()
    )
    observed_regions = [
        r
        for r, info in region_status.items()
        if info["status"] != "UNOBSERVED" and info.get("source") == "verified_sqlite_scan"
    ]
    is_punycode = any(lbl.startswith("xn--") for lbl in domain.split("."))
    if convicted_regions or is_punycode:
        verdict = "BLOCK"
        risk_score = 0.95 if convicted_regions else 0.80
    elif verified_unattested_malicious:
        verdict = "WARN"
        risk_score = 0.65
    elif unverified_malicious_claims:
        verdict = "WARN"
        risk_score = 0.35
    else:
        verdict = "ALLOW"
        risk_score = 0.05

    return {
        "domain": domain,
        "domain_hash": domain_hash,
        "target_region": target_region,
        "verdict": verdict,
        "geo_cloaked": bool(convicted_regions),
        "convicted_regions": sorted(convicted_regions),
        "quorum_regions_observed": len(observed_regions),
        "canonical_region_count": len(CANONICAL_REGIONS),
        "risk_score": risk_score,
        "punycode_homograph": is_punycode,
        "unverified_caller_reports": unverified_caller_reports,
        "regional_telemetry": [region_status[r] for r in CANONICAL_REGIONS],
    }


def _tool_verify_merkle_threat(args: Dict[str, Any]) -> Dict[str, Any]:
    epoch = int(args["epoch"])
    domain_hash = args.get("domain_hash")
    if not domain_hash and args.get("domain"):
        domain_hash = "0x" + compute_domain_hash(str(args["domain"])).hex()

    batch_records = args.get("batch_records")
    if isinstance(batch_records, list) and batch_records:
        if len(batch_records) > MAX_MCP_BATCH_RECORDS:
            raise ValueError(
                f"batch_records exceeds maximum allowed size of {MAX_MCP_BATCH_RECORDS}"
            )
        normalized_records: List[Dict[str, Any]] = []
        for rec in batch_records:
            if not isinstance(rec, dict):
                raise ValueError("each entry in batch_records must be an object")
            dh = rec.get("domain_hash")
            if not dh and rec.get("domain"):
                dh = "0x" + compute_domain_hash(str(rec["domain"])).hex()
            normalized_records.append(
                {
                    "domain_hash": dh,
                    "presentation_commitment": rec["presentation_commitment"],
                    "region": rec["region"],
                    "verdict": int(rec.get("verdict", VERDICT_MALICIOUS)),
                }
            )
        batch = build_epoch_batch(normalized_records, epoch)
        # If target fields provided, pick matching proof; otherwise verify index 0
        target_idx = 0
        if domain_hash:
            for i, rec in enumerate(normalized_records):
                if str(rec["domain_hash"]).lower() == str(domain_hash).lower():
                    target_idx = i
                    break
        target_rec = normalized_records[target_idx]
        proof_entry = batch["proofs"][target_idx]
        verified = verify_threat_proof(batch["root"], proof_entry["leaf"], proof_entry["proof"])
        calldata = encode_verify_threat_call(
            epoch,
            target_rec["domain_hash"],
            target_rec["presentation_commitment"],
            target_rec["region"],
            target_rec["verdict"],
            proof_entry["proof"],
        )
        return {
            "verified": verified,
            "epoch": epoch,
            "root": batch["root"],
            "leaf_count": batch["leaf_count"],
            "leaf": proof_entry["leaf"],
            "proof": proof_entry["proof"],
            "verify_threat_calldata": "0x" + calldata.hex(),
            "verdict_codes": {
                "benign": VERDICT_BENIGN,
                "suspicious": VERDICT_SUSPICIOUS,
                "malicious": VERDICT_MALICIOUS,
            },
        }

    # Direct proof verification against provided root + proof
    if not domain_hash:
        raise ValueError("either domain, domain_hash, or batch_records is required")
    commitment = args.get("presentation_commitment")
    region = args.get("region")
    verdict = int(args.get("verdict", VERDICT_MALICIOUS))
    root = args.get("root")
    proof = args.get("proof")
    if not commitment or not region or not root or not isinstance(proof, list):
        raise ValueError("presentation_commitment, region, root, and proof are required")
    if len(proof) > MAX_MCP_PROOF_DEPTH:
        raise ValueError(f"proof exceeds maximum allowed depth of {MAX_MCP_PROOF_DEPTH}")

    leaf = compute_threat_leaf(domain_hash, commitment, region, verdict, epoch)
    verified = verify_threat_proof(root, leaf, proof)
    calldata = encode_verify_threat_call(epoch, domain_hash, commitment, region, verdict, proof)
    return {
        "verified": verified,
        "epoch": epoch,
        "root": root,
        "leaf": "0x" + leaf.hex(),
        "proof": proof,
        "verify_threat_calldata": "0x" + calldata.hex(),
    }


def handle_mcp_request(
    payload: Dict[str, Any],
    *,
    db_path: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    """Process one MCP JSON-RPC 2.0 request and return the JSON-RPC response dict (or None for notifications)."""
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": payload.get("id") if isinstance(payload, dict) else None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON-RPC 2.0 object"},
        }

    req_id = payload.get("id")
    method = str(payload.get("method") or "").strip()
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": MCP_TOOLS},
        }

    if method == "tools/call":
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        try:
            if tool_name == "vantage_verify_tx":
                result_obj = _tool_verify_tx(arguments)
            elif tool_name == "vantage_check_origin":
                result_obj = _tool_check_origin(arguments, db_path=db_path)
            elif tool_name == "vantage_verify_merkle_threat":
                result_obj = _tool_verify_merkle_threat(arguments)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Invalid tool arguments: {exc}"},
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(result_obj, separators=(",", ":"), ensure_ascii=True),
                    }
                ],
                "structuredContent": result_obj,
                "isError": False,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    db_path: Optional[Path] = None,
    *,
    in_stream: Optional[TextIO] = None,
    out_stream: Optional[TextIO] = None,
    max_line_bytes: int = MAX_MCP_STDIO_LINE_BYTES,
) -> int:
    """Run bounded newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout."""
    reader = in_stream if in_stream is not None else sys.stdin
    writer = out_stream if out_stream is not None else sys.stdout

    while True:
        raw_line = reader.readline(max_line_bytes + 1)
        if not raw_line:
            break

        hit_char_cap = len(raw_line) > max_line_bytes and not raw_line.endswith("\n")
        oversized = hit_char_cap or len(raw_line.encode("utf-8")) > max_line_bytes
        if oversized:
            # Drain remaining characters of the oversized line without unbounded buffering.
            if not raw_line.endswith("\n"):
                while True:
                    discard = reader.readline(65536)
                    if not discard or discard.endswith("\n"):
                        break
            resp: Optional[Dict[str, Any]] = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": f"Request line exceeds {max_line_bytes} byte limit",
                },
            }
            writer.write(json.dumps(resp, ensure_ascii=True) + "\n")
            writer.flush()
            continue

        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
        else:
            resp = handle_mcp_request(req, db_path=db_path)
        if resp is not None:
            writer.write(json.dumps(resp, ensure_ascii=True) + "\n")
            writer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
