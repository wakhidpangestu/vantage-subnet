"""Lightweight EVM JSON-RPC client for VantageThreatRegistry.sol.

Matches ``rust/crates/vantage-services/src/gateway/evm_registry.rs`` 1:1 for:
- ``isDomainFlagged(bytes32)`` reads (``0x91b644e7``)
- ``anchorReport(bytes32,bytes32,uint16,string)`` calldata (``0x68b9e085``)
- ``anchorQuorumReport((bytes32,bytes32,bytes32,uint16,uint16,uint64,string,string),bytes[])`` calldata (``0xc31f7a60``)
- ``eth_getTransactionReceipt`` verification of ``ReportAnchored`` event logs
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
import urllib.parse

import httpx

from api.registry_bridge import (
    _coerce_bytes32,
    _encode_uint,
    _pad_abi_bytes,
    compute_domain_hash,
    decode_is_domain_flagged_result,
    encode_is_domain_flagged_call,
    function_selector,
    keccak256,
)
from subnet.prober.http_prober import SSRFBlockedError, validate_public_host

DEFAULT_EVM_RPC_TIMEOUT = 2.0
EVM_RPC_MAX_BYTES = 128 * 1024
ANCHOR_QUORUM_SIGNATURE = (
    "anchorQuorumReport((bytes32,bytes32,bytes32,uint16,uint16,uint64,string,string),bytes[])"
)
ANCHOR_REPORT_SIGNATURE = "anchorReport(bytes32,bytes32,uint16,string)"
REPORT_ANCHORED_TOPIC = "0x" + keccak256(
    b"ReportAnchored(bytes32,bytes32,bytes32,uint16,string,address,uint40)"
).hex()


@dataclass(frozen=True)
class OnchainFlagStatus:
    flagged: bool
    latest_report_id: str
    cloaking_delta_bps: int
    timestamp: int
    domain_hash: str


@dataclass(frozen=True)
class AnchorQuorumParams:
    domain_hash: bytes
    evidence_hash: bytes
    miner_bundle_root: bytes
    cloaking_delta_bps: int
    subtensor_netuid: int
    subtensor_block: int
    target_region: str
    evidence_uri: str


def normalize_contract_address(raw: str) -> str:
    trimmed = str(raw or "").strip()
    hex_part = trimmed[2:] if trimmed.lower().startswith("0x") else trimmed
    if len(hex_part) != 40 or any(ch not in "0123456789abcdefABCDEF" for ch in hex_part):
        raise ValueError("contract_address must be a 20-byte hex address")
    return "0x" + hex_part.lower()


def _normalize_tx_hash(raw: str) -> str:
    trimmed = str(raw or "").strip()
    hex_part = trimmed[2:] if trimmed.lower().startswith("0x") else trimmed
    if len(hex_part) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in hex_part):
        raise ValueError("tx_hash must be a 32-byte hex hash")
    return "0x" + hex_part.lower()


def encode_anchor_report_call(
    domain_hash: Any,
    evidence_bytes32: Any,
    cloaking_delta_bps: int,
    target_region: str,
) -> bytes:
    """Encode ABI calldata for VantageThreatRegistry.anchorReport."""
    dom = _coerce_bytes32(domain_hash, "domain_hash")
    ev = _coerce_bytes32(evidence_bytes32, "evidence_bytes32")
    delta_int = int(cloaking_delta_bps)
    if delta_int < 0 or delta_int > 10_000:
        raise ValueError("cloaking_delta_bps must be <= 10000")
    region_str = str(target_region or "")
    region_bytes = region_str.encode("utf-8")
    if not region_str.strip() or len(region_bytes) > 24:
        raise ValueError("target_region must be 1..=24 bytes")

    selector = function_selector(ANCHOR_REPORT_SIGNATURE)
    head = (
        dom
        + ev
        + _encode_uint(delta_int, 16, "cloaking_delta_bps")
        + _encode_uint(4 * 32, 256, "target_region_offset")
    )
    tail = _pad_abi_bytes(region_bytes)
    return selector + head + tail


def encode_anchor_quorum_report_call(
    params: AnchorQuorumParams,
    signatures: Sequence[bytes],
) -> bytes:
    """Encode ABI calldata for VantageThreatRegistry.anchorQuorumReport."""
    reg_bytes = str(params.target_region or "").encode("utf-8")
    if not str(params.target_region or "").strip() or len(reg_bytes) > 24:
        raise ValueError("target_region must be 1..=24 bytes")
    uri_bytes = str(params.evidence_uri or "").encode("utf-8")
    if not str(params.evidence_uri or "").strip() or len(uri_bytes) > 256:
        raise ValueError("evidence_uri must be 1..=256 bytes")
    delta_int = int(params.cloaking_delta_bps)
    if delta_int < 0 or delta_int > 10_000:
        raise ValueError("cloaking_delta_bps must be <= 10000")

    dom = _coerce_bytes32(params.domain_hash, "domain_hash")
    ev = _coerce_bytes32(params.evidence_hash, "evidence_hash")
    root = _coerce_bytes32(params.miner_bundle_root, "miner_bundle_root")

    selector = function_selector(ANCHOR_QUORUM_SIGNATURE)
    reg_tail = _pad_abi_bytes(reg_bytes)
    uri_tail = _pad_abi_bytes(uri_bytes)

    reg_off = 8 * 32
    uri_off = reg_off + len(reg_tail)
    params_encoded = (
        dom
        + ev
        + root
        + _encode_uint(delta_int, 16, "cloaking_delta_bps")
        + _encode_uint(int(params.subtensor_netuid), 16, "subtensor_netuid")
        + _encode_uint(int(params.subtensor_block), 64, "subtensor_block")
        + _encode_uint(reg_off, 256, "target_region_offset")
        + _encode_uint(uri_off, 256, "evidence_uri_offset")
        + reg_tail
        + uri_tail
    )

    sig_tails: List[bytes] = [_pad_abi_bytes(bytes(sig)) for sig in signatures]
    sig_offsets: List[bytes] = []
    cur_off = len(sig_tails) * 32
    for tail in sig_tails:
        sig_offsets.append(_encode_uint(cur_off, 256, "sig_offset"))
        cur_off += len(tail)
    sigs_encoded = (
        _encode_uint(len(sig_tails), 256, "signatures_len")
        + b"".join(sig_offsets)
        + b"".join(sig_tails)
    )

    params_off = 64
    sigs_off = params_off + len(params_encoded)
    return (
        selector
        + _encode_uint(params_off, 256, "params_offset")
        + _encode_uint(sigs_off, 256, "signatures_offset")
        + params_encoded
        + sigs_encoded
    )


def _validate_rpc_target(rpc_url: str, allow_loopback_ports: Tuple[int, ...]) -> Tuple[str, str]:
    clean_url = str(rpc_url or "").strip()
    parsed = urllib.parse.urlsplit(clean_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("evm_rpc_invalid_scheme")
    pinned_ips = validate_public_host(clean_url, allow_loopback_ports=allow_loopback_ports)
    if not pinned_ips:
        raise SSRFBlockedError("evm_rpc_blocked_by_ssrf_policy")
    return clean_url, pinned_ips[0]


def _pin_rpc_request_url(clean_url: str, pinned_ip: str) -> Tuple[str, Dict[str, str]]:
    parsed = urllib.parse.urlsplit(clean_url)
    host = parsed.hostname or ""
    pinned_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if parsed.scheme == "https" else 80
    use_port = parsed.port is not None and parsed.port != default_port
    netloc = f"{pinned_host}:{parsed.port}" if use_port else pinned_host
    target_url = urllib.parse.urlunsplit(
        (parsed.scheme, netloc, parsed.path or "/", parsed.query, "")
    )
    host_header = f"{host}:{parsed.port}" if use_port else host
    headers = {"Host": host_header} if host_header else {}
    return target_url, headers


def _parse_rpc_json_response(resp: httpx.Response) -> Dict[str, Any]:
    if resp.status_code < 200 or resp.status_code >= 300:
        raise RuntimeError(f"evm_rpc_http_{resp.status_code}")
    raw = resp.content
    if len(raw) > EVM_RPC_MAX_BYTES:
        raise RuntimeError("evm_rpc_response_too_large")
    parsed = resp.json()
    if not isinstance(parsed, dict):
        raise RuntimeError("evm_rpc_invalid_json")
    if "error" in parsed and parsed["error"] is not None:
        raise RuntimeError(f"evm_rpc_error: {parsed['error']}")
    return parsed


def _parse_flagged_response(parsed: Dict[str, Any], domain_hash: bytes) -> OnchainFlagStatus:
    raw_result = parsed.get("result")
    if not isinstance(raw_result, str):
        raise RuntimeError("evm_rpc_missing_result")
    decoded = decode_is_domain_flagged_result(raw_result)
    return OnchainFlagStatus(
        flagged=bool(decoded["flagged"]),
        latest_report_id=str(decoded["latest_report_id"]),
        cloaking_delta_bps=int(decoded["cloaking_delta_bps"]),
        timestamp=int(decoded["timestamp"]),
        domain_hash="0x" + domain_hash.hex(),
    )


def _parse_receipt_response(
    parsed: Dict[str, Any],
    expected_report_id: Optional[str] = None,
    *,
    registry_address: str,
) -> Dict[str, Any]:
    """Decode a receipt, counting only ReportAnchored logs emitted by ``registry_address``.

    Any contract can emit a log with the ReportAnchored topic. Without the emitter check a
    transaction to an attacker contract would read as a confirmed registry anchor.
    """
    registry = normalize_contract_address(registry_address)
    receipt = parsed.get("result")
    if not isinstance(receipt, dict):
        raise RuntimeError("receipt_not_found")
    status_hex = str(receipt.get("status") or "0x0").lower()
    confirmed = status_hex == "0x1"
    anchored_report_ids: List[str] = []
    logs = receipt.get("logs")
    if isinstance(logs, list):
        for log in logs:
            if not isinstance(log, dict):
                continue
            if str(log.get("address") or "").strip().lower() != registry:
                continue
            topics = log.get("topics")
            if not isinstance(topics, list) or not topics:
                continue
            topic0 = str(topics[0]).lower()
            if topic0 == REPORT_ANCHORED_TOPIC and len(topics) > 1:
                anchored_report_ids.append(str(topics[1]).lower())
    if expected_report_id is not None:
        norm_expected = str(expected_report_id).strip().lower()
        report_matched = any(rid == norm_expected for rid in anchored_report_ids)
    else:
        report_matched = bool(anchored_report_ids)
    return {
        "confirmed": bool(confirmed and report_matched),
        "tx_status": status_hex,
        "block_number": receipt.get("blockNumber"),
        "anchored_report_ids": anchored_report_ids,
        "report_matched": report_matched,
    }


class EvmRegistryClient:
    """Thin EVM JSON-RPC client for VantageThreatRegistry.sol."""

    def __init__(
        self,
        rpc_url: str,
        registry_address: str,
        *,
        timeout: float = DEFAULT_EVM_RPC_TIMEOUT,
        allow_loopback_ports: Iterable[int] = (),
    ) -> None:
        self.rpc_url = str(rpc_url or "").strip()
        self.registry_address = normalize_contract_address(registry_address)
        self.timeout = max(0.05, float(timeout))
        self.allow_loopback_ports = tuple(int(p) for p in allow_loopback_ports)

    def _post_extensions(self, clean_url: str) -> Optional[Dict[str, Any]]:
        parsed = urllib.parse.urlsplit(clean_url)
        if parsed.scheme == "https" and parsed.hostname:
            return {"sni_hostname": parsed.hostname}
        return None

    def _post_sync(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        clean_url, pinned_ip = _validate_rpc_target(self.rpc_url, self.allow_loopback_ports)
        target_url, headers = _pin_rpc_request_url(clean_url, pinned_ip)
        extensions = self._post_extensions(clean_url)
        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            resp = client.post(target_url, json=payload, headers=headers, extensions=extensions)
        return _parse_rpc_json_response(resp)

    async def _post_async(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        clean_url, pinned_ip = _validate_rpc_target(self.rpc_url, self.allow_loopback_ports)
        target_url, headers = _pin_rpc_request_url(clean_url, pinned_ip)
        extensions = self._post_extensions(clean_url)
        async with httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            resp = await client.post(target_url, json=payload, headers=headers, extensions=extensions)
        return _parse_rpc_json_response(resp)

    def query_is_domain_flagged(self, domain: str) -> OnchainFlagStatus:
        domain_hash = compute_domain_hash(domain)
        calldata = encode_is_domain_flagged_call(domain_hash)
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": self.registry_address, "data": "0x" + calldata.hex()}, "latest"],
        }
        parsed = self._post_sync(payload)
        return _parse_flagged_response(parsed, domain_hash)

    async def query_is_domain_flagged_async(self, domain: str) -> OnchainFlagStatus:
        domain_hash = compute_domain_hash(domain)
        calldata = encode_is_domain_flagged_call(domain_hash)
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": self.registry_address, "data": "0x" + calldata.hex()}, "latest"],
        }
        parsed = await self._post_async(payload)
        return _parse_flagged_response(parsed, domain_hash)

    def verify_transaction_receipt(
        self,
        tx_hash: str,
        expected_report_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        norm_tx = _normalize_tx_hash(tx_hash)
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getTransactionReceipt",
            "params": [norm_tx],
        }
        parsed = self._post_sync(payload)
        return _parse_receipt_response(
            parsed,
            expected_report_id=expected_report_id,
            registry_address=self.registry_address,
        )


def get_registry_client_from_env(
    *,
    allow_loopback_ports: Iterable[int] = (),
    timeout: Optional[float] = None,
) -> Optional[EvmRegistryClient]:
    rpc_url = os.getenv("VANTAGE_EVM_RPC_URL", "").strip()
    reg_addr = os.getenv("VANTAGE_REGISTRY_ADDRESS", "").strip()
    if not rpc_url or not reg_addr:
        return None
    eff_timeout = timeout
    if eff_timeout is None:
        raw_timeout = os.getenv("VANTAGE_EVM_RPC_TIMEOUT_S", "").strip()
        try:
            eff_timeout = float(raw_timeout) if raw_timeout else DEFAULT_EVM_RPC_TIMEOUT
        except ValueError:
            eff_timeout = DEFAULT_EVM_RPC_TIMEOUT
    ports = tuple(int(p) for p in allow_loopback_ports)
    if not ports:
        raw_ports = os.getenv("VANTAGE_ALLOW_LOOPBACK_PORTS", "").strip()
        if raw_ports:
            parsed_ports: List[int] = []
            for item in raw_ports.split(","):
                item = item.strip()
                if item.isdigit():
                    parsed_ports.append(int(item))
            ports = tuple(parsed_ports)
    try:
        return EvmRegistryClient(
            rpc_url=rpc_url,
            registry_address=reg_addr,
            timeout=eff_timeout,
            allow_loopback_ports=ports,
        )
    except ValueError:
        return None


def query_is_domain_flagged_safe(
    domain: str,
    *,
    allow_loopback_ports: Iterable[int] = (),
    timeout: Optional[float] = None,
) -> Optional[OnchainFlagStatus]:
    """Fail-safe/fail-open helper returning None if EVM registry is unconfigured or unavailable."""
    client = get_registry_client_from_env(
        allow_loopback_ports=allow_loopback_ports,
        timeout=timeout,
    )
    if client is None:
        return None
    try:
        return client.query_is_domain_flagged(domain)
    except Exception:
        return None


async def query_is_domain_flagged_safe_async(
    domain: str,
    *,
    allow_loopback_ports: Iterable[int] = (),
    timeout: Optional[float] = None,
) -> Optional[OnchainFlagStatus]:
    """Async fail-safe/fail-open helper returning None if EVM registry is unconfigured or unavailable."""
    client = get_registry_client_from_env(
        allow_loopback_ports=allow_loopback_ports,
        timeout=timeout,
    )
    if client is None:
        return None
    try:
        return await client.query_is_domain_flagged_async(domain)
    except Exception:
        return None
