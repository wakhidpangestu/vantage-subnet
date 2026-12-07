"""Bridge between gateway verdicts and the EVM ``VantageThreatRegistry`` contract.

This module is dependency free on purpose. It ships a pure-Python Ethereum Keccak-256 so a
gateway verdict can be turned into the exact ``domainHash`` / ``reportId`` values the Solidity
contract computes, and into ``isDomainFlagged(bytes32)`` calldata, without installing web3 or
pycryptodome.

Ethereum's ``keccak256`` is NOT NIST SHA3-256. The two differ only in the padding byte (0x01
versus 0x06), but they produce completely different digests. Never use ``hashlib.sha3_256``
here. ``keccak256(b"")`` must equal
``c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470``.
"""

from __future__ import annotations

import ipaddress
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Keccak-f[1600] round constants.
_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rotation offsets indexed as _ROTATIONS[x][y].
_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = 0xFFFFFFFFFFFFFFFF
_RATE_BYTES = 136  # 1088-bit rate for a 256-bit capacity-512 sponge.
_KECCAK_DOMAIN_SUFFIX = 0x01  # NIST SHA3 uses 0x06. Ethereum Keccak uses 0x01.

MAX_REGION_BYTES = 24
MAX_URI_BYTES = 256
MAX_MERKLE_PROOF_DEPTH = 32
MAX_DELTA_BPS = 10_000
ZERO_BYTES32 = b"\x00" * 32


def _rol64(value: int, shift: int) -> int:
    shift %= 64
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list) -> None:
    """In-place Keccak-f[1600] permutation over a 5x5 lane matrix indexed state[x][y]."""
    for rc in _ROUND_CONSTANTS:
        # theta
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        # rho and pi
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol64(state[x][y], _ROTATIONS[x][y])
        # chi
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        # iota
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Return the Ethereum Keccak-256 digest of ``data`` (not NIST SHA3-256)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("keccak256 expects bytes")
    raw = bytes(data)
    state = [[0] * 5 for _ in range(5)]

    padded = bytearray(raw)
    padded.append(_KECCAK_DOMAIN_SUFFIX)
    while len(padded) % _RATE_BYTES != 0:
        padded.append(0)
    padded[-1] |= 0x80

    for offset in range(0, len(padded), _RATE_BYTES):
        block = padded[offset:offset + _RATE_BYTES]
        for i in range(_RATE_BYTES // 8):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):  # 4 lanes * 8 bytes = 32 bytes, all within the first rate block.
        out += state[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    """Return the Keccak-256 digest of ``data`` as lowercase hex without a 0x prefix."""
    return keccak256(data).hex()


def function_selector(signature: str) -> bytes:
    """Return the 4-byte Solidity selector for a canonical function signature."""
    return keccak256(signature.encode("utf-8"))[:4]


IS_DOMAIN_FLAGGED_SELECTOR = function_selector("isDomainFlagged(bytes32)")

EIP712_DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
EIP712_NAME_HASH = keccak256(b"VantageThreatRegistry")
EIP712_VERSION_HASH = keccak256(b"2")
QUORUM_ANCHOR_TYPEHASH = keccak256(
    b"QuorumAnchor(bytes32 domainHash,bytes32 evidenceHash,bytes32 minerBundleRoot,"
    b"uint16 cloakingDeltaBps,uint16 subtensorNetuid,uint64 subtensorBlock,"
    b"string targetRegion,string evidenceUri,uint32 revision)"
)
QUORUM_REVOKE_TYPEHASH = keccak256(
    b"QuorumRevoke(bytes32 reportId,uint32 revision,uint64 revokeNonce)"
)


def normalize_domain(domain: str) -> str:
    """Lowercase, strip trailing dot, and apply IDNA ASCII normalization so homographs hash identically."""
    if not isinstance(domain, str):
        raise TypeError("domain must be a string")
    cleaned = domain.strip().rstrip(".")
    if not cleaned:
        raise ValueError("domain must not be empty")
    ip_candidate = cleaned.lstrip("[").rstrip("]")
    try:
        return str(ipaddress.ip_address(ip_candidate)).lower()
    except ValueError:
        pass
    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized domain") from exc
    if not ascii_host:
        raise ValueError("domain must not be empty")
    return ascii_host


def compute_domain_hash(domain: str) -> bytes:
    """``keccak256`` of the normalized domain bytes, matching ``keccak256("example.com")``."""
    return keccak256(normalize_domain(domain).encode("utf-8"))


def _coerce_bytes32(value: Any, name: str) -> bytes:
    if isinstance(value, str):
        text = value[2:] if value.lower().startswith("0x") else value
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise ValueError(f"{name} must be hex") from exc
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise TypeError(f"{name} must be bytes or a hex string")
    if len(raw) != 32:
        raise ValueError(f"{name} must be exactly 32 bytes")
    return raw


def abi_encode_bytes32_bytes32_string(first: bytes, second: bytes, text: str) -> bytes:
    """Solidity ``abi.encode(bytes32, bytes32, string)`` with a dynamic string tail."""
    body = text.encode("utf-8")
    padded_len = ((len(body) + 31) // 32) * 32
    head = first + second + (0x60).to_bytes(32, "big")
    tail = len(body).to_bytes(32, "big") + body.ljust(padded_len, b"\x00")
    return head + tail


def compute_report_id(domain_hash: Any, evidence_bytes32: Any, target_region: str) -> bytes:
    """``keccak256(abi.encode(domainHash, evidenceHash, targetRegion))`` as in the contract."""
    dh = _coerce_bytes32(domain_hash, "domain_hash")
    ev = _coerce_bytes32(evidence_bytes32, "evidence_bytes32")
    if not isinstance(target_region, str) or not target_region:
        raise ValueError("target_region must not be empty")
    if len(target_region.encode("utf-8")) > MAX_REGION_BYTES:
        raise ValueError(f"target_region exceeds {MAX_REGION_BYTES} bytes")
    return keccak256(abi_encode_bytes32_bytes32_string(dh, ev, target_region))


def encode_is_domain_flagged_call(domain_hash: Any) -> bytes:
    """Calldata for ``isDomainFlagged(bytes32)``."""
    return IS_DOMAIN_FLAGGED_SELECTOR + _coerce_bytes32(domain_hash, "domain_hash")


def delta_to_bps(cloaking_delta: float) -> int:
    """Convert a 0.0..1.0 cloaking delta into contract basis points (0..10_000)."""
    try:
        value = float(cloaking_delta)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(value):
        return 0
    return max(0, min(MAX_DELTA_BPS, int(round(value * MAX_DELTA_BPS))))


def build_registry_commitment(
    domain: str,
    evidence_hash_hex: str,
    cloaking_delta: float,
    target_region: str,
) -> Optional[Dict[str, Any]]:
    """Build the commitment an attester would anchor for this verdict, or None if not encodable.

    ``evidence_hash_hex`` must be a 32-byte hex digest (the gateway uses SHA-256 hex), which maps
    one to one onto the contract's ``bytes32 evidenceHash``.
    """
    try:
        domain_hash = compute_domain_hash(domain)
        evidence = _coerce_bytes32(evidence_hash_hex, "evidence_hash")
        if evidence == ZERO_BYTES32:
            return None
        report_id = compute_report_id(domain_hash, evidence, target_region)
    except (TypeError, ValueError):
        return None
    return {
        "domain_hash": "0x" + domain_hash.hex(),
        "evidence_bytes32": "0x" + evidence.hex(),
        "cloaking_delta_bps": delta_to_bps(cloaking_delta),
        "report_id": "0x" + report_id.hex(),
    }


def decode_is_domain_flagged_result(raw_hex: str) -> Dict[str, Any]:
    """Decode the ABI return of ``isDomainFlagged`` (bool, bytes32, uint16, uint40)."""
    text = raw_hex[2:] if isinstance(raw_hex, str) and raw_hex.lower().startswith("0x") else raw_hex
    if not isinstance(text, str) or len(text) != 4 * 64 or not text.isascii():
        raise ValueError("isDomainFlagged result must be exactly 4 hex ABI words")
    try:
        words = [bytes.fromhex(text[i * 64:(i + 1) * 64]) for i in range(4)]
    except ValueError as exc:
        raise ValueError("invalid hex in ABI return") from exc
    if any(b != 0 for b in words[0][:31]) or words[0][31] > 1:
        raise ValueError("non-canonical bool padding in ABI word 0")
    if any(b != 0 for b in words[2][:30]):
        raise ValueError("non-canonical uint16 padding in ABI word 2")
    if any(b != 0 for b in words[3][:27]):
        raise ValueError("non-canonical uint40 padding in ABI word 3")
    return {
        "flagged": words[0][31] == 1,
        "latest_report_id": "0x" + words[1].hex(),
        "cloaking_delta_bps": int.from_bytes(words[2], "big"),
        "timestamp": int.from_bytes(words[3], "big"),
    }


def query_onchain_registry(
    domain: str,
    rpc_url: str,
    contract_address: str,
    timeout_s: float = 5.0,
    client: Any = None,
) -> Dict[str, Any]:
    """Optional ``eth_call`` to ``isDomainFlagged`` on a deployed registry via JSON-RPC."""
    import httpx

    if not isinstance(rpc_url, str) or not rpc_url.startswith(("http://", "https://")):
        raise ValueError("rpc_url must be an http(s) URL")
    addr = contract_address[2:] if isinstance(contract_address, str) and contract_address.lower().startswith("0x") else contract_address
    if not isinstance(addr, str) or len(addr) != 40:
        raise ValueError("contract_address must be a 20-byte hex address")
    int(addr, 16)

    domain_hash = compute_domain_hash(domain)
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [
            {"to": "0x" + addr.lower(), "data": "0x" + encode_is_domain_flagged_call(domain_hash).hex()},
            "latest",
        ],
    }
    owned = client is None
    http_client = client or httpx.Client(timeout=timeout_s)
    try:
        resp = http_client.post(rpc_url, json=payload)
        resp.raise_for_status()
        body = resp.json()
    finally:
        if owned:
            http_client.close()
    if not isinstance(body, dict) or "result" not in body:
        raise RuntimeError(f"registry eth_call failed: {body.get('error') if isinstance(body, dict) else body!r}")
    decoded = decode_is_domain_flagged_result(str(body["result"]))
    decoded["domain_hash"] = "0x" + domain_hash.hex()
    return decoded


def _encode_uint(value: int, bits: int, name: str) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if value < 0 or value >= (1 << bits):
        raise ValueError(f"{name} out of uint{bits} range")
    return value.to_bytes(32, "big")


def _coerce_address_word(address: str, name: str = "verifying_contract") -> bytes:
    if not isinstance(address, str):
        raise TypeError(f"{name} must be a hex address string")
    raw_hex = address[2:] if address.lower().startswith("0x") else address
    if len(raw_hex) != 40:
        raise ValueError(f"{name} must be a 20-byte hex address")
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise ValueError(f"{name} must be valid hex") from exc
    return raw.rjust(32, b"\x00")


def _pad_abi_bytes(raw: bytes) -> bytes:
    padded_len = ((len(raw) + 31) // 32) * 32
    return len(raw).to_bytes(32, "big") + raw.ljust(padded_len, b"\x00")


def compute_miner_observation_leaf(
    uid: int,
    hotkey: str,
    target_region: str,
    dom_hash_bytes32: Any,
    cloaking_delta_bps: int,
    probe_timestamp: int,
) -> bytes:
    """Compute a canonical Keccak-256 leaf commitment for one miner observation.

    Uses standard Solidity ``abi.encode(uint256 uid, string hotkey, string targetRegion,
    bytes32 domHash, uint256 cloakingDeltaBps, uint256 probeTimestamp)`` so variable-length
    strings cannot collide across boundaries.
    """
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0 or uid > 0xFFFF:
        raise ValueError("uid must be in uint16 range (0..65535)")
    if not isinstance(hotkey, str) or not hotkey.strip():
        raise ValueError("hotkey must be a non-empty string")
    if not isinstance(target_region, str) or not target_region.strip():
        raise ValueError("target_region must be a non-empty string")
    if len(target_region.encode("utf-8")) > MAX_REGION_BYTES:
        raise ValueError(f"target_region exceeds {MAX_REGION_BYTES} bytes")
    dom_hash = _coerce_bytes32(dom_hash_bytes32, "dom_hash_bytes32")
    if dom_hash == ZERO_BYTES32:
        raise ValueError("dom_hash_bytes32 must be non-zero")
    if (
        isinstance(cloaking_delta_bps, bool)
        or not isinstance(cloaking_delta_bps, int)
        or cloaking_delta_bps < 0
        or cloaking_delta_bps > MAX_DELTA_BPS
    ):
        raise ValueError(f"cloaking_delta_bps must be in 0..{MAX_DELTA_BPS}")
    if (
        isinstance(probe_timestamp, bool)
        or not isinstance(probe_timestamp, int)
        or probe_timestamp < 0
        or probe_timestamp > 0xFFFFFFFFFFFFFFFF
    ):
        raise ValueError("probe_timestamp must be in uint64 range")

    hotkey_bytes = hotkey.encode("utf-8")
    region_bytes = target_region.encode("utf-8")
    hotkey_tail = _pad_abi_bytes(hotkey_bytes)
    region_tail = _pad_abi_bytes(region_bytes)

    hotkey_offset = 6 * 32
    region_offset = hotkey_offset + len(hotkey_tail)
    encoded = (
        uid.to_bytes(32, "big")
        + hotkey_offset.to_bytes(32, "big")
        + region_offset.to_bytes(32, "big")
        + dom_hash
        + cloaking_delta_bps.to_bytes(32, "big")
        + probe_timestamp.to_bytes(32, "big")
        + hotkey_tail
        + region_tail
    )
    return keccak256(encoded)


def _hash_sorted_pair(left: bytes, right: bytes) -> bytes:
    if int.from_bytes(left, "big") <= int.from_bytes(right, "big"):
        return keccak256(left + right)
    return keccak256(right + left)


def build_merkle_tree_and_proof(
    leaves: Sequence[Any],
    target_index: int,
) -> Tuple[bytes, List[bytes]]:
    """Build a sorted-pair Keccak-256 Merkle tree matching Solidity ``verifyMinerInclusion``.

    When a tree level has an odd number of nodes (> 1), the trailing node is duplicated
    to form a balanced binary level.
    """
    if not leaves:
        raise ValueError("leaves must not be empty")
    if isinstance(target_index, bool) or not isinstance(target_index, int):
        raise TypeError("target_index must be an int")
    if target_index < 0 or target_index >= len(leaves):
        raise ValueError("target_index out of range")

    nodes: List[bytes] = []
    for idx, leaf in enumerate(leaves):
        leaf_b = _coerce_bytes32(leaf, f"leaves[{idx}]")
        if leaf_b == ZERO_BYTES32:
            raise ValueError(f"leaves[{idx}] must be non-zero")
        nodes.append(leaf_b)

    if len(nodes) == 1:
        return nodes[0], []

    proof: List[bytes] = []
    idx = target_index
    while len(nodes) > 1:
        if len(nodes) % 2 == 1:
            nodes.append(nodes[-1])
        proof.append(nodes[idx ^ 1])
        nodes = [_hash_sorted_pair(nodes[i], nodes[i + 1]) for i in range(0, len(nodes), 2)]
        idx //= 2

    if len(proof) > MAX_MERKLE_PROOF_DEPTH:
        raise ValueError(f"Merkle proof depth exceeds {MAX_MERKLE_PROOF_DEPTH}")
    return nodes[0], proof


def verify_merkle_proof(root: Any, leaf: Any, proof: Sequence[Any]) -> bool:
    """Verify a sorted-pair Keccak-256 Merkle proof matching ``verifyMinerInclusion``."""
    root_b = _coerce_bytes32(root, "root")
    leaf_b = _coerce_bytes32(leaf, "leaf")
    if root_b == ZERO_BYTES32 or leaf_b == ZERO_BYTES32:
        return False
    if len(proof) > MAX_MERKLE_PROOF_DEPTH:
        raise ValueError(f"Merkle proof exceeds {MAX_MERKLE_PROOF_DEPTH} siblings")

    computed = leaf_b
    for idx, sibling in enumerate(proof):
        sib_b = _coerce_bytes32(sibling, f"proof[{idx}]")
        computed = _hash_sorted_pair(computed, sib_b)
    return computed == root_b


def eip712_domain_separator(chain_id: int, verifying_contract: str) -> bytes:
    """Compute the EIP-712 domain separator matching ``VantageThreatRegistry.domainSeparator()``."""
    encoded = (
        EIP712_DOMAIN_TYPEHASH
        + EIP712_NAME_HASH
        + EIP712_VERSION_HASH
        + _encode_uint(chain_id, 256, "chain_id")
        + _coerce_address_word(verifying_contract, "verifying_contract")
    )
    return keccak256(encoded)


def compute_quorum_anchor_digest(
    chain_id: int,
    verifying_contract: str,
    domain_hash: Any,
    evidence_hash: Any,
    miner_bundle_root: Any,
    cloaking_delta_bps: int,
    subtensor_netuid: int,
    subtensor_block: int,
    target_region: str,
    evidence_uri: str,
    revision: int,
) -> bytes:
    """Compute the exact EIP-712 digest signed by validator attesters for ``anchorQuorumReport``."""
    dh = _coerce_bytes32(domain_hash, "domain_hash")
    ev = _coerce_bytes32(evidence_hash, "evidence_hash")
    root = _coerce_bytes32(miner_bundle_root, "miner_bundle_root")
    if dh == ZERO_BYTES32 or ev == ZERO_BYTES32 or root == ZERO_BYTES32:
        raise ValueError("domain_hash, evidence_hash, and miner_bundle_root must be non-zero")
    if (
        isinstance(cloaking_delta_bps, bool)
        or not isinstance(cloaking_delta_bps, int)
        or cloaking_delta_bps < 0
        or cloaking_delta_bps > MAX_DELTA_BPS
    ):
        raise ValueError(f"cloaking_delta_bps must be in 0..{MAX_DELTA_BPS}")
    if subtensor_block <= 0:
        raise ValueError("subtensor_block must be positive")
    if not isinstance(target_region, str) or not target_region.strip():
        raise ValueError("target_region must not be empty")
    if len(target_region.encode("utf-8")) > MAX_REGION_BYTES:
        raise ValueError(f"target_region exceeds {MAX_REGION_BYTES} bytes")
    if not isinstance(evidence_uri, str) or not evidence_uri.strip():
        raise ValueError("evidence_uri must not be empty")
    if len(evidence_uri.encode("utf-8")) > MAX_URI_BYTES:
        raise ValueError(f"evidence_uri exceeds {MAX_URI_BYTES} bytes")
    if revision <= 0:
        raise ValueError("revision must be >= 1")

    struct_hash = keccak256(
        QUORUM_ANCHOR_TYPEHASH
        + dh
        + ev
        + root
        + _encode_uint(cloaking_delta_bps, 16, "cloaking_delta_bps")
        + _encode_uint(subtensor_netuid, 16, "subtensor_netuid")
        + _encode_uint(subtensor_block, 64, "subtensor_block")
        + keccak256(target_region.encode("utf-8"))
        + keccak256(evidence_uri.encode("utf-8"))
        + _encode_uint(revision, 32, "revision")
    )
    domain_sep = eip712_domain_separator(chain_id, verifying_contract)
    return keccak256(b"\x19\x01" + domain_sep + struct_hash)


def compute_quorum_revoke_digest(
    chain_id: int,
    verifying_contract: str,
    report_id: Any,
    revision: int,
    revoke_nonce: int,
) -> bytes:
    """Compute the exact EIP-712 digest signed by validator attesters for ``revokeQuorumReport``."""
    rid = _coerce_bytes32(report_id, "report_id")
    if rid == ZERO_BYTES32:
        raise ValueError("report_id must be non-zero")
    if revision <= 0:
        raise ValueError("revision must be >= 1")

    struct_hash = keccak256(
        QUORUM_REVOKE_TYPEHASH
        + rid
        + _encode_uint(revision, 32, "revision")
        + _encode_uint(revoke_nonce, 64, "revoke_nonce")
    )
    domain_sep = eip712_domain_separator(chain_id, verifying_contract)
    return keccak256(b"\x19\x01" + domain_sep + struct_hash)
