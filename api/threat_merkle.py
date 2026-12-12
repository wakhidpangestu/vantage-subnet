"""Off-chain counterpart of the VantageThreatRegistry v3 per-epoch Merkle registry.

Validators use this module to turn a batch of verified threat records into the epoch root
they publish, and wallets, DEXs and the web explorer use it to build the proof they pass to
``verifyThreat``. Every hash here matches the Solidity contract byte for byte:

* leaf = keccak256(keccak256(abi.encode(THREAT_LEAF_TAG, domainHash, presentationCommitment,
  regionCode, uint8 verdict, uint64 epoch))), the OpenZeppelin StandardMerkleTree leaf layout.
* internal node = keccak256(min(a, b) || max(a, b)) (sorted pair, OpenZeppelin MerkleProof).
* The tree uses the OpenZeppelin StandardMerkleTree array layout, so a root built here equals
  the root ``@openzeppelin/merkle-tree`` builds for the same values.

Pure Python, no third-party crypto: keccak256 comes from ``api.registry_bridge``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Sequence, Tuple

from api.registry_bridge import (
    MAX_MERKLE_PROOF_DEPTH,
    _coerce_bytes32,
    _encode_uint,
    _pad_abi_bytes,
    eip712_domain_separator,
    function_selector,
    keccak256,
)

THREAT_LEAF_TAG = keccak256(b"VANTAGE_THREAT_LEAF_V1")

#: EIP-712 type of a quorum root publication. ``prevEpoch`` must equal the registry's
#: ``latestEpoch`` when the signatures land, so a relayer cannot skip a signed epoch.
PUBLISH_ROOT_TYPEHASH = keccak256(
    b"PublishRoot(uint64 epoch,bytes32 root,uint32 leafCount,uint64 prevEpoch)"
)
REVOKE_ROOT_TYPEHASH = keccak256(b"RevokeRoot(uint64 epoch,bytes32 root)")

PUBLISH_ROOT_SIGNATURE = "publishRoot(uint64,bytes32,uint32)"
PUBLISH_ROOT_QUORUM_SIGNATURE = "publishRootQuorum(uint64,bytes32,uint32,bytes[])"
VERIFY_THREAT_SIGNATURE = "verifyThreat(uint64,bytes32,bytes32,bytes32,uint8,bytes32[])"

VERDICT_BENIGN = 1
VERDICT_SUSPICIOUS = 2
VERDICT_MALICIOUS = 3


def region_code(region: Any) -> bytes:
    """Return the left-aligned ASCII ``bytes32`` region code, e.g. ``bytes32("APAC-ID")``."""
    if isinstance(region, (bytes, bytearray)) and len(region) == 32:
        return bytes(region)
    text = str(region or "").strip()
    raw = text.encode("ascii")
    if not raw or len(raw) > 32:
        raise ValueError("region code must be 1..=32 ASCII bytes")
    return raw + b"\x00" * (32 - len(raw))


def compute_threat_leaf(
    domain_hash: Any,
    presentation_commitment: Any,
    region: Any,
    verdict: int,
    epoch: int,
) -> bytes:
    """Mirror of ``VantageThreatRegistry.computeThreatLeaf``."""
    if not 0 <= int(verdict) <= 0xFF:
        raise ValueError("verdict must fit in uint8")
    inner = keccak256(
        THREAT_LEAF_TAG
        + _coerce_bytes32(domain_hash, "domain_hash")
        + _coerce_bytes32(presentation_commitment, "presentation_commitment")
        + region_code(region)
        + _encode_uint(int(verdict), 8, "verdict")
        + _encode_uint(int(epoch), 64, "epoch")
    )
    return keccak256(inner)


def hash_pair(a: bytes, b: bytes) -> bytes:
    """Sorted-pair keccak256, identical to OpenZeppelin ``Hashes.commutativeKeccak256``."""
    return keccak256(a + b) if a <= b else keccak256(b + a)


@dataclass(frozen=True)
class ThreatTree:
    """A built tree: ``root``, the sorted ``leaves`` and the flat OpenZeppelin node array."""

    root: bytes
    leaves: Tuple[bytes, ...]
    nodes: Tuple[bytes, ...]

    def proof(self, leaf: bytes) -> List[bytes]:
        """Sibling path from ``leaf`` to the root, in the order ``verifyThreat`` consumes it."""
        try:
            index = self.leaves.index(leaf)
        except ValueError as exc:
            raise ValueError("leaf is not in the tree") from exc
        pos = len(self.nodes) - 1 - index
        path: List[bytes] = []
        while pos > 0:
            sibling = pos - 1 if pos % 2 == 0 else pos + 1
            path.append(self.nodes[sibling])
            pos = (pos - 1) // 2
        if len(path) > MAX_MERKLE_PROOF_DEPTH:
            raise ValueError("proof exceeds MAX_MERKLE_PROOF_DEPTH")
        return path


def build_threat_tree(leaves: Sequence[Any]) -> ThreatTree:
    """Build the OpenZeppelin StandardMerkleTree layout over already-hashed leaves.

    Leaves are sorted, placed at the end of a ``2n - 1`` array, and each internal node ``i`` is
    ``hash_pair(nodes[2i+1], nodes[2i+2])``. Duplicate leaves are rejected: a batch must not
    commit to the same threat record twice.
    """
    clean = [_coerce_bytes32(leaf, "leaf") for leaf in leaves]
    if not clean:
        raise ValueError("a threat tree needs at least one leaf")
    if len(set(clean)) != len(clean):
        raise ValueError("duplicate leaf in batch")
    ordered = tuple(sorted(clean))
    size = 2 * len(ordered) - 1
    nodes: List[bytes] = [b""] * size
    for i, leaf in enumerate(ordered):
        nodes[size - 1 - i] = leaf
    for i in range(size - len(ordered) - 1, -1, -1):
        nodes[i] = hash_pair(nodes[2 * i + 1], nodes[2 * i + 2])
    return ThreatTree(root=nodes[0], leaves=ordered, nodes=tuple(nodes))


def verify_threat_proof(root: Any, leaf: Any, proof: Sequence[Any]) -> bool:
    """Local mirror of the on-chain ``verifyThreat`` fold (without the epoch/revoked lookup)."""
    if len(proof) > MAX_MERKLE_PROOF_DEPTH:
        return False
    computed = _coerce_bytes32(leaf, "leaf")
    for sibling in proof:
        computed = hash_pair(computed, _coerce_bytes32(sibling, "proof_node"))
    return computed == _coerce_bytes32(root, "root")


def compute_publish_root_digest(
    *,
    chain_id: int,
    verifying_contract: str,
    epoch: int,
    root: Any,
    leaf_count: int,
    prev_epoch: int,
) -> bytes:
    """EIP-712 digest every validator signs for ``publishRootQuorum``."""
    struct_hash = keccak256(
        PUBLISH_ROOT_TYPEHASH
        + _encode_uint(int(epoch), 64, "epoch")
        + _coerce_bytes32(root, "root")
        + _encode_uint(int(leaf_count), 32, "leaf_count")
        + _encode_uint(int(prev_epoch), 64, "prev_epoch")
    )
    return keccak256(
        b"\x19\x01" + eip712_domain_separator(chain_id, verifying_contract) + struct_hash
    )


def compute_revoke_root_digest(
    *, chain_id: int, verifying_contract: str, epoch: int, root: Any
) -> bytes:
    """EIP-712 digest every validator signs for ``revokeRootQuorum``."""
    struct_hash = keccak256(
        REVOKE_ROOT_TYPEHASH + _encode_uint(int(epoch), 64, "epoch") + _coerce_bytes32(root, "root")
    )
    return keccak256(
        b"\x19\x01" + eip712_domain_separator(chain_id, verifying_contract) + struct_hash
    )


def encode_publish_root_call(epoch: int, root: Any, leaf_count: int) -> bytes:
    """Calldata for the single-validator ``publishRoot``."""
    if int(leaf_count) <= 0:
        raise ValueError("leaf_count must be more than zero")
    return (
        function_selector(PUBLISH_ROOT_SIGNATURE)
        + _encode_uint(int(epoch), 64, "epoch")
        + _coerce_bytes32(root, "root")
        + _encode_uint(int(leaf_count), 32, "leaf_count")
    )


def _encode_bytes_array(items: Sequence[bytes]) -> bytes:
    tails = [_pad_abi_bytes(bytes(item)) for item in items]
    offsets: List[bytes] = []
    cursor = len(tails) * 32
    for tail in tails:
        offsets.append(_encode_uint(cursor, 256, "offset"))
        cursor += len(tail)
    return _encode_uint(len(tails), 256, "length") + b"".join(offsets) + b"".join(tails)


def encode_publish_root_quorum_call(
    epoch: int, root: Any, leaf_count: int, signatures: Sequence[bytes]
) -> bytes:
    """Calldata for ``publishRootQuorum``; signatures must be sorted by signer address."""
    if int(leaf_count) <= 0:
        raise ValueError("leaf_count must be more than zero")
    for sig in signatures:
        if len(bytes(sig)) != 65:
            raise ValueError("each signature must be 65 bytes")
    return (
        function_selector(PUBLISH_ROOT_QUORUM_SIGNATURE)
        + _encode_uint(int(epoch), 64, "epoch")
        + _coerce_bytes32(root, "root")
        + _encode_uint(int(leaf_count), 32, "leaf_count")
        + _encode_uint(4 * 32, 256, "signatures_offset")
        + _encode_bytes_array(signatures)
    )


def encode_verify_threat_call(
    epoch: int,
    domain_hash: Any,
    presentation_commitment: Any,
    region: Any,
    verdict: int,
    proof: Sequence[Any],
) -> bytes:
    """Calldata for the free ``verifyThreat`` view (use with ``eth_call``)."""
    nodes = [_coerce_bytes32(node, "proof_node") for node in proof]
    return (
        function_selector(VERIFY_THREAT_SIGNATURE)
        + _encode_uint(int(epoch), 64, "epoch")
        + _coerce_bytes32(domain_hash, "domain_hash")
        + _coerce_bytes32(presentation_commitment, "presentation_commitment")
        + region_code(region)
        + _encode_uint(int(verdict), 8, "verdict")
        + _encode_uint(6 * 32, 256, "proof_offset")
        + _encode_uint(len(nodes), 256, "proof_length")
        + b"".join(nodes)
    )


def build_epoch_batch(records: Sequence[Dict[str, Any]], epoch: int) -> Dict[str, Any]:
    """Turn verified threat records into the root, leaf count and per-record proofs.

    Each record needs ``domain_hash``, ``presentation_commitment``, ``region`` and ``verdict``.
    The returned proofs are hex strings ready for the web explorer and the API.
    """
    leaves = [
        compute_threat_leaf(
            r["domain_hash"], r["presentation_commitment"], r["region"], r["verdict"], epoch
        )
        for r in records
    ]
    tree = build_threat_tree(leaves)
    return {
        "epoch": int(epoch),
        "root": "0x" + tree.root.hex(),
        "leaf_count": len(leaves),
        "proofs": [
            {"leaf": "0x" + leaf.hex(), "proof": ["0x" + n.hex() for n in tree.proof(leaf)]}
            for leaf in leaves
        ],
    }
