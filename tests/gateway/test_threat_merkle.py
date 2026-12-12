"""Parity tests for api/threat_merkle.py against VantageThreatRegistry v3."""

from __future__ import annotations

import pytest

from api.registry_bridge import keccak256
from api.threat_merkle import (
    PUBLISH_ROOT_TYPEHASH,
    THREAT_LEAF_TAG,
    build_epoch_batch,
    build_threat_tree,
    compute_publish_root_digest,
    compute_threat_leaf,
    encode_publish_root_call,
    encode_publish_root_quorum_call,
    encode_verify_threat_call,
    hash_pair,
    region_code,
    verify_threat_proof,
)


def test_tag_and_leaf_match_solidity_known_answer_vector() -> None:
    # Same inputs and expected values as testComputeThreatLeafMatchesSpecAndKnownVector in
    # contracts/test/VantageThreatRegistryRoots.t.sol.
    assert THREAT_LEAF_TAG.hex() == (
        "5c83aa19834ed60c88765cf5b788a01b9a8b86257eb4508a5475d436fbb35b75"
    )
    leaf = compute_threat_leaf(
        keccak256(b"claim-airdrop.example"),
        keccak256(b"zktls-presentation-1"),
        "APAC-ID",
        3,
        42,
    )
    assert leaf.hex() == "f0f7b409452bb860dc35ca80ca8b2be627bdb56fffb912f71694f31078c0de24"


def test_region_code_is_left_aligned_bytes32() -> None:
    assert region_code("APAC-ID") == b"APAC-ID" + b"\x00" * 25
    with pytest.raises(ValueError):
        region_code("")


@pytest.mark.parametrize("count", list(range(1, 18)))
def test_every_leaf_proof_verifies_for_any_tree_size(count: int) -> None:
    leaves = [keccak256(b"leaf-%d" % i) for i in range(count)]
    tree = build_threat_tree(leaves)
    for leaf in leaves:
        assert verify_threat_proof(tree.root, leaf, tree.proof(leaf))
    # A leaf that is not in the tree never verifies with any member's proof.
    outsider = keccak256(b"outsider")
    assert not verify_threat_proof(tree.root, outsider, tree.proof(leaves[0]))


def test_single_leaf_root_is_the_leaf_and_two_leaves_hash_sorted() -> None:
    a, b = keccak256(b"a"), keccak256(b"b")
    assert build_threat_tree([a]).root == a
    assert build_threat_tree([a, b]).root == hash_pair(a, b) == build_threat_tree([b, a]).root


def test_duplicate_and_empty_batches_are_rejected() -> None:
    a = keccak256(b"a")
    with pytest.raises(ValueError):
        build_threat_tree([a, a])
    with pytest.raises(ValueError):
        build_threat_tree([])


def test_internal_node_is_not_accepted_as_a_leaf_preimage() -> None:
    leaves = [compute_threat_leaf(keccak256(b"d%d" % i), keccak256(b"p"), "EU-DE", 3, 7) for i in range(4)]
    tree = build_threat_tree(leaves)
    node = tree.nodes[1]  # an internal node
    # Passing the node with the remaining sibling path folds to the root, which is exactly why
    # the contract only accepts leaf FIELDS: no field set hashes to an internal node.
    assert verify_threat_proof(tree.root, node, [tree.nodes[2]])
    assert node not in tree.leaves


def test_epoch_batch_round_trip() -> None:
    records = [
        {
            "domain_hash": keccak256(b"drainer-%d.example" % i),
            "presentation_commitment": keccak256(b"presentation-%d" % i),
            "region": "APAC-ID",
            "verdict": 3,
        }
        for i in range(5)
    ]
    batch = build_epoch_batch(records, epoch=12)
    assert batch["leaf_count"] == 5
    root = bytes.fromhex(batch["root"][2:])
    for item in batch["proofs"]:
        proof = [bytes.fromhex(p[2:]) for p in item["proof"]]
        assert verify_threat_proof(root, bytes.fromhex(item["leaf"][2:]), proof)


def test_calldata_selectors_and_layout() -> None:
    root = keccak256(b"root")
    call = encode_publish_root_call(5, root, 9)
    assert call[:4] == keccak256(b"publishRoot(uint64,bytes32,uint32)")[:4]
    assert len(call) == 4 + 3 * 32
    with pytest.raises(ValueError):
        encode_publish_root_call(5, root, 0)

    sigs = [b"\x11" * 65, b"\x22" * 65]
    qcall = encode_publish_root_quorum_call(5, root, 9, sigs)
    assert qcall[:4] == keccak256(b"publishRootQuorum(uint64,bytes32,uint32,bytes[])")[:4]
    # head (4 words) + length + 2 offsets + 2 * (length word + 3 padded words)
    assert len(qcall) == 4 + 4 * 32 + 32 + 2 * 32 + 2 * (32 + 96)

    vcall = encode_verify_threat_call(5, root, root, "APAC-ID", 3, [root, root])
    assert vcall[:4] == keccak256(
        b"verifyThreat(uint64,bytes32,bytes32,bytes32,uint8,bytes32[])"
    )[:4]
    assert len(vcall) == 4 + 6 * 32 + 32 + 2 * 32


def test_publish_root_digest_matches_the_value_signed_in_foundry() -> None:
    # testOffchainPythonDigestIsAcceptedOnchain in contracts/test/VantageThreatRegistryAudit.t.sol
    # signs exactly this digest and the contract accepts it, so both sides hash one struct.
    digest = compute_publish_root_digest(
        chain_id=31337,
        verifying_contract="0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f",
        epoch=1,
        root=keccak256(b"parity-root"),
        leaf_count=4,
        prev_epoch=0,
    )
    assert digest.hex() == "387d50bc144c87505362d8193a942fe3496ebcb2a4d4dc8c27aff326a1d53b22"


def test_publish_root_digest_binds_prev_epoch() -> None:
    assert PUBLISH_ROOT_TYPEHASH == keccak256(
        b"PublishRoot(uint64 epoch,bytes32 root,uint32 leafCount,uint64 prevEpoch)"
    )
    common = dict(
        chain_id=945,
        verifying_contract="0x" + "ab" * 20,
        epoch=11,
        root=keccak256(b"root"),
        leaf_count=4,
    )
    assert compute_publish_root_digest(prev_epoch=10, **common) != compute_publish_root_digest(
        prev_epoch=9, **common
    )
