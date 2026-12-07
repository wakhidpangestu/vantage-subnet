"""Tests for EIP-712 quorum digests and Merkle inclusion proofs in api/registry_bridge.py."""

from __future__ import annotations

import pytest

from api.registry_bridge import (
    EIP712_DOMAIN_TYPEHASH,
    EIP712_NAME_HASH,
    EIP712_VERSION_HASH,
    QUORUM_ANCHOR_TYPEHASH,
    QUORUM_REVOKE_TYPEHASH,
    ZERO_BYTES32,
    build_merkle_tree_and_proof,
    compute_domain_hash,
    compute_miner_observation_leaf,
    compute_quorum_anchor_digest,
    compute_quorum_revoke_digest,
    compute_report_id,
    eip712_domain_separator,
    keccak256,
    verify_merkle_proof,
)


def _hash_leaf(leaf: bytes) -> bytes:
    return keccak256(b"\x00" + leaf)


def _sorted_pair(a: bytes, b: bytes) -> bytes:
    if int.from_bytes(a, "big") <= int.from_bytes(b, "big"):
        return keccak256(b"\x01" + a + b)
    return keccak256(b"\x01" + b + a)


def test_miner_observation_leaf_canonical_abi_and_validation() -> None:
    dom_hash = compute_domain_hash("claim-airdrop.example")
    leaf_a = compute_miner_observation_leaf(
        uid=7,
        hotkey="5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        target_region="APAC-ID",
        dom_hash_bytes32=dom_hash,
        cloaking_delta_bps=8_500,
        probe_timestamp=1_735_000_000,
    )
    assert len(leaf_a) == 32
    assert leaf_a != ZERO_BYTES32

    # Same inputs reproduce exact same leaf; changing any field changes the leaf.
    assert leaf_a == compute_miner_observation_leaf(
        7,
        "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        "APAC-ID",
        "0x" + dom_hash.hex(),
        8_500,
        1_735_000_000,
    )
    assert leaf_a != compute_miner_observation_leaf(
        8,
        "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
        "APAC-ID",
        dom_hash,
        8_500,
        1_735_000_000,
    )

    # Dynamic ABI length-prefixing prevents concatenation ambiguity across hotkey/region.
    leaf_split_1 = compute_miner_observation_leaf(1, "ab", "c", dom_hash, 5_000, 100)
    leaf_split_2 = compute_miner_observation_leaf(1, "a", "bc", dom_hash, 5_000, 100)
    assert leaf_split_1 != leaf_split_2

    with pytest.raises(ValueError, match="uid"):
        compute_miner_observation_leaf(-1, "hk", "APAC-ID", dom_hash, 5_000, 100)
    with pytest.raises(ValueError, match="hotkey"):
        compute_miner_observation_leaf(1, "   ", "APAC-ID", dom_hash, 5_000, 100)
    with pytest.raises(ValueError, match="dom_hash_bytes32"):
        compute_miner_observation_leaf(1, "hk", "APAC-ID", ZERO_BYTES32, 5_000, 100)
    with pytest.raises(ValueError, match="cloaking_delta_bps"):
        compute_miner_observation_leaf(1, "hk", "APAC-ID", dom_hash, 10_001, 100)


def test_merkle_tree_and_proof_parity_across_even_odd_and_single_leaf() -> None:
    dom_hash = compute_domain_hash("claim-airdrop.example")

    # 1) Single-leaf tree: root == keccak256(0x00 || leaf), empty proof, root-as-leaf rejected.
    single = compute_miner_observation_leaf(0, "hk-0", "APAC-ID", dom_hash, 8_100, 1_735_000_000)
    root_1, proof_1 = build_merkle_tree_and_proof([single], 0)
    assert root_1 == _hash_leaf(single)
    assert proof_1 == []
    assert verify_merkle_proof(root_1, single, proof_1) is True
    assert verify_merkle_proof(root_1, root_1, proof_1) is False
    assert verify_merkle_proof(root_1, keccak256(b"other"), proof_1) is False

    # 2) Odd 3-leaf tree: matches Solidity _hashPair(_hashPair(l0, l1), _hashPair(l2, l2)).
    leaves_3 = [
        compute_miner_observation_leaf(i, f"hk-{i}", "APAC-ID", dom_hash, 8_000 + i * 100, 1_735_000_000)
        for i in range(3)
    ]
    nodes_3 = [_hash_leaf(lf) for lf in leaves_3]
    expected_root_3 = _sorted_pair(
        _sorted_pair(nodes_3[0], nodes_3[1]),
        _sorted_pair(nodes_3[2], nodes_3[2]),
    )
    for idx in range(3):
        root, proof = build_merkle_tree_and_proof(leaves_3, idx)
        assert root == expected_root_3
        assert verify_merkle_proof(root, leaves_3[idx], proof) is True
        assert verify_merkle_proof("0x" + root.hex(), "0x" + leaves_3[idx].hex(), proof) is True
        assert verify_merkle_proof(root, root, []) is False
        assert verify_merkle_proof(root, leaves_3[(idx + 1) % 3], proof) is False

    # 3) Even (8-leaf) and multi-level odd (5-leaf) trees verify for every member.
    for count in (2, 5, 8):
        leaves = [keccak256(f"leaf-{count}-{i}".encode("utf-8")) for i in range(count)]
        for idx in range(count):
            root, proof = build_merkle_tree_and_proof(leaves, idx)
            assert verify_merkle_proof(root, leaves[idx], proof) is True
            if proof:
                tampered_proof = list(proof)
                tampered_proof[0] = keccak256(b"tampered-sibling")
                assert verify_merkle_proof(root, leaves[idx], tampered_proof) is False

    # 4) Rejects zero hashes, empty inputs, and oversized proofs (> 32).
    assert verify_merkle_proof(ZERO_BYTES32, single, []) is False
    assert verify_merkle_proof(single, ZERO_BYTES32, []) is False
    with pytest.raises(ValueError, match="empty"):
        build_merkle_tree_and_proof([], 0)
    with pytest.raises(ValueError, match="non-zero"):
        build_merkle_tree_and_proof([ZERO_BYTES32], 0)
    with pytest.raises(ValueError, match="32"):
        verify_merkle_proof(single, single, [single] * 33)


def test_eip712_domain_separator_and_quorum_digests_deterministic() -> None:
    contract_a = "0x1111111111111111111111111111111111111111"
    contract_b = "0x2222222222222222222222222222222222222222"

    assert EIP712_DOMAIN_TYPEHASH == keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    )
    assert EIP712_NAME_HASH == keccak256(b"VantageThreatRegistry")
    assert EIP712_VERSION_HASH == keccak256(b"2")
    assert QUORUM_ANCHOR_TYPEHASH == keccak256(
        b"QuorumAnchor(bytes32 domainHash,bytes32 evidenceHash,bytes32 minerBundleRoot,"
        b"uint16 cloakingDeltaBps,uint16 subtensorNetuid,uint64 subtensorBlock,"
        b"string targetRegion,string evidenceUri,uint32 revision)"
    )
    assert QUORUM_REVOKE_TYPEHASH == keccak256(
        b"QuorumRevoke(bytes32 reportId,uint32 revision,uint64 revokeNonce)"
    )

    sep_expected = keccak256(
        EIP712_DOMAIN_TYPEHASH
        + EIP712_NAME_HASH
        + EIP712_VERSION_HASH
        + (84532).to_bytes(32, "big")
        + bytes.fromhex("11" * 20).rjust(32, b"\x00")
    )
    assert eip712_domain_separator(84532, contract_a) == sep_expected
    assert eip712_domain_separator(1, contract_a) != sep_expected
    assert eip712_domain_separator(84532, contract_b) != sep_expected

    dom_hash = compute_domain_hash("claim-airdrop.example")
    ev_hash = keccak256(b"evidence-bundle")
    root = keccak256(b"miner-bundle-root")
    uri = "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"

    anchor_digest_rev1 = compute_quorum_anchor_digest(
        chain_id=84532,
        verifying_contract=contract_a,
        domain_hash=dom_hash,
        evidence_hash=ev_hash,
        miner_bundle_root=root,
        cloaking_delta_bps=8_700,
        subtensor_netuid=42,
        subtensor_block=4_123_456,
        target_region="APAC-ID",
        evidence_uri=uri,
        revision=1,
    )
    expected_struct_hash = keccak256(
        QUORUM_ANCHOR_TYPEHASH
        + dom_hash
        + ev_hash
        + root
        + (8_700).to_bytes(32, "big")
        + (42).to_bytes(32, "big")
        + (4_123_456).to_bytes(32, "big")
        + keccak256(b"APAC-ID")
        + keccak256(uri.encode("utf-8"))
        + (1).to_bytes(32, "big")
    )
    assert anchor_digest_rev1 == keccak256(b"\x19\x01" + sep_expected + expected_struct_hash)

    # Revision & chain changes produce distinct digests (cross-chain / cross-revision isolation).
    anchor_digest_rev2 = compute_quorum_anchor_digest(
        84532, contract_a, dom_hash, ev_hash, root, 8_700, 42, 4_123_456, "APAC-ID", uri, 2
    )
    assert anchor_digest_rev1 != anchor_digest_rev2

    report_id = compute_report_id(dom_hash, ev_hash, "APAC-ID")
    revoke_digest_0 = compute_quorum_revoke_digest(84532, contract_a, report_id, 1, 0)
    revoke_digest_1 = compute_quorum_revoke_digest(84532, contract_a, report_id, 1, 1)
    assert revoke_digest_0 != revoke_digest_1
    expected_revoke_struct = keccak256(
        QUORUM_REVOKE_TYPEHASH + report_id + (1).to_bytes(32, "big") + (0).to_bytes(32, "big")
    )
    assert revoke_digest_0 == keccak256(b"\x19\x01" + sep_expected + expected_revoke_struct)

    with pytest.raises(ValueError, match="subtensor_block"):
        compute_quorum_anchor_digest(
            84532, contract_a, dom_hash, ev_hash, root, 8_700, 42, 0, "APAC-ID", uri, 1
        )
    with pytest.raises(ValueError, match="evidence_uri"):
        compute_quorum_anchor_digest(
            84532, contract_a, dom_hash, ev_hash, root, 8_700, 42, 100, "APAC-ID", "  ", 1
        )
