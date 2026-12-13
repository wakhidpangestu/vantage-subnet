// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {VantageThreatRegistry} from "../src/VantageThreatRegistry.sol";

interface VmAudit {
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertData) external;
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest)
        external
        pure
        returns (uint8 v, bytes32 r, bytes32 s);
    function chainId(uint256 newChainId) external;
}

/// @notice Regression tests for every finding of the 3-pass solidity-auditor scan
///         (.solidity-auditor/runs/20261213-011303/full-report.md). Each test fails on the
///         pre-fix contract and passes on the hardened one.
contract VantageThreatRegistryAuditTest {
    VmAudit internal constant vm = VmAudit(address(uint160(uint256(keccak256("hevm cheat code")))));

    VantageThreatRegistry private registry;

    uint256 private constant PK_A = 0xA11;
    uint256 private constant PK_B = 0xB22;
    uint256 private constant PK_C = 0xC33;
    address private a;
    address private b;
    address private c;

    bytes32 private constant DOMAIN = keccak256("drainer.example");
    bytes32 private constant EVIDENCE = keccak256("ipfs://evidence");

    function setUp() public {
        registry = new VantageThreatRegistry();
        a = vm.addr(PK_A);
        b = vm.addr(PK_B);
        c = vm.addr(PK_C);
        registry.setAttester(a, true);
        registry.setAttester(b, true);
        registry.setAttester(c, true);
    }

    // ---------------------------------------------------------------- helpers

    function _check(bool ok, string memory why) private pure {
        require(ok, why);
    }

    function _sigs(bytes32 digest) private view returns (bytes[] memory out) {
        // Two signers, sorted by address.
        (uint256 p1, uint256 p2) = a < b ? (PK_A, PK_B) : (PK_B, PK_A);
        out = new bytes[](2);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(p1, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(p2, digest);
        out[0] = abi.encodePacked(r1, s1, v1);
        out[1] = abi.encodePacked(r2, s2, v2);
    }

    function _digest(bytes32 structHash) private view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
    }

    function _publishDigest(uint64 epoch, bytes32 root, uint32 count, uint64 prev)
        private
        view
        returns (bytes32)
    {
        return _digest(
            keccak256(abi.encode(registry.PUBLISH_ROOT_TYPEHASH(), epoch, root, count, prev))
        );
    }

    function _publish(address who, uint64 epoch, bytes32 root) private {
        vm.prank(who);
        registry.publishRoot(epoch, root, 1);
    }

    // ------------------------------------------- unbounded-first-epoch / gap-too-wide

    function testFirstRootIsBoundedByMaxEpochGap() public {
        uint64 gap = registry.MAX_EPOCH_GAP();
        _check(gap == 256, "gap is 256");

        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.EpochGapTooLarge.selector);
        registry.publishRoot(type(uint64).max, keccak256("max"), 1);

        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.EpochGapTooLarge.selector);
        registry.publishRoot(gap + 1, keccak256("gap+1"), 1);

        _publish(a, gap, keccak256("gap"));
        _check(registry.latestEpoch() == gap, "first root at the gap bound");

        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.EpochGapTooLarge.selector);
        registry.publishRoot(2 * gap + 1, keccak256("jump"), 1);
    }

    function testGenesisEpochIsOwnerOnlyAndOnlyBeforeTheFirstRoot() public {
        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.setGenesisEpoch(19_000);

        vm.expectRevert(VantageThreatRegistry.InvalidEpoch.selector);
        registry.setGenesisEpoch(0);

        registry.setGenesisEpoch(19_000);
        _check(registry.latestEpoch() == 19_000 && registry.epochsStarted(), "genesis set");

        vm.expectRevert(VantageThreatRegistry.EpochsAlreadyStarted.selector);
        registry.setGenesisEpoch(20_000);

        _publish(a, 19_001, keccak256("real-epoch"));
        _check(registry.latestEpoch() == 19_001, "real epoch published");
    }

    function testGenesisCannotBeSetAfterTheFirstRoot() public {
        _publish(a, 1, keccak256("r1"));
        vm.expectRevert(VantageThreatRegistry.EpochsAlreadyStarted.selector);
        registry.setGenesisEpoch(5);
    }

    // --------------------------------------- epoch-not-rolled-back / epoch-lock-after-revoke

    function testRevokingTheLatestRootRollsBackAndFreesTheEpoch() public {
        _publish(a, 1, keccak256("r1"));
        _publish(a, 2, keccak256("bad"));
        registry.revokeRoot(2);
        _check(registry.latestEpoch() == 1, "rolled back to 1");

        // A corrected root can now take epoch 2.
        _publish(a, 2, keccak256("good"));
        _check(registry.getEpochRoot(2).root == keccak256("good"), "epoch 2 replaced");

        // The revoked root can never be published again.
        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.RootAlreadyPublished.selector);
        registry.publishRoot(3, keccak256("bad"), 1);
    }

    function testFarAheadRootRevokedNoLongerBlocksHonestEpochs() public {
        _publish(a, 10, keccak256("honest-10"));
        uint64 far = 10 + registry.MAX_EPOCH_GAP();
        _publish(b, far, keccak256("far-ahead"));
        registry.revokeRoot(far);
        _check(registry.latestEpoch() == 10, "rolled back to 10");
        _publish(a, 11, keccak256("honest-11"));
        _check(registry.latestEpoch() == 11, "honest epoch 11 lands");
    }

    function testRevokingANonLatestRootKeepsLatestEpoch() public {
        _publish(a, 1, keccak256("r1"));
        _publish(a, 2, keccak256("r2"));
        registry.revokeRoot(1);
        _check(registry.latestEpoch() == 2, "latest unchanged");
    }

    // ------------------------------------------- shared-epoch-squat / shared-revision-squat

    function testSingleKeyPathsCloseOnceAQuorumIsConfigured() public {
        registry.setQuorumConfig(2, false);

        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.publishRoot(1, keccak256("squat"), 1);

        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.anchorReport(DOMAIN, EVIDENCE, 9_000, "APAC-ID");

        // The quorum path still works for the epoch nobody could squat.
        bytes32 root = keccak256("quorum-root");
        registry.publishRootQuorum(1, root, 4, _sigs(_publishDigest(1, root, 4, 0)));
        _check(registry.getEpochRoot(1).signers == 2, "quorum root landed");
    }

    // --------------------------------------------------------- out-of-order-epoch-relay

    function testRelayerCannotLandALaterSignedEpochFirst() public {
        bytes32 r1 = keccak256("epoch-1");
        bytes32 r2 = keccak256("epoch-2");
        bytes[] memory sigs1 = _sigs(_publishDigest(1, r1, 4, 0));
        bytes[] memory sigs2 = _sigs(_publishDigest(2, r2, 4, 1));

        // Epoch 2 was signed with prevEpoch 1, so it does not verify while latestEpoch is 0.
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRootQuorum(2, r2, 4, sigs2);

        registry.publishRootQuorum(1, r1, 4, sigs1);
        registry.publishRootQuorum(2, r2, 4, sigs2);
        _check(registry.latestEpoch() == 2, "both epochs landed in order");
    }

    // ------------------------------------------------------- offchain-typehash-mismatch

    function testOffchainPythonDigestIsAcceptedOnchain() public {
        // Digest produced by api/threat_merkle.py compute_publish_root_digest for chain 31337,
        // the first registry this test contract deploys, epoch 1, root keccak256("parity-root"),
        // leafCount 4 and prevEpoch 0 (tests/unit/gateway/test_threat_merkle.py pins the same value).
        _check(
            address(registry) == 0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f,
            "deterministic registry address"
        );
        bytes32 root = keccak256("parity-root");
        bytes32 pyDigest = 0x387d50bc144c87505362d8193a942fe3496ebcb2a4d4dc8c27aff326a1d53b22;
        _check(_publishDigest(1, root, 4, 0) == pyDigest, "digest parity");
        registry.publishRootQuorum(1, root, 4, _sigs(pyDigest));
        _check(registry.getEpochRoot(1).root == root, "python-signed root accepted");
    }

    // ---------------------------------------------------- quorum-governance-before-enable

    function testQuorumGovernanceNeedsEnabledQuorumGovernance() public {
        uint64 n = registry.governanceNonce();
        bytes32 addDigest = _digest(
            keccak256(abi.encode(registry.QUORUM_SET_ATTESTER_TYPEHASH(), address(0xBEEF), true, n))
        );
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.quorumSetAttester(address(0xBEEF), true, n, _sigs(addDigest));

        bytes32 cfgDigest =
            _digest(keccak256(abi.encode(registry.QUORUM_CONFIG_TYPEHASH(), uint16(3), true, n)));
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.quorumSetQuorumConfig(3, true, _sigs(cfgDigest));

        _check(!registry.attesters(address(0xBEEF)) && registry.quorumThreshold() == 1, "unchanged");
    }

    function testTwoAttestersCannotRevokeRootsInSingleKeyMode() public {
        bytes32 root = keccak256("r1");
        _publish(a, 1, root);
        bytes32 d = _digest(keccak256(abi.encode(registry.REVOKE_ROOT_TYPEHASH(), uint64(1), root)));
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.revokeRootQuorum(1, _sigs(d));
        _check(!registry.getEpochRoot(1).revoked, "root still valid");
    }

    // ------------------------------------------------------------ stale-governance-nonce

    function testOwnerGovernanceCallsCancelPendingQuorumSignatures() public {
        registry.enableQuorumGovernance(2);
        uint64 n = registry.governanceNonce();
        bytes32 addDigest = _digest(
            keccak256(abi.encode(registry.QUORUM_SET_ATTESTER_TYPEHASH(), address(0xBEEF), true, n))
        );
        bytes[] memory held = _sigs(addDigest);

        // The owner acts in between; the held signature set is now stale.
        registry.setAttester(address(0xD00D), true);
        _check(registry.governanceNonce() == n + 1, "setAttester bumps the nonce");
        vm.expectRevert(VantageThreatRegistry.InvalidGovernanceNonce.selector);
        registry.quorumSetAttester(address(0xBEEF), true, n, held);

        uint64 before = registry.governanceNonce();
        registry.setQuorumConfig(2, true);
        _check(registry.governanceNonce() == before + 1, "setQuorumConfig bumps the nonce");
    }

    function testEnableQuorumGovernanceBumpsTheNonce() public {
        uint64 n = registry.governanceNonce();
        registry.enableQuorumGovernance(2);
        _check(registry.governanceNonce() == n + 1, "enableQuorumGovernance bumps the nonce");
    }

    // ------------------------------------------------------------------ n-of-n lock

    function testLockRejectsAnNofNThreshold() public {
        registry.enableQuorumGovernance(3);
        vm.expectRevert(VantageThreatRegistry.InvalidThreshold.selector);
        registry.lockAttesterGovernance();
    }

    // -------------------------------------------------------- batch-revert-on-revoked

    function testBatchRevokeSkipsReportsRevokedInTheMeantime() public {
        vm.prank(a);
        bytes32 own = registry.anchorReport(DOMAIN, EVIDENCE, 9_000, "APAC-ID");
        vm.prank(b);
        bytes32 other = registry.anchorReport(DOMAIN, keccak256("other"), 8_000, "APAC-ID");

        // The attester front-runs the owner batch with a self-revoke.
        vm.prank(a);
        registry.revokeReport(own);

        bytes32[] memory ids = new bytes32[](2);
        ids[0] = own;
        ids[1] = other;
        registry.batchRevokeReports(ids);
        _check(registry.getReport(other).revoked, "the rest of the batch still lands");
    }

    // -------------------------------------------------------- incomplete-blank-check

    function testControlByteRegionsCountAsBlank() public {
        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.EmptyRegion.selector);
        registry.anchorReport(DOMAIN, EVIDENCE, 9_000, "\x00");

        vm.prank(a);
        vm.expectRevert(VantageThreatRegistry.EmptyRegion.selector);
        registry.anchorReport(DOMAIN, EVIDENCE, 9_000, "\x00\x7f \t");
    }
}
