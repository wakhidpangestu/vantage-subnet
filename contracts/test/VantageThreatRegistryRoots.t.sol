// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {VantageThreatRegistry} from "../src/VantageThreatRegistry.sol";
import {TestBase} from "./VantageThreatRegistry.t.sol";

/// @dev Shared helpers for the per-epoch Merkle threat registry tests.
abstract contract RootsHelpers is TestBase {
    uint256 internal constant VAL_PK_1 = 0x101;
    uint256 internal constant VAL_PK_2 = 0x202;
    uint256 internal constant VAL_PK_3 = 0x303;

    bytes32 internal constant DOMAIN_A = keccak256("claim-airdrop.example");
    bytes32 internal constant DOMAIN_B = keccak256("uniswap-bonus.example");
    bytes32 internal constant DOMAIN_C = keccak256("free-mint.example");
    bytes32 internal constant DOMAIN_D = keccak256("wallet-sync.example");
    bytes32 internal constant REGION_APAC_ID = bytes32("APAC-ID");
    bytes32 internal constant REGION_EU_DE = bytes32("EU-DE");
    uint8 internal constant VERDICT_MALICIOUS = 3;

    /// @dev Independent re-implementation of the leaf spec, used to pin the on-chain encoding.
    function _specLeaf(bytes32 d, bytes32 p, bytes32 r, uint8 v, uint64 e)
        internal
        pure
        returns (bytes32)
    {
        bytes32 tag = keccak256("VANTAGE_THREAT_LEAF_V1");
        return keccak256(bytes.concat(keccak256(abi.encode(tag, d, p, r, v, e))));
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return uint256(a) < uint256(b)
            ? keccak256(abi.encodePacked(a, b))
            : keccak256(abi.encodePacked(b, a));
    }

    function _commit(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("zktls-presentation", i));
    }

    function _signSorted(uint256[] memory pks, bytes32 digest)
        internal
        pure
        returns (bytes[] memory sigs)
    {
        uint256 len = pks.length;
        address[] memory addrs = new address[](len);
        uint256[] memory sortedPks = new uint256[](len);
        for (uint256 i = 0; i < len; ++i) {
            sortedPks[i] = pks[i];
            addrs[i] = vm.addr(pks[i]);
        }
        for (uint256 i = 0; i < len; ++i) {
            for (uint256 j = i + 1; j < len; ++j) {
                if (uint160(addrs[j]) < uint160(addrs[i])) {
                    (addrs[i], addrs[j]) = (addrs[j], addrs[i]);
                    (sortedPks[i], sortedPks[j]) = (sortedPks[j], sortedPks[i]);
                }
            }
        }
        sigs = new bytes[](len);
        for (uint256 i = 0; i < len; ++i) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(sortedPks[i], digest);
            sigs[i] = abi.encodePacked(r, s, v);
        }
    }

    function _pks2() internal pure returns (uint256[] memory pks) {
        pks = new uint256[](2);
        pks[0] = VAL_PK_1;
        pks[1] = VAL_PK_2;
    }
}

contract VantageThreatRegistryRootsTest is RootsHelpers {
    VantageThreatRegistry private registry;

    address private owner = address(this);
    address private publisher;
    address private stranger = address(0xBAD);
    address private guardianAddr = address(0x6A2D);

    uint64 private constant EPOCH = 42;

    bytes32[4] private leaves;
    bytes32 private n01;
    bytes32 private n23;
    bytes32 private root;

    event RootPublished(
        uint64 indexed epoch,
        bytes32 indexed root,
        address indexed publisher,
        uint32 leafCount,
        uint16 signers
    );
    event RootRevoked(uint64 indexed epoch, bytes32 indexed root, address indexed revokedBy);
    event ValidatorAdded(address indexed validator);
    event ValidatorRemoved(address indexed validator);
    event Paused(address indexed account);
    event Unpaused(address indexed account);
    event GuardianUpdated(address indexed previousGuardian, address indexed newGuardian);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    function setUp() public {
        registry = new VantageThreatRegistry();
        publisher = vm.addr(VAL_PK_1);
        registry.setAttester(publisher, true);
        registry.setAttester(vm.addr(VAL_PK_2), true);
        registry.setAttester(vm.addr(VAL_PK_3), true);

        leaves[0] = registry.computeThreatLeaf(
            DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, EPOCH
        );
        leaves[1] = registry.computeThreatLeaf(
            DOMAIN_B, _commit(1), REGION_APAC_ID, VERDICT_MALICIOUS, EPOCH
        );
        leaves[2] = registry.computeThreatLeaf(DOMAIN_C, _commit(2), REGION_EU_DE, 2, EPOCH);
        leaves[3] = registry.computeThreatLeaf(DOMAIN_D, _commit(3), REGION_EU_DE, 1, EPOCH);
        n01 = _pair(leaves[0], leaves[1]);
        n23 = _pair(leaves[2], leaves[3]);
        root = _pair(n01, n23);
    }

    function _proof(uint256 i) private view returns (bytes32[] memory p) {
        p = new bytes32[](2);
        p[0] = leaves[i ^ 1];
        p[1] = i < 2 ? n23 : n01;
    }

    function _publish() private {
        vm.prank(publisher);
        registry.publishRoot(EPOCH, root, 4);
    }

    function _publishDigest(uint64 epoch, bytes32 r, uint32 leafCount)
        private
        view
        returns (bytes32)
    {
        // prevEpoch is the registry's latestEpoch at the moment the signatures land.
        bytes32 structHash = keccak256(
            abi.encode(
                registry.PUBLISH_ROOT_TYPEHASH(), epoch, r, leafCount, registry.latestEpoch()
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
    }

    function _revokeRootDigest(uint64 epoch, bytes32 r) private view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(registry.REVOKE_ROOT_TYPEHASH(), epoch, r));
        return keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
    }

    // ------------------------------------------------------------------ publication

    function testPublishRootStoresRecordAndEmitsEvent() public {
        vm.warp(1_765_000_000);
        vm.expectEmit(true, true, true, true);
        emit RootPublished(EPOCH, root, publisher, 4, 1);
        _publish();

        assertEq(registry.latestEpoch(), EPOCH);
        assertEq(registry.rootEpoch(root), EPOCH);

        (uint64 latest, VantageThreatRegistry.EpochRoot memory rec) = registry.latestRoot();
        assertEq(latest, EPOCH);
        assertEq(rec.root, root);
        assertEq(rec.leafCount, 4);
        assertEq(rec.publishedAt, 1_765_000_000);
        assertEq(rec.signers, 1);
        assertFalse(rec.revoked);
        assertEq(rec.publisher, publisher);

        VantageThreatRegistry.EpochRoot memory byEpoch = registry.getEpochRoot(EPOCH);
        assertEq(byEpoch.root, root);

        vm.expectRevert(VantageThreatRegistry.RootNotFound.selector);
        registry.getEpochRoot(EPOCH + 1);
    }

    function testLatestRootEmptyBeforeFirstPublication() public view {
        (uint64 latest, VantageThreatRegistry.EpochRoot memory rec) = registry.latestRoot();
        assertEq(latest, 0);
        assertEq(rec.root, bytes32(0));
        assertEq(rec.publishedAt, 0);
    }

    function testUnauthorizedPublisherRejected() public {
        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRoot(EPOCH, root, 4);

        // The owner is an admin, not a validator: it cannot publish roots either.
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRoot(EPOCH, root, 4);

        // A removed validator loses publish rights.
        registry.setAttester(publisher, false);
        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRoot(EPOCH, root, 4);
    }

    function testEpochReplayRejected() public {
        _publish();
        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.EpochAlreadyPublished.selector);
        registry.publishRoot(EPOCH, keccak256("another-root"), 4);
    }

    function testDuplicateRootRejectedAcrossEpochs() public {
        _publish();
        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.RootAlreadyPublished.selector);
        registry.publishRoot(EPOCH + 1, root, 4);
    }

    function testNonMonotonicAndZeroEpochRejected() public {
        _publish();
        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.EpochNotMonotonic.selector);
        registry.publishRoot(EPOCH - 1, keccak256("older"), 1);

        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.InvalidEpoch.selector);
        registry.publishRoot(0, keccak256("zero"), 1);
    }

    function testEpochGapBound() public {
        _publish();
        uint64 gap = registry.MAX_EPOCH_GAP();

        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.EpochGapTooLarge.selector);
        registry.publishRoot(EPOCH + gap + 1, keccak256("too-far"), 1);

        vm.prank(publisher);
        registry.publishRoot(EPOCH + gap, keccak256("just-right"), 1);
        assertEq(registry.latestEpoch(), EPOCH + gap);
    }

    function testZeroRootAndZeroLeafCountRejected() public {
        vm.startPrank(publisher);
        vm.expectRevert(VantageThreatRegistry.ZeroHash.selector);
        registry.publishRoot(EPOCH, bytes32(0), 4);

        vm.expectRevert(VantageThreatRegistry.InvalidLeafCount.selector);
        registry.publishRoot(EPOCH, root, 0);
        vm.stopPrank();
    }

    // ------------------------------------------------------------------ verification

    function testVerifyThreatValidInclusionForEveryLeaf() public {
        _publish();
        assertTrue(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, _proof(0)
            )
        );
        assertTrue(
            registry.verifyThreat(
                EPOCH, DOMAIN_B, _commit(1), REGION_APAC_ID, VERDICT_MALICIOUS, _proof(1)
            )
        );
        assertTrue(registry.verifyThreat(EPOCH, DOMAIN_C, _commit(2), REGION_EU_DE, 2, _proof(2)));
        assertTrue(registry.verifyThreat(EPOCH, DOMAIN_D, _commit(3), REGION_EU_DE, 1, _proof(3)));
    }

    function testVerifyThreatRejectsTamperedFields() public {
        _publish();
        bytes32[] memory p = _proof(0);
        // Each single-field change must break inclusion.
        assertFalse(
            registry.verifyThreat(EPOCH, DOMAIN_B, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, p)
        );
        assertFalse(
            registry.verifyThreat(EPOCH, DOMAIN_A, _commit(9), REGION_APAC_ID, VERDICT_MALICIOUS, p)
        );
        assertFalse(
            registry.verifyThreat(EPOCH, DOMAIN_A, _commit(0), REGION_EU_DE, VERDICT_MALICIOUS, p)
        );
        assertFalse(registry.verifyThreat(EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, 1, p));

        // A leaf built for epoch 42 does not verify under another epoch's root.
        vm.prank(publisher);
        registry.publishRoot(EPOCH + 1, keccak256("next-root"), 1);
        assertFalse(
            registry.verifyThreat(
                EPOCH + 1, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, p
            )
        );
    }

    function testVerifyThreatRejectsBadProofs() public {
        _publish();
        bytes32[] memory p = _proof(0);

        // Wrong sibling.
        bytes32[] memory wrong = new bytes32[](2);
        wrong[0] = leaves[2];
        wrong[1] = n23;
        assertFalse(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, wrong
            )
        );

        // Truncated proof.
        bytes32[] memory short_ = new bytes32[](1);
        short_[0] = p[0];
        assertFalse(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, short_
            )
        );

        // Extended proof.
        bytes32[] memory long_ = new bytes32[](3);
        long_[0] = p[0];
        long_[1] = p[1];
        long_[2] = keccak256("extra");
        assertFalse(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, long_
            )
        );

        // Over-long proof returns false instead of reverting.
        bytes32[] memory huge = new bytes32[](registry.MAX_MERKLE_PROOF_DEPTH() + 1);
        assertFalse(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, huge
            )
        );

        // Unknown epoch returns false.
        assertFalse(
            registry.verifyThreat(
                EPOCH + 7, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, p
            )
        );
    }

    function testSecondPreimageInternalNodeRejected() public {
        _publish();

        // Attack 1: present the two children of internal node n01 as leaf fields with the proof
        // that would prove n01 itself. The double-hashed, tagged leaf can never equal n01.
        bytes32[] memory upper = new bytes32[](1);
        upper[0] = n23;
        assertFalse(
            registry.verifyThreat(
                EPOCH, leaves[0], leaves[1], REGION_APAC_ID, VERDICT_MALICIOUS, upper
            )
        );
        assertFalse(
            registry.verifyThreat(
                EPOCH, leaves[1], leaves[0], REGION_APAC_ID, VERDICT_MALICIOUS, upper
            )
        );
        assertTrue(
            registry.computeThreatLeaf(
                    leaves[0], leaves[1], REGION_APAC_ID, VERDICT_MALICIOUS, EPOCH
                ) != n01
        );

        // Attack 2: an empty proof can only prove the root itself; no field set hashes to it.
        bytes32[] memory empty = new bytes32[](0);
        assertFalse(
            registry.verifyThreat(EPOCH, n01, n23, REGION_APAC_ID, VERDICT_MALICIOUS, empty)
        );

        // Attack 3: the single-hash leaf (no outer hash) is not accepted as the leaf.
        bytes32 tag = registry.THREAT_LEAF_TAG();
        bytes32 single = keccak256(
            abi.encode(tag, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, EPOCH)
        );
        assertTrue(single != leaves[0]);
        assertEq(keccak256(bytes.concat(single)), leaves[0]);
    }

    function testComputeThreatLeafMatchesSpecAndKnownVector() public view {
        bytes32 d = keccak256("claim-airdrop.example");
        bytes32 p = keccak256("zktls-presentation-1");
        bytes32 leaf = registry.computeThreatLeaf(d, p, REGION_APAC_ID, VERDICT_MALICIOUS, 42);
        assertEq(leaf, _specLeaf(d, p, REGION_APAC_ID, VERDICT_MALICIOUS, 42));
        // Known-answer vector computed independently with `cast keccak` / `cast abi-encode`.
        assertEq(
            registry.THREAT_LEAF_TAG(),
            0x5c83aa19834ed60c88765cf5b788a01b9a8b86257eb4508a5475d436fbb35b75
        );
        assertEq(leaf, 0xf0f7b409452bb860dc35ca80ca8b2be627bdb56fffb912f71694f31078c0de24);
        assertEq(
            registry.PUBLISH_ROOT_TYPEHASH(),
            0x446ea3a51388e63c75e6376bc5203878a4c227654ae0a23880d780016bdbc1b1
        );
        assertEq(
            registry.REVOKE_ROOT_TYPEHASH(),
            0xd467c5396666b5fceb29a004b2865f9550aa43df53a673ba772239f761d3eda1
        );
    }

    // ------------------------------------------------------------------ pause

    function testPauseBlocksPublicationButNotReads() public {
        _publish();
        vm.prank(publisher);
        registry.anchorReport(DOMAIN_A, keccak256("evidence"), 9_000, "APAC-ID");

        vm.expectEmit(true, false, false, true);
        emit Paused(owner);
        registry.pause();
        assertTrue(registry.paused());

        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.EnforcedPause.selector);
        registry.publishRoot(EPOCH + 1, keccak256("paused-root"), 1);

        bytes[] memory noSigs = new bytes[](0);
        vm.expectRevert(VantageThreatRegistry.EnforcedPause.selector);
        registry.publishRootQuorum(EPOCH + 1, keccak256("paused-root"), 1, noSigs);

        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.EnforcedPause.selector);
        registry.anchorReport(DOMAIN_B, keccak256("evidence-2"), 9_000, "APAC-ID");

        VantageThreatRegistry.QuorumAnchorParams memory params;
        vm.expectRevert(VantageThreatRegistry.EnforcedPause.selector);
        registry.anchorQuorumReport(params, noSigs);

        // Reads keep working while paused.
        assertTrue(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, _proof(0)
            )
        );
        (uint64 latest,) = registry.latestRoot();
        assertEq(latest, EPOCH);
        assertEq(registry.getEpochRoot(EPOCH).root, root);
        (bool flagged,,,) = registry.isDomainFlagged(DOMAIN_A);
        assertTrue(flagged);

        // Emergency revocation still works while paused.
        registry.revokeRoot(EPOCH);
        assertFalse(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, _proof(0)
            )
        );

        vm.expectEmit(true, false, false, true);
        emit Unpaused(owner);
        registry.unpause();

        vm.prank(publisher);
        registry.publishRoot(EPOCH + 1, keccak256("after-unpause"), 1);
        assertEq(registry.latestEpoch(), EPOCH + 1);
    }

    function testPauseAccessControlAndGuardian() public {
        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.pause();

        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.setGuardian(stranger);

        vm.expectEmit(true, true, false, true);
        emit GuardianUpdated(address(0), guardianAddr);
        registry.setGuardian(guardianAddr);
        assertEq(registry.guardian(), guardianAddr);

        vm.prank(guardianAddr);
        registry.pause();
        assertTrue(registry.paused());

        vm.expectRevert(VantageThreatRegistry.EnforcedPause.selector);
        registry.pause();

        // Only the owner can resume.
        vm.prank(guardianAddr);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.unpause();

        registry.unpause();
        assertFalse(registry.paused());

        vm.expectRevert(VantageThreatRegistry.ExpectedPause.selector);
        registry.unpause();

        // Clearing the guardian removes its pause right.
        registry.setGuardian(address(0));
        vm.prank(guardianAddr);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.pause();
    }

    // ------------------------------------------------------------------ roles

    function testOwnershipTwoStepGovernsRootAdmin() public {
        _publish();
        address newOwner = address(0xBEEF);

        vm.expectEmit(true, true, false, true);
        emit OwnershipTransferStarted(owner, newOwner);
        registry.transferOwnership(newOwner);

        // Nominee has no power before accepting.
        vm.prank(newOwner);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.revokeRoot(EPOCH);

        vm.expectEmit(true, true, false, true);
        emit OwnershipTransferred(owner, newOwner);
        vm.prank(newOwner);
        registry.acceptOwnership();

        // Old owner lost root admin and pause rights.
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.revokeRoot(EPOCH);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.pause();

        vm.expectEmit(true, true, true, true);
        emit RootRevoked(EPOCH, root, newOwner);
        vm.prank(newOwner);
        registry.revokeRoot(EPOCH);
    }

    function testValidatorAddRemoveEventsAndRights() public {
        address v = address(0xD00D);
        assertFalse(registry.isValidator(v));

        vm.expectEmit(true, false, false, true);
        emit ValidatorAdded(v);
        registry.setAttester(v, true);
        assertTrue(registry.isValidator(v));
        assertEq(registry.attesterCount(), 4);

        vm.prank(v);
        registry.publishRoot(EPOCH, root, 4);

        vm.expectEmit(true, false, false, true);
        emit ValidatorRemoved(v);
        registry.setAttester(v, false);
        assertFalse(registry.isValidator(v));
        assertEq(registry.attesterCount(), 3);

        vm.prank(v);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRoot(EPOCH + 1, keccak256("r2"), 1);
    }

    // ------------------------------------------------------------------ quorum

    function testQuorumPublishRootByRelayer() public {
        bytes[] memory sigs = _signSorted(_pks2(), _publishDigest(EPOCH, root, 4));

        vm.expectEmit(true, true, true, true);
        emit RootPublished(EPOCH, root, stranger, 4, 2);
        vm.prank(stranger);
        registry.publishRootQuorum(EPOCH, root, 4, sigs);

        VantageThreatRegistry.EpochRoot memory rec = registry.getEpochRoot(EPOCH);
        assertEq(rec.signers, 2);
        assertEq(rec.publisher, stranger);
        assertTrue(registry.verifyThreat(EPOCH, DOMAIN_C, _commit(2), REGION_EU_DE, 2, _proof(2)));

        // Replaying the same signatures fails on the epoch check.
        vm.expectRevert(VantageThreatRegistry.EpochAlreadyPublished.selector);
        registry.publishRootQuorum(EPOCH, root, 4, sigs);
    }

    function testQuorumPublishRejectsBadSignatures() public {
        bytes32 digest = _publishDigest(EPOCH, root, 4);
        bytes[] memory sigs = _signSorted(_pks2(), digest);

        // Fewer than two signatures.
        bytes[] memory one = new bytes[](1);
        one[0] = sigs[0];
        vm.expectRevert(VantageThreatRegistry.InsufficientSignatures.selector);
        registry.publishRootQuorum(EPOCH, root, 4, one);

        // Duplicate signer.
        bytes[] memory dup = new bytes[](2);
        dup[0] = sigs[0];
        dup[1] = sigs[0];
        vm.expectRevert(VantageThreatRegistry.DuplicateOrUnsortedSigner.selector);
        registry.publishRootQuorum(EPOCH, root, 4, dup);

        // Non-validator signer.
        uint256[] memory bad = new uint256[](2);
        bad[0] = VAL_PK_1;
        bad[1] = 0x999;
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRootQuorum(EPOCH, root, 4, _signSorted(bad, digest));

        // Signatures over a different leafCount do not authorize this payload.
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRootQuorum(EPOCH, root, 5, sigs);

        // Signatures over epoch 42 cannot publish epoch 43.
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.publishRootQuorum(EPOCH + 1, root, 4, sigs);
    }

    function testStrictQuorumDisablesSinglePublisherAndOwnerRevoke() public {
        registry.enableQuorumGovernance(2);

        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.publishRoot(EPOCH, root, 4);

        registry.publishRootQuorum(
            EPOCH, root, 4, _signSorted(_pks2(), _publishDigest(EPOCH, root, 4))
        );

        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.revokeRoot(EPOCH);

        bytes[] memory revokeSigs = _signSorted(_pks2(), _revokeRootDigest(EPOCH, root));
        vm.expectEmit(true, true, true, true);
        emit RootRevoked(EPOCH, root, stranger);
        vm.prank(stranger);
        registry.revokeRootQuorum(EPOCH, revokeSigs);
        assertTrue(registry.getEpochRoot(EPOCH).revoked);

        vm.expectRevert(VantageThreatRegistry.RootAlreadyRevoked.selector);
        registry.revokeRootQuorum(EPOCH, revokeSigs);

        vm.expectRevert(VantageThreatRegistry.RootNotFound.selector);
        registry.revokeRootQuorum(EPOCH + 1, revokeSigs);
    }

    function testRevokeRootInvalidatesProofsAndBlocksRepublish() public {
        _publish();

        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.revokeRoot(EPOCH);

        vm.expectRevert(VantageThreatRegistry.RootNotFound.selector);
        registry.revokeRoot(EPOCH + 1);

        vm.expectEmit(true, true, true, true);
        emit RootRevoked(EPOCH, root, owner);
        registry.revokeRoot(EPOCH);
        assertFalse(
            registry.verifyThreat(
                EPOCH, DOMAIN_A, _commit(0), REGION_APAC_ID, VERDICT_MALICIOUS, _proof(0)
            )
        );

        vm.expectRevert(VantageThreatRegistry.RootAlreadyRevoked.selector);
        registry.revokeRoot(EPOCH);

        // A revoked root can never be re-published under a later epoch.
        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.RootAlreadyPublished.selector);
        registry.publishRoot(EPOCH + 1, root, 4);
    }

    // ------------------------------------------------------------------ audit regressions

    function testAuditFixEnableQuorumGovernanceBlockedAfterAttesterLock() public {
        registry.enableQuorumGovernance(2);
        registry.lockAttesterGovernance();
        // Before the fix the owner could unilaterally re-set the threshold here.
        vm.expectRevert(VantageThreatRegistry.QuorumLocked.selector);
        registry.enableQuorumGovernance(3);
        assertEq(registry.quorumThreshold(), 2);
    }

    function testAuditFixRelayingAttesterCannotSelfRevokeQuorumReport() public {
        VantageThreatRegistry.QuorumAnchorParams memory params =
            VantageThreatRegistry.QuorumAnchorParams({
                domainHash: DOMAIN_A,
                evidenceHash: keccak256("quorum-evidence"),
                minerBundleRoot: keccak256("bundle-root"),
                cloakingDeltaBps: 9_100,
                subtensorNetuid: 682,
                subtensorBlock: 8_616_300,
                targetRegion: "APAC-ID",
                evidenceUri: "ipfs://bafy-quorum"
            });
        bytes32 structHash = keccak256(
            abi.encode(
                registry.QUORUM_ANCHOR_TYPEHASH(),
                params.domainHash,
                params.evidenceHash,
                params.minerBundleRoot,
                params.cloakingDeltaBps,
                params.subtensorNetuid,
                params.subtensorBlock,
                keccak256(bytes(params.targetRegion)),
                keccak256(bytes(params.evidenceUri)),
                uint32(1)
            )
        );
        bytes32 digest =
            keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));

        // Validator 1 relays a 2-of-3 quorum report and becomes report.attester.
        vm.prank(publisher);
        bytes32 reportId = registry.anchorQuorumReport(params, _signSorted(_pks2(), digest));
        assertEq(registry.getReport(reportId).attester, publisher);

        // A single key must not be able to undo a quorum decision.
        vm.prank(publisher);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.revokeReport(reportId);

        // The owner path is unchanged.
        registry.revokeReport(reportId);
        assertTrue(registry.getReport(reportId).revoked);
    }

    function testAuditFixCannotDropValidatorsBelowThresholdInNonStrictMode() public {
        registry.setQuorumConfig(3, false);
        vm.expectRevert(VantageThreatRegistry.InvalidThreshold.selector);
        registry.setAttester(vm.addr(VAL_PK_3), false);
        assertEq(registry.attesterCount(), 3);
    }

    // ------------------------------------------------------------------ fuzz

    function testFuzz_verifyThreatRoundTrip(
        bytes32[4] memory domains,
        bytes32[4] memory commitments,
        bytes32 region,
        uint8 verdict,
        uint64 epoch,
        uint8 index
    ) public {
        vm.assume(epoch != 0 && verdict != type(uint8).max);
        bytes32[4] memory l;
        for (uint256 i = 0; i < 4; ++i) {
            l[i] = registry.computeThreatLeaf(domains[i], commitments[i], region, verdict, epoch);
        }
        bytes32 a = _pair(l[0], l[1]);
        bytes32 b = _pair(l[2], l[3]);
        bytes32 r = _pair(a, b);
        // Real epochs are large: anchor them with a genesis epoch so the first root stays within
        // MAX_EPOCH_GAP of it.
        if (epoch > registry.MAX_EPOCH_GAP()) registry.setGenesisEpoch(epoch - 1);
        vm.prank(publisher);
        registry.publishRoot(epoch, r, 4);

        uint256 i_ = index % 4;
        bytes32[] memory p = new bytes32[](2);
        p[0] = l[i_ ^ 1];
        p[1] = i_ < 2 ? b : a;
        assertTrue(registry.verifyThreat(epoch, domains[i_], commitments[i_], region, verdict, p));
        if (l[i_] != l[i_ ^ 1]) {
            assertFalse(
                registry.verifyThreat(epoch, domains[i_], commitments[i_], region, verdict + 1, p)
            );
        }
    }

    function testFuzz_randomProofNeverVerifies(bytes32 d, bytes32 c, bytes32 s0, bytes32 s1)
        public
    {
        _publish();
        bytes32[] memory p = new bytes32[](2);
        p[0] = s0;
        p[1] = s1;
        bytes32 leaf = registry.computeThreatLeaf(d, c, REGION_APAC_ID, VERDICT_MALICIOUS, EPOCH);
        vm.assume(_pair(_pair(leaf, s0), s1) != root);
        assertFalse(registry.verifyThreat(EPOCH, d, c, REGION_APAC_ID, VERDICT_MALICIOUS, p));
    }

    function testFuzz_epochMonotonicity(uint64 first, uint64 second) public {
        vm.assume(first != 0);
        uint64 gap = registry.MAX_EPOCH_GAP();
        if (first > gap) {
            // Without a genesis epoch the first root is bounded too.
            vm.prank(publisher);
            vm.expectRevert(VantageThreatRegistry.EpochGapTooLarge.selector);
            registry.publishRoot(first, keccak256("first"), 1);
            registry.setGenesisEpoch(first - 1);
        }
        vm.prank(publisher);
        registry.publishRoot(first, keccak256("first"), 1);

        vm.prank(publisher);
        if (second == 0) {
            vm.expectRevert(VantageThreatRegistry.InvalidEpoch.selector);
        } else if (second == first) {
            vm.expectRevert(VantageThreatRegistry.EpochAlreadyPublished.selector);
        } else if (second < first) {
            vm.expectRevert(VantageThreatRegistry.EpochNotMonotonic.selector);
        } else if (second - first > gap) {
            vm.expectRevert(VantageThreatRegistry.EpochGapTooLarge.selector);
        }
        registry.publishRoot(second, keccak256("second"), 1);

        bool accepted = second > first && second - first <= gap;
        assertEq(registry.latestEpoch(), accepted ? second : first);
    }
}

/// @dev Invariant handler: random publications (valid and invalid) plus pause toggling.
contract RootsInvariantHandler {
    VantageThreatRegistry public immutable registry;

    uint64 public ghostLatest;
    bytes32 public ghostLatestRoot;
    uint256 public accepted;
    bool public mismatch;
    uint256 private _nonce;

    constructor(VantageThreatRegistry _registry) {
        registry = _registry;
    }

    function publish(uint256 seed, bool reuseRoot) external {
        uint64 epoch;
        if (seed % 50 == 0) {
            epoch = ghostLatest + registry.MAX_EPOCH_GAP() + 1;
        } else {
            int256 delta = int256(seed % 8) - 2;
            int256 candidate = int256(uint256(ghostLatest)) + delta;
            epoch = candidate < 0 ? 0 : uint64(uint256(candidate));
        }
        bytes32 root_ = reuseRoot && ghostLatestRoot != bytes32(0)
            ? ghostLatestRoot
            : keccak256(abi.encode("root", ++_nonce));

        bool expectOk = !registry.paused() && epoch != 0 && epoch > ghostLatest
            && epoch - ghostLatest <= registry.MAX_EPOCH_GAP() && registry.rootEpoch(root_) == 0;

        try registry.publishRoot(epoch, root_, 1) {
            if (!expectOk) mismatch = true;
            ghostLatest = epoch;
            ghostLatestRoot = root_;
            accepted += 1;
        } catch {
            if (expectOk) mismatch = true;
        }
    }

    function togglePause() external {
        if (registry.paused()) registry.unpause();
        else registry.pause();
    }
}

contract VantageThreatRegistryRootsInvariantTest is TestBase {
    VantageThreatRegistry private registry;
    RootsInvariantHandler private handler;
    address[] private _targets;

    function setUp() public {
        registry = new VantageThreatRegistry();
        handler = new RootsInvariantHandler(registry);
        registry.setAttester(address(handler), true);
        registry.transferOwnership(address(handler));
        vm.prank(address(handler));
        registry.acceptOwnership();
        _targets.push(address(handler));
    }

    function targetContracts() external view returns (address[] memory) {
        return _targets;
    }

    /// @notice latestEpoch only moves forward, exactly when a publication was legitimately accepted.
    function invariant_epochStrictlyMonotonicAndModelConsistent() public view {
        assertFalse(handler.mismatch());
        assertEq(registry.latestEpoch(), handler.ghostLatest());
    }

    /// @notice The latest root record and the root-to-epoch index always agree.
    function invariant_latestRootIndexed() public view {
        (uint64 epoch, VantageThreatRegistry.EpochRoot memory rec) = registry.latestRoot();
        if (epoch == 0) {
            assertEq(rec.root, bytes32(0));
        } else {
            assertEq(rec.root, handler.ghostLatestRoot());
            assertEq(registry.rootEpoch(rec.root), epoch);
            assertEq(registry.getEpochRoot(epoch).root, rec.root);
        }
    }
}
