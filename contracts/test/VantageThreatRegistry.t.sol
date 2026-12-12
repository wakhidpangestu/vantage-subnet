// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {VantageThreatRegistry} from "../src/VantageThreatRegistry.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function expectRevert(bytes4 revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData)
        external;
    function assume(bool condition) external;
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest)
        external
        pure
        returns (uint8 v, bytes32 r, bytes32 s);
}

abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function assertTrue(bool condition) internal pure {
        require(condition, "assertTrue failed");
    }

    function assertFalse(bool condition) internal pure {
        require(!condition, "assertFalse failed");
    }

    function assertEq(uint256 a, uint256 b) internal pure {
        require(a == b, "assertEq(uint256) failed");
    }

    function assertEq(address a, address b) internal pure {
        require(a == b, "assertEq(address) failed");
    }

    function assertEq(bytes32 a, bytes32 b) internal pure {
        require(a == b, "assertEq(bytes32) failed");
    }

    function assertEq(string memory a, string memory b) internal pure {
        require(keccak256(bytes(a)) == keccak256(bytes(b)), "assertEq(string) failed");
    }
}

contract VantageThreatRegistryTest is TestBase {
    VantageThreatRegistry private registry;

    address private owner = address(this);
    address private attester = address(0xA11CE);
    address private stranger = address(0xBAD);

    bytes32 private constant DOMAIN_HASH = keccak256("claim-airdrop.example");
    bytes32 private constant EVIDENCE_HASH = keccak256("ipfs://bafy-evidence-bundle");
    bytes32 private constant EVIDENCE_HASH_2 = keccak256("ipfs://bafy-evidence-bundle-2");
    bytes32 private constant EVIDENCE_HASH_3 = keccak256("ipfs://bafy-evidence-bundle-3");
    string private constant TARGET_REGION = "APAC-ID";

    // Mirrors of contract events so vm.expectEmit can match them without qualified emits.
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);

    function setUp() public {
        registry = new VantageThreatRegistry();
        registry.setAttester(attester, true);
    }

    function testAnchorReport() public {
        vm.warp(1_735_000_000);
        bytes32 expectedId = keccak256(abi.encode(DOMAIN_HASH, EVIDENCE_HASH, TARGET_REGION));

        vm.prank(attester);
        bytes32 reportId = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 8_500, TARGET_REGION);

        assertEq(reportId, expectedId);

        VantageThreatRegistry.ThreatReport memory report = registry.getReport(reportId);
        assertEq(report.domainHash, DOMAIN_HASH);
        assertEq(report.evidenceHash, EVIDENCE_HASH);
        assertEq(report.cloakingDeltaBps, 8_500);
        assertEq(report.timestamp, 1_735_000_000);
        assertEq(report.attester, attester);
        assertFalse(report.revoked);
        assertEq(report.targetRegion, TARGET_REGION);
    }

    function testRevertWhenUnauthorizedAnchor() public {
        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 5_000, TARGET_REGION);
    }

    function testRevertWhenZeroHash() public {
        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.ZeroHash.selector);
        registry.anchorReport(bytes32(0), EVIDENCE_HASH, 5_000, TARGET_REGION);

        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.ZeroHash.selector);
        registry.anchorReport(DOMAIN_HASH, bytes32(0), 5_000, TARGET_REGION);
    }

    function testRevertWhenDuplicateReport() public {
        vm.startPrank(attester);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 7_200, TARGET_REGION);

        vm.expectRevert(VantageThreatRegistry.ReportAlreadyExists.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 7_200, TARGET_REGION);
        vm.stopPrank();
    }

    function testRevertWhenInvalidDeltaBps() public {
        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.InvalidDeltaBps.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 10_001, TARGET_REGION);
    }

    function testRevertWhenEmptyRegion() public {
        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.EmptyRegion.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 5_000, "");
    }

    function testRegionLengthBound() public {
        assertEq(registry.MAX_REGION_BYTES(), 24);

        // Exactly 24 bytes is accepted.
        vm.prank(attester);
        bytes32 reportId =
            registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 5_000, "ABCDEFGHIJKLMNOPQRSTUVWX");
        assertEq(registry.getReport(reportId).targetRegion, "ABCDEFGHIJKLMNOPQRSTUVWX");

        // 25 bytes is rejected.
        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.RegionTooLong.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH_2, 5_000, "ABCDEFGHIJKLMNOPQRSTUVWXY");
    }

    function testRevokeReportByAttesterAndOwnerGuards() public {
        vm.prank(attester);
        bytes32 reportId = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 9_100, TARGET_REGION);

        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.revokeReport(reportId);

        vm.prank(attester);
        registry.revokeReport(reportId);

        VantageThreatRegistry.ThreatReport memory report = registry.getReport(reportId);
        assertTrue(report.revoked);

        vm.expectRevert(VantageThreatRegistry.AlreadyRevoked.selector);
        registry.revokeReport(reportId);
    }

    function testRevokeReportByOwnerAfterAttesterRemoved() public {
        vm.prank(attester);
        bytes32 reportId = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 6_000, TARGET_REGION);

        registry.setAttester(attester, false);

        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.revokeReport(reportId);

        registry.revokeReport(reportId);
        assertTrue(registry.getReport(reportId).revoked);
    }

    function testRevertWhenGetOrRevokeMissingReport() public {
        bytes32 missingId = keccak256("missing");

        vm.expectRevert(VantageThreatRegistry.ReportNotFound.selector);
        registry.getReport(missingId);

        vm.expectRevert(VantageThreatRegistry.ReportNotFound.selector);
        registry.revokeReport(missingId);
    }

    function testRoleManagementAndZeroAddressGuards() public {
        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.setAttester(stranger, true);

        vm.expectRevert(VantageThreatRegistry.ZeroAddress.selector);
        registry.setAttester(address(0), true);

        vm.expectRevert(VantageThreatRegistry.ZeroAddress.selector);
        registry.transferOwnership(address(0));

        address newOwner = address(0xBEEF);
        registry.transferOwnership(newOwner);
        // Step one only nominates: the current owner keeps control until acceptance.
        assertEq(registry.owner(), owner);
        assertEq(registry.pendingOwner(), newOwner);

        registry.setAttester(stranger, true);
        assertTrue(registry.attesters(stranger));

        vm.prank(newOwner);
        registry.acceptOwnership();
        assertEq(registry.owner(), newOwner);

        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.setAttester(stranger, false);

        vm.prank(newOwner);
        registry.setAttester(stranger, false);
        assertFalse(registry.attesters(stranger));
    }

    function testTwoStepOwnershipTransferEventsAndGuards() public {
        address newOwner = address(0xBEEF);

        vm.expectEmit(true, true, false, true);
        emit OwnershipTransferStarted(owner, newOwner);
        registry.transferOwnership(newOwner);
        assertEq(registry.pendingOwner(), newOwner);

        // Only the pending owner may accept.
        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.acceptOwnership();

        // A non-owner cannot nominate.
        vm.prank(stranger);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.transferOwnership(stranger);

        vm.expectEmit(true, true, false, true);
        emit OwnershipTransferred(owner, newOwner);
        vm.prank(newOwner);
        registry.acceptOwnership();

        assertEq(registry.owner(), newOwner);
        assertEq(registry.pendingOwner(), address(0));

        // The old owner lost control and the nomination slot is cleared.
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.transferOwnership(owner);

        vm.prank(newOwner);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.acceptOwnership();
    }

    function testOwnerCanReplacePendingNominee() public {
        address first = address(0xBEEF);
        address second = address(0xCAFE);

        registry.transferOwnership(first);
        registry.transferOwnership(second);
        assertEq(registry.pendingOwner(), second);

        vm.prank(first);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.acceptOwnership();

        vm.prank(second);
        registry.acceptOwnership();
        assertEq(registry.owner(), second);
    }

    function testDomainIndexDefaultsToNotFlagged() public view {
        (bool flagged, bytes32 latestId, uint16 bps, uint40 ts) =
            registry.isDomainFlagged(DOMAIN_HASH);
        assertFalse(flagged);
        assertEq(latestId, bytes32(0));
        assertEq(bps, 0);
        assertEq(ts, 0);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), bytes32(0));
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 0);
    }

    function testDomainIndexTracksAnchorAndRevoke() public {
        vm.warp(1_735_000_000);
        vm.prank(attester);
        bytes32 firstId = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 8_500, "APAC-ID");

        (bool flagged, bytes32 latestId, uint16 bps, uint40 ts) =
            registry.isDomainFlagged(DOMAIN_HASH);
        assertTrue(flagged);
        assertEq(latestId, firstId);
        assertEq(bps, 8_500);
        assertEq(ts, 1_735_000_000);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), firstId);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 1);

        vm.warp(1_735_000_100);
        vm.prank(attester);
        bytes32 secondId = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH_2, 9_000, "LATAM-BR");

        (flagged, latestId, bps, ts) = registry.isDomainFlagged(DOMAIN_HASH);
        assertTrue(flagged);
        assertEq(latestId, secondId);
        assertEq(bps, 9_000);
        assertEq(ts, 1_735_000_100);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 2);

        // Revoking the newest report falls back to the previous active one.
        vm.prank(attester);
        registry.revokeReport(secondId);
        (flagged, latestId, bps, ts) = registry.isDomainFlagged(DOMAIN_HASH);
        assertTrue(flagged);
        assertEq(latestId, firstId);
        assertEq(bps, 8_500);
        assertEq(ts, 1_735_000_000);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 1);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), firstId);

        // Revoking the last active report clears the flag and the index head.
        vm.prank(attester);
        registry.revokeReport(firstId);
        (flagged, latestId, bps, ts) = registry.isDomainFlagged(DOMAIN_HASH);
        assertFalse(flagged);
        assertEq(latestId, bytes32(0));
        assertEq(bps, 0);
        assertEq(ts, 0);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 0);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), bytes32(0));
    }

    function testDomainIndexSkipsRevokedReportsAndKeepsHeadWhenOlderRevoked() public {
        vm.startPrank(attester);
        bytes32 idA = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 7_000, "APAC-ID");
        bytes32 idB = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH_2, 7_500, "APAC-SG");
        bytes32 idC = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH_3, 8_000, "EU-DE");

        // Revoking a non-head report must not move the head.
        registry.revokeReport(idB);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), idC);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 2);

        // Revoking the head must skip the already revoked middle report.
        registry.revokeReport(idC);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), idA);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 1);
        vm.stopPrank();

        (bool flagged, bytes32 latestId, uint16 bps,) = registry.isDomainFlagged(DOMAIN_HASH);
        assertTrue(flagged);
        assertEq(latestId, idA);
        assertEq(bps, 7_000);
    }

    function testDomainIndexIsolatedPerDomain() public {
        bytes32 otherDomain = keccak256("docs.example.org");

        vm.prank(attester);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 8_500, TARGET_REGION);

        (bool flaggedOther,,,) = registry.isDomainFlagged(otherDomain);
        assertFalse(flaggedOther);
        assertEq(registry.activeDomainReportCount(otherDomain), 0);
    }

    function testReanchorAfterFullRevokeFlagsDomainAgain() public {
        vm.startPrank(attester);
        bytes32 idA = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 7_000, "APAC-ID");
        registry.revokeReport(idA);
        bytes32 idB = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH_2, 9_500, "APAC-ID");
        vm.stopPrank();

        (bool flagged, bytes32 latestId, uint16 bps,) = registry.isDomainFlagged(DOMAIN_HASH);
        assertTrue(flagged);
        assertEq(latestId, idB);
        assertEq(bps, 9_500);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 1);
    }

    function testRevertWhenWhitespaceOnlyRegion() public {
        vm.startPrank(attester);
        vm.expectRevert(VantageThreatRegistry.EmptyRegion.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 5_000, "   ");

        vm.expectRevert(VantageThreatRegistry.EmptyRegion.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 5_000, "\t\n\r ");

        vm.expectRevert(VantageThreatRegistry.EmptyRegion.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 5_000, hex"c2a0");
        vm.stopPrank();
    }

    function testBatchRevokeReportsAndOwnerGuard() public {
        vm.startPrank(attester);
        bytes32 idA = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 7_000, "APAC-ID");
        bytes32 idB = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH_2, 8_000, "APAC-SG");
        bytes32 idC = registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH_3, 9_000, "EU-DE");
        vm.stopPrank();

        bytes32[] memory batch = new bytes32[](2);
        batch[0] = idC;
        batch[1] = idA;

        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.batchRevokeReports(batch);

        registry.batchRevokeReports(batch);

        assertTrue(registry.getReport(idA).revoked);
        assertFalse(registry.getReport(idB).revoked);
        assertTrue(registry.getReport(idC).revoked);
        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 1);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), idB);
    }

    function testFuzz_reanchorSameReportAfterRevoke(
        bytes32 domainHash,
        bytes32 evidenceHash,
        uint16 bps1,
        uint16 bps2,
        uint40 ts1,
        uint40 ts2
    ) public {
        vm.assume(domainHash != bytes32(0) && evidenceHash != bytes32(0));
        uint16 boundedBps1 = uint16(uint256(bps1) % (registry.MAX_DELTA_BPS() + 1));
        uint16 boundedBps2 = uint16(uint256(bps2) % (registry.MAX_DELTA_BPS() + 1));
        uint256 t1 = (uint256(ts1) % 2_000_000_000) + 1;
        uint256 t2 = t1 + (uint256(ts2) % 1_000_000) + 1;

        vm.warp(t1);
        vm.prank(attester);
        bytes32 reportId =
            registry.anchorReport(domainHash, evidenceHash, boundedBps1, TARGET_REGION);

        vm.prank(attester);
        registry.revokeReport(reportId);
        assertEq(registry.activeDomainReportCount(domainHash), 0);
        assertEq(registry.latestReportByDomain(domainHash), bytes32(0));

        vm.warp(t2);
        vm.prank(attester);
        bytes32 reanchoredId =
            registry.anchorReport(domainHash, evidenceHash, boundedBps2, TARGET_REGION);
        assertEq(reanchoredId, reportId);

        VantageThreatRegistry.ThreatReport memory report = registry.getReport(reportId);
        assertFalse(report.revoked);
        assertEq(report.cloakingDeltaBps, boundedBps2);
        assertEq(report.timestamp, uint40(t2));
        assertEq(registry.activeDomainReportCount(domainHash), 1);
        assertEq(registry.latestReportByDomain(domainHash), reportId);
    }

    function testFuzz_batchRevokeCleansCompromisedAttesterReports(uint8 countSeed) public {
        uint256 count = (uint256(countSeed) % 12) + 1;
        bytes32[] memory ids = new bytes32[](count);

        vm.startPrank(attester);
        for (uint256 i = 0; i < count; ++i) {
            bytes32 ev = keccak256(abi.encode("compromised", i, countSeed));
            ids[i] = registry.anchorReport(DOMAIN_HASH, ev, uint16(5_000 + i), TARGET_REGION);
        }
        vm.stopPrank();

        registry.setAttester(attester, false);
        registry.batchRevokeReports(ids);

        assertEq(registry.activeDomainReportCount(DOMAIN_HASH), 0);
        assertEq(registry.latestReportByDomain(DOMAIN_HASH), bytes32(0));
        (bool flagged,,,) = registry.isDomainFlagged(DOMAIN_HASH);
        assertFalse(flagged);
    }

    function testFuzz_anchorAndRevokeBounds(
        bytes32 domainHash,
        bytes32 evidenceHash,
        uint16 bps,
        bytes8 regionSeed
    ) public {
        vm.assume(domainHash != bytes32(0) && evidenceHash != bytes32(0));
        uint16 validBps = uint16(uint256(bps) % (registry.MAX_DELTA_BPS() + 1));

        // Build a guaranteed non-whitespace ASCII tag in [1..16] bytes.
        bytes memory tag = new bytes(8);
        for (uint256 i = 0; i < 8; ++i) {
            tag[i] = bytes1(uint8(0x41 + (uint8(regionSeed[i]) % 26)));
        }

        vm.prank(attester);
        bytes32 reportId = registry.anchorReport(domainHash, evidenceHash, validBps, string(tag));
        assertEq(registry.activeDomainReportCount(domainHash), 1);

        vm.prank(attester);
        registry.revokeReport(reportId);
        assertEq(registry.activeDomainReportCount(domainHash), 0);
        assertTrue(registry.getReport(reportId).revoked);
    }

    uint256 private constant VAL_PK_1 = 0x101;
    uint256 private constant VAL_PK_2 = 0x202;
    uint256 private constant VAL_PK_3 = 0x303;
    uint256 private constant SECP256K1N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function _setupValidators() private returns (address v1, address v2, address v3) {
        v1 = vm.addr(VAL_PK_1);
        v2 = vm.addr(VAL_PK_2);
        v3 = vm.addr(VAL_PK_3);
        registry.setAttester(v1, true);
        registry.setAttester(v2, true);
        registry.setAttester(v3, true);
    }

    function _hashLeaf(bytes32 leaf) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), leaf));
    }

    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return uint256(a) <= uint256(b)
            ? keccak256(abi.encodePacked(bytes1(0x01), a, b))
            : keccak256(abi.encodePacked(bytes1(0x01), b, a));
    }

    function _setAttesterDigest(address attesterAddr, bool allowed, uint64 nonce)
        private
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(registry.QUORUM_SET_ATTESTER_TYPEHASH(), attesterAddr, allowed, nonce)
        );
        return keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
    }

    function _setQuorumConfigDigest(uint16 threshold, bool strictOnly, uint64 nonce)
        private
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(registry.QUORUM_CONFIG_TYPEHASH(), threshold, strictOnly, nonce)
        );
        return keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
    }

    function _anchorDigest(uint32 revision, VantageThreatRegistry.QuorumAnchorParams memory params)
        private
        view
        returns (bytes32)
    {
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
                revision
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
    }

    function _revokeDigest(bytes32 reportId, uint32 revision, uint64 nonce)
        private
        view
        returns (bytes32)
    {
        bytes32 structHash =
            keccak256(abi.encode(registry.QUORUM_REVOKE_TYPEHASH(), reportId, revision, nonce));
        return keccak256(abi.encodePacked("\x19\x01", registry.domainSeparator(), structHash));
    }

    function _signSorted(uint256[] memory pks, bytes32 digest)
        private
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

    function testQuorumAnchorReportVerifiesMultipleValidatorsAndMerkleInclusion() public {
        _setupValidators();
        vm.warp(1_735_100_000);

        bytes32 leaf0 = keccak256(abi.encode("miner-0", uint16(1), "APAC-ID", uint16(8_500)));
        bytes32 leaf1 = keccak256(abi.encode("miner-1", uint16(2), "APAC-ID", uint16(8_700)));
        bytes32 leaf2 = keccak256(abi.encode("miner-2", uint16(3), "APAC-ID", uint16(8_900)));
        bytes32 node22 = _hashPair(_hashLeaf(leaf2), _hashLeaf(leaf2));
        bytes32 root = _hashPair(_hashPair(_hashLeaf(leaf0), _hashLeaf(leaf1)), node22);

        VantageThreatRegistry.QuorumAnchorParams memory params =
            VantageThreatRegistry.QuorumAnchorParams({
                domainHash: DOMAIN_HASH,
                evidenceHash: EVIDENCE_HASH,
                minerBundleRoot: root,
                cloakingDeltaBps: 8_700,
                subtensorNetuid: 42,
                subtensorBlock: 4_123_456,
                targetRegion: TARGET_REGION,
                evidenceUri: "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
            });

        bytes32 reportId;
        {
            uint256[] memory pks = new uint256[](3);
            pks[0] = VAL_PK_1;
            pks[1] = VAL_PK_2;
            pks[2] = VAL_PK_3;
            bytes[] memory sigs = _signSorted(pks, _anchorDigest(1, params));

            vm.prank(stranger);
            reportId = registry.anchorQuorumReport(params, sigs);
        }

        assertEq(reportId, keccak256(abi.encode(DOMAIN_HASH, EVIDENCE_HASH, TARGET_REGION)));
        {
            (bool flagged, bytes32 latestId, uint16 bps, uint40 ts) =
                registry.isDomainFlagged(DOMAIN_HASH);
            assertTrue(flagged);
            assertEq(latestId, reportId);
            assertEq(bps, 8_700);
            assertEq(ts, 1_735_100_000);
        }

        {
            VantageThreatRegistry.ReportProvenance memory prov =
                registry.getReportProvenance(reportId);
            assertEq(prov.minerBundleRoot, root);
            assertEq(prov.subtensorBlock, 4_123_456);
            assertEq(prov.subtensorNetuid, 42);
            assertEq(prov.quorumSigners, 3);
            assertEq(prov.revision, 1);
            assertEq(prov.evidenceUri, params.evidenceUri);
        }

        bytes32[] memory proofForLeaf0 = new bytes32[](2);
        proofForLeaf0[0] = _hashLeaf(leaf1);
        proofForLeaf0[1] = node22;
        assertTrue(registry.verifyMinerInclusion(reportId, leaf0, proofForLeaf0));

        // Tampered leaf or proof fails verification.
        assertFalse(registry.verifyMinerInclusion(reportId, keccak256("tampered"), proofForLeaf0));
        bytes32[] memory badProof = new bytes32[](2);
        badProof[0] = _hashLeaf(leaf2);
        badProof[1] = node22;
        assertFalse(registry.verifyMinerInclusion(reportId, leaf0, badProof));

        // Proof verification returns false after revocation.
        registry.revokeReport(reportId);
        assertFalse(registry.verifyMinerInclusion(reportId, leaf0, proofForLeaf0));
    }

    function testQuorumAnchorRejectsDuplicateUnsortedLowQuorumNonAttesterHighS() public {
        _setupValidators();
        VantageThreatRegistry.QuorumAnchorParams memory params =
            VantageThreatRegistry.QuorumAnchorParams({
                domainHash: DOMAIN_HASH,
                evidenceHash: EVIDENCE_HASH,
                minerBundleRoot: keccak256("merkle-root"),
                cloakingDeltaBps: 8_000,
                subtensorNetuid: 1,
                subtensorBlock: 100,
                targetRegion: TARGET_REGION,
                evidenceUri: "ipfs://bafy-evidence"
            });
        bytes32 digest = _anchorDigest(1, params);

        bytes[] memory oneSig;
        {
            uint256[] memory onePk = new uint256[](1);
            onePk[0] = VAL_PK_1;
            oneSig = _signSorted(onePk, digest);
        }

        // 1) Insufficient signatures (< 2).
        vm.expectRevert(VantageThreatRegistry.InsufficientSignatures.selector);
        registry.anchorQuorumReport(params, oneSig);

        // 2) Duplicate signer.
        {
            bytes[] memory dupSigs = new bytes[](2);
            dupSigs[0] = oneSig[0];
            dupSigs[1] = oneSig[0];
            vm.expectRevert(VantageThreatRegistry.DuplicateOrUnsortedSigner.selector);
            registry.anchorQuorumReport(params, dupSigs);
        }

        bytes[] memory sortedSigs;
        {
            uint256[] memory twoPks = new uint256[](2);
            twoPks[0] = VAL_PK_1;
            twoPks[1] = VAL_PK_2;
            sortedSigs = _signSorted(twoPks, digest);
        }

        // 3) Unsorted signers (descending address order).
        {
            bytes[] memory reversedSigs = new bytes[](2);
            reversedSigs[0] = sortedSigs[1];
            reversedSigs[1] = sortedSigs[0];
            vm.expectRevert(VantageThreatRegistry.DuplicateOrUnsortedSigner.selector);
            registry.anchorQuorumReport(params, reversedSigs);
        }

        // 4) Non-attester signer.
        {
            uint256[] memory badPks = new uint256[](2);
            badPks[0] = VAL_PK_1;
            badPks[1] = 0x999;
            bytes[] memory badAttesterSigs = _signSorted(badPks, digest);
            vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
            registry.anchorQuorumReport(params, badAttesterSigs);
        }

        // 5) High-s malleated signature.
        {
            (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(VAL_PK_1, digest);
            bytes32 highS = bytes32(SECP256K1N - uint256(s1));
            uint8 flippedV = v1 == 27 ? 28 : 27;
            bytes[] memory malleatedSigs = new bytes[](2);
            malleatedSigs[0] = abi.encodePacked(r1, highS, flippedV);
            malleatedSigs[1] = sortedSigs[1];
            vm.expectRevert(VantageThreatRegistry.InvalidSignatureS.selector);
            registry.anchorQuorumReport(params, malleatedSigs);
        }

        // 6) Input bounds checks: zero minerBundleRoot, empty URI, zero subtensorBlock.
        params.minerBundleRoot = bytes32(0);
        vm.expectRevert(VantageThreatRegistry.ZeroHash.selector);
        registry.anchorQuorumReport(params, sortedSigs);
        params.minerBundleRoot = keccak256("merkle-root");

        params.evidenceUri = "";
        vm.expectRevert(VantageThreatRegistry.EmptyEvidenceUri.selector);
        registry.anchorQuorumReport(params, sortedSigs);
        params.evidenceUri = "ipfs://bafy-evidence";

        params.subtensorBlock = 0;
        vm.expectRevert(VantageThreatRegistry.InvalidSubtensorBlock.selector);
        registry.anchorQuorumReport(params, sortedSigs);
    }

    function testStrictQuorumAndQuorumRevokeGovernanceAndReplayProtection() public {
        (address v1,, address v3) = _setupValidators();
        assertEq(registry.attesterCount(), 4);

        registry.enableQuorumGovernance(2);
        assertTrue(registry.strictQuorumOnly());
        assertTrue(registry.quorumRevokeOnly());
        assertEq(registry.quorumThreshold(), 2);

        // Cannot weaken quorum once governance is locked.
        vm.expectRevert(VantageThreatRegistry.QuorumLocked.selector);
        registry.setQuorumConfig(1, false);

        vm.expectRevert(VantageThreatRegistry.QuorumLocked.selector);
        registry.setQuorumConfig(2, false);

        // Single-attester anchorReport is blocked.
        vm.prank(attester);
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.anchorReport(DOMAIN_HASH, EVIDENCE_HASH, 8_000, TARGET_REGION);

        // Removing attesters cannot drop attesterCount below quorumThreshold.
        registry.setAttester(v3, false);
        registry.setAttester(attester, false);
        assertEq(registry.attesterCount(), 2);
        vm.expectRevert(VantageThreatRegistry.InvalidThreshold.selector);
        registry.setAttester(v1, false);

        VantageThreatRegistry.QuorumAnchorParams memory params =
            VantageThreatRegistry.QuorumAnchorParams({
                domainHash: DOMAIN_HASH,
                evidenceHash: EVIDENCE_HASH,
                minerBundleRoot: keccak256("root-rev-1"),
                cloakingDeltaBps: 8_400,
                subtensorNetuid: 42,
                subtensorBlock: 500,
                targetRegion: TARGET_REGION,
                evidenceUri: "ipfs://bafy-rev-1"
            });
        uint256[] memory pks = new uint256[](2);
        pks[0] = VAL_PK_1;
        pks[1] = VAL_PK_2;

        bytes[] memory anchorSigs1 = _signSorted(pks, _anchorDigest(1, params));
        bytes32 reportId = registry.anchorQuorumReport(params, anchorSigs1);

        // Unilateral revokeReport and batchRevokeReports are blocked.
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.revokeReport(reportId);

        bytes32[] memory batch = new bytes32[](1);
        batch[0] = reportId;
        vm.expectRevert(VantageThreatRegistry.QuorumRequired.selector);
        registry.batchRevokeReports(batch);

        // Quorum revoke succeeds for revision 1, nonce 0.
        bytes[] memory revokeSigs1 = _signSorted(pks, _revokeDigest(reportId, 1, 0));
        vm.warp(1_735_200_000);
        registry.revokeQuorumReport(reportId, revokeSigs1);

        assertTrue(registry.getReport(reportId).revoked);
        assertEq(registry.revokeNonces(reportId), 1);

        // Re-anchor as revision 2.
        params.minerBundleRoot = keccak256("root-rev-2");
        params.subtensorBlock = 600;
        bytes[] memory anchorSigs2 = _signSorted(pks, _anchorDigest(2, params));
        vm.warp(1_735_200_100);
        registry.anchorQuorumReport(params, anchorSigs2);
        assertFalse(registry.getReport(reportId).revoked);

        // Replaying old revoke signatures from (rev 1, nonce 0) fails on (rev 2, nonce 1).
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.revokeQuorumReport(reportId, revokeSigs1);

        // Fresh signatures for (rev 2, nonce 1) succeed.
        bytes[] memory revokeSigs2 = _signSorted(pks, _revokeDigest(reportId, 2, 1));
        registry.revokeQuorumReport(reportId, revokeSigs2);
        assertTrue(registry.getReport(reportId).revoked);
        assertEq(registry.revokeNonces(reportId), 2);
    }

    function testImmutableRevisionHistoryPreservedAcrossRevokeAndReanchor() public {
        _setupValidators();

        bytes32 leafA = keccak256("rev-1-leaf");
        bytes32 leafB = keccak256("rev-2-leaf");
        bytes32 root1 = _hashLeaf(leafA);
        bytes32 root2 = _hashLeaf(leafB);
        VantageThreatRegistry.QuorumAnchorParams memory params1 =
            VantageThreatRegistry.QuorumAnchorParams({
                domainHash: DOMAIN_HASH,
                evidenceHash: EVIDENCE_HASH,
                minerBundleRoot: root1,
                cloakingDeltaBps: 7_500,
                subtensorNetuid: 42,
                subtensorBlock: 100,
                targetRegion: TARGET_REGION,
                evidenceUri: "ipfs://bafy-hist-1"
            });

        uint256[] memory pks2 = new uint256[](2);
        pks2[0] = VAL_PK_1;
        pks2[1] = VAL_PK_2;

        vm.warp(1_735_000_000);
        bytes32 reportId =
            registry.anchorQuorumReport(params1, _signSorted(pks2, _anchorDigest(1, params1)));

        vm.warp(1_735_000_100);
        registry.revokeQuorumReport(reportId, _signSorted(pks2, _revokeDigest(reportId, 1, 0)));

        VantageThreatRegistry.QuorumAnchorParams memory params2 =
            VantageThreatRegistry.QuorumAnchorParams({
                domainHash: DOMAIN_HASH,
                evidenceHash: EVIDENCE_HASH,
                minerBundleRoot: root2,
                cloakingDeltaBps: 9_200,
                subtensorNetuid: 42,
                subtensorBlock: 200,
                targetRegion: TARGET_REGION,
                evidenceUri: "ipfs://bafy-hist-2"
            });
        uint256[] memory pks3 = new uint256[](3);
        pks3[0] = VAL_PK_1;
        pks3[1] = VAL_PK_2;
        pks3[2] = VAL_PK_3;

        vm.warp(1_735_000_200);
        registry.anchorQuorumReport(params2, _signSorted(pks3, _anchorDigest(2, params2)));

        assertEq(registry.reportRevisionCount(reportId), 2);

        VantageThreatRegistry.ReportRevision memory rev1 = registry.getReportRevision(reportId, 1);
        assertEq(rev1.revision, 1);
        assertEq(rev1.cloakingDeltaBps, 7_500);
        assertEq(rev1.quorumSigners, 2);
        assertEq(rev1.subtensorBlock, 100);
        assertEq(rev1.anchoredAt, 1_735_000_000);
        assertEq(rev1.revokedAt, 1_735_000_100);
        assertEq(rev1.minerBundleRoot, root1);
        assertEq(rev1.evidenceUri, "ipfs://bafy-hist-1");

        VantageThreatRegistry.ReportRevision memory rev2 = registry.getReportRevision(reportId, 2);
        assertEq(rev2.revision, 2);
        assertEq(rev2.cloakingDeltaBps, 9_200);
        assertEq(rev2.quorumSigners, 3);
        assertEq(rev2.subtensorBlock, 200);
        assertEq(rev2.anchoredAt, 1_735_000_200);
        assertEq(rev2.revokedAt, 0);
        assertEq(rev2.minerBundleRoot, root2);
        assertEq(rev2.evidenceUri, "ipfs://bafy-hist-2");

        vm.expectRevert(VantageThreatRegistry.RevisionNotFound.selector);
        registry.getReportRevision(reportId, 0);

        vm.expectRevert(VantageThreatRegistry.RevisionNotFound.selector);
        registry.getReportRevision(reportId, 3);

        bytes32[] memory emptyProof = new bytes32[](0);
        assertTrue(registry.verifyMinerInclusion(reportId, leafB, emptyProof));
        assertFalse(registry.verifyMinerInclusion(reportId, leafA, emptyProof));
        assertFalse(registry.verifyMinerInclusion(reportId, root2, emptyProof));
    }

    function testVerifyMinerInclusionRejectsRootAsLeafAndInternalNode() public {
        _setupValidators();
        vm.warp(1_735_100_000);

        bytes32 leaf0 = keccak256("leaf-0");
        bytes32 leaf1 = keccak256("leaf-1");
        bytes32 node0 = _hashLeaf(leaf0);
        bytes32 node1 = _hashLeaf(leaf1);
        bytes32 root = _hashPair(node0, node1);

        VantageThreatRegistry.QuorumAnchorParams memory params =
            VantageThreatRegistry.QuorumAnchorParams({
                domainHash: DOMAIN_HASH,
                evidenceHash: EVIDENCE_HASH,
                minerBundleRoot: root,
                cloakingDeltaBps: 8_500,
                subtensorNetuid: 42,
                subtensorBlock: 101,
                targetRegion: TARGET_REGION,
                evidenceUri: "ipfs://bafy-domain-sep"
            });
        uint256[] memory pks = new uint256[](2);
        pks[0] = VAL_PK_1;
        pks[1] = VAL_PK_2;
        bytes32 reportId =
            registry.anchorQuorumReport(params, _signSorted(pks, _anchorDigest(1, params)));

        // Valid leaf + sibling proof succeeds.
        bytes32[] memory validProof = new bytes32[](1);
        validProof[0] = node1;
        assertTrue(registry.verifyMinerInclusion(reportId, leaf0, validProof));

        // Passing root itself as leafHash with empty proof MUST return false (RFC 6962 0x00 prefix).
        bytes32[] memory emptyProof = new bytes32[](0);
        assertFalse(registry.verifyMinerInclusion(reportId, root, emptyProof));

        // Passing internal node (node0) as leafHash MUST return false.
        assertFalse(registry.verifyMinerInclusion(reportId, node0, validProof));

        // Second-preimage: raw concatenated internal bytes (0x01 || min || max) passed as leafHash MUST fail.
        bytes memory preimage = uint256(node0) <= uint256(node1)
            ? abi.encodePacked(bytes1(0x01), node0, node1)
            : abi.encodePacked(bytes1(0x01), node1, node0);
        assertFalse(registry.verifyMinerInclusion(reportId, keccak256(preimage), emptyProof));
    }

    function testAttesterGovernanceLockAndQuorumSetAttester() public {
        _setupValidators();
        registry.enableQuorumGovernance(2);

        address v4 = address(0xD00D);
        // Before locking attester governance, owner can still call setAttester.
        registry.setAttester(v4, true);
        assertTrue(registry.attesters(v4));

        // Lock attester governance irreversibly.
        registry.lockAttesterGovernance();
        assertTrue(registry.attesterGovernanceLocked());

        vm.expectRevert(VantageThreatRegistry.AttesterGovernanceIsLocked.selector);
        registry.setAttester(address(0xBEEF), true);

        // Every owner governance call bumped the nonce; the quorum signs the current one.
        uint64 n = registry.governanceNonce();
        address v5 = address(0xCAFE);
        uint256[] memory pks = new uint256[](2);
        pks[0] = VAL_PK_1;
        pks[1] = VAL_PK_2;
        bytes32 addDigest = _setAttesterDigest(v5, true, n);
        bytes[] memory addSigs = _signSorted(pks, addDigest);
        registry.quorumSetAttester(v5, true, n, addSigs);
        assertTrue(registry.attesters(v5));
        assertEq(registry.governanceNonce(), n + 1);

        // Replaying the old nonce fails.
        vm.expectRevert(VantageThreatRegistry.InvalidGovernanceNonce.selector);
        registry.quorumSetAttester(v5, false, n, addSigs);

        // Quorum can revoke v4 at the next nonce.
        bytes32 remDigest = _setAttesterDigest(v4, false, n + 1);
        registry.quorumSetAttester(v4, false, n + 1, _signSorted(pks, remDigest));
        assertFalse(registry.attesters(v4));
        assertEq(registry.governanceNonce(), n + 2);
    }

    function testOwnerSetQuorumConfigRevertsAfterLockAndQuorumSetQuorumConfigSucceeds() public {
        _setupValidators();
        registry.enableQuorumGovernance(2);
        registry.lockAttesterGovernance();

        // Owner unilateral setQuorumConfig is blocked once attester governance is locked (prevents liveness DoS).
        vm.expectRevert(VantageThreatRegistry.QuorumLocked.selector);
        registry.setQuorumConfig(3, true);

        // Quorum can raise threshold from 2 to 3 at the current nonce.
        uint64 n = registry.governanceNonce();
        uint256[] memory pks2 = new uint256[](2);
        pks2[0] = VAL_PK_1;
        pks2[1] = VAL_PK_2;
        bytes[] memory raiseSigs = _signSorted(pks2, _setQuorumConfigDigest(3, true, n));
        registry.quorumSetQuorumConfig(3, true, raiseSigs);
        assertEq(registry.quorumThreshold(), 3);
        assertTrue(registry.strictQuorumOnly());
        assertEq(registry.governanceNonce(), n + 1);

        // Replaying old 3-signer signatures for the previous nonce fails.
        uint256[] memory pks3 = new uint256[](3);
        pks3[0] = VAL_PK_1;
        pks3[1] = VAL_PK_2;
        pks3[2] = VAL_PK_3;
        bytes[] memory staleSigs = _signSorted(pks3, _setQuorumConfigDigest(3, true, n));
        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.quorumSetQuorumConfig(3, true, staleSigs);

        // Weakening quorum below strict 2-of-N still reverts QuorumLocked even with 3-of-3 quorum signatures.
        bytes[] memory weakenSigs = _signSorted(pks3, _setQuorumConfigDigest(1, false, n + 1));
        vm.expectRevert(VantageThreatRegistry.QuorumLocked.selector);
        registry.quorumSetQuorumConfig(1, false, weakenSigs);

        // Quorum of 3-of-3 can validly adjust threshold back to 2 at the next nonce.
        bytes[] memory lowerSigs = _signSorted(pks3, _setQuorumConfigDigest(2, true, n + 1));
        registry.quorumSetQuorumConfig(2, true, lowerSigs);
        assertEq(registry.quorumThreshold(), 2);
        assertEq(registry.governanceNonce(), n + 2);
    }
}

contract RegistryInvariantHandler {
    VantageThreatRegistry public immutable registry;
    address public immutable attester;

    bytes32[3] public domains;
    bytes32[] public activeIds;
    mapping(bytes32 => bool) public isActive;
    mapping(bytes32 => bytes32) public domainOf;
    mapping(bytes32 => uint256) public activeCount;
    uint256 private _nonce;

    constructor(VantageThreatRegistry _registry, address _attester) {
        registry = _registry;
        attester = _attester;
        domains[0] = keccak256("alpha.example");
        domains[1] = keccak256("beta.example");
        domains[2] = keccak256("gamma.example");
    }

    function anchor(uint8 domainIdx, uint8 evIdx, uint16 bps) external {
        bytes32 domainHash = domains[domainIdx % 3];
        bytes32 evHash = keccak256(abi.encode("ev", evIdx % 6));
        uint16 clampedBps = uint16(uint256(bps) % 10_001);
        bytes32 predictedId = keccak256(abi.encode(domainHash, evHash, "APAC-ID"));
        if (isActive[predictedId]) {
            // Re-use a fresh nonce evidence hash so fuzzer explores new nodes too.
            _nonce += 1;
            evHash = keccak256(abi.encode("ev-fresh", _nonce));
            predictedId = keccak256(abi.encode(domainHash, evHash, "APAC-ID"));
        }

        // Prank via low-level call isn't needed if handler itself is an authorized attester.
        bytes32 reportId = registry.anchorReport(domainHash, evHash, clampedBps, "APAC-ID");
        activeIds.push(reportId);
        isActive[reportId] = true;
        domainOf[reportId] = domainHash;
        activeCount[domainHash] += 1;
    }

    function revokeByIndex(uint256 idx) external {
        uint256 len = activeIds.length;
        if (len == 0) return;
        uint256 targetIdx = idx % len;
        bytes32 reportId = activeIds[targetIdx];

        registry.revokeReport(reportId);
        isActive[reportId] = false;
        activeCount[domainOf[reportId]] -= 1;

        activeIds[targetIdx] = activeIds[len - 1];
        activeIds.pop();
    }

    function batchRevokeTwo(uint256 idxA, uint256 idxB) external {
        uint256 len = activeIds.length;
        if (len < 2) return;
        uint256 a = idxA % len;
        uint256 b = idxB % len;
        if (a == b) {
            b = (a + 1) % len;
        }
        bytes32 idA = activeIds[a];
        bytes32 idB = activeIds[b];

        bytes32[] memory ids = new bytes32[](2);
        ids[0] = idA;
        ids[1] = idB;
        registry.batchRevokeReports(ids);

        isActive[idA] = false;
        isActive[idB] = false;
        activeCount[domainOf[idA]] -= 1;
        activeCount[domainOf[idB]] -= 1;

        // Remove both from activeIds.
        uint256 hi = a > b ? a : b;
        uint256 lo = a < b ? a : b;
        activeIds[hi] = activeIds[activeIds.length - 1];
        activeIds.pop();
        activeIds[lo] = activeIds[activeIds.length - 1];
        activeIds.pop();
    }
}

contract VantageThreatRegistryInvariantTest is TestBase {
    VantageThreatRegistry private registry;
    RegistryInvariantHandler private handler;
    address[] private _targets;

    function setUp() public {
        registry = new VantageThreatRegistry();
        handler = new RegistryInvariantHandler(registry, address(this));
        // Make handler both owner and attester so it can anchor, revoke, and batchRevokeReports.
        registry.setAttester(address(handler), true);
        registry.transferOwnership(address(handler));
        vm.prank(address(handler));
        registry.acceptOwnership();

        _targets.push(address(handler));
    }

    function targetContracts() external view returns (address[] memory) {
        return _targets;
    }

    function invariant_domainHeadAndCountConsistent() public view {
        for (uint256 i = 0; i < 3; ++i) {
            bytes32 domainHash = handler.domains(i);
            uint256 expectedCount = handler.activeCount(domainHash);
            uint32 actualCount = registry.activeDomainReportCount(domainHash);
            assertEq(uint256(actualCount), expectedCount);

            (bool flagged, bytes32 latestId, uint16 bps, uint40 ts) =
                registry.isDomainFlagged(domainHash);
            bytes32 storedHead = registry.latestReportByDomain(domainHash);

            if (expectedCount == 0) {
                assertFalse(flagged);
                assertEq(latestId, bytes32(0));
                assertEq(storedHead, bytes32(0));
                assertEq(bps, 0);
                assertEq(ts, 0);
            } else {
                assertTrue(flagged);
                assertTrue(latestId != bytes32(0));
                assertEq(latestId, storedHead);
                VantageThreatRegistry.ThreatReport memory headReport = registry.getReport(latestId);
                assertFalse(headReport.revoked);
                assertEq(headReport.domainHash, domainHash);
                assertEq(headReport.cloakingDeltaBps, bps);
                assertEq(headReport.timestamp, ts);
            }
        }
    }
}
