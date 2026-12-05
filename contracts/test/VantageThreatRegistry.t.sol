// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {VantageThreatRegistry} from "../src/VantageThreatRegistry.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function expectRevert(bytes4 revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData) external;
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
        (bool flagged, bytes32 latestId, uint16 bps, uint40 ts) = registry.isDomainFlagged(DOMAIN_HASH);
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

        (bool flagged, bytes32 latestId, uint16 bps, uint40 ts) = registry.isDomainFlagged(DOMAIN_HASH);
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
}
