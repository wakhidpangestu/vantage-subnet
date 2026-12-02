// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {VantageThreatRegistry} from "../src/VantageThreatRegistry.sol";

contract VantageThreatRegistryTest is Test {
    VantageThreatRegistry private registry;

    address private owner = address(this);
    address private attester = address(0xA11CE);
    address private stranger = address(0xBAD);

    bytes32 private constant DOMAIN_HASH = keccak256("claim-airdrop.example");
    bytes32 private constant EVIDENCE_HASH = keccak256("ipfs://bafy-evidence-bundle");
    string private constant TARGET_REGION = "APAC-ID";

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
        assertEq(registry.owner(), newOwner);

        vm.expectRevert(VantageThreatRegistry.Unauthorized.selector);
        registry.setAttester(stranger, true);

        vm.prank(newOwner);
        registry.setAttester(stranger, true);
        assertTrue(registry.attesters(stranger));
    }
}
