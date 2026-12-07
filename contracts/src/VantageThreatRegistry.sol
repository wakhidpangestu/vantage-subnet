// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title VantageThreatRegistry
/// @notice Minimal on-chain Threat Attestation Registry for anchoring verified
///         geo-cloaked drainer evidence hashes produced by the Vantage Bittensor subnet.
/// @dev Subtensor remains the source of truth for miner/validator consensus, Yuma weights,
///      and TAO/alpha emissions. This contract provides an optional EVM audit trail for B2B
///      consumers (wallets, RPCs, blocklists) to verify attested evidence hashes. Wallets and
///      RPC providers can call {isDomainFlagged} for an O(1) pre-sign lookup by domain hash.
contract VantageThreatRegistry {
    /// @notice Thrown when the caller lacks permission for the requested action.
    error Unauthorized();

    /// @notice Thrown when a required address argument is the zero address.
    error ZeroAddress();

    /// @notice Thrown when domainHash or evidenceHash is zero.
    error ZeroHash();

    /// @notice Thrown when cloakingDeltaBps exceeds 10_000 (100.00%).
    error InvalidDeltaBps();

    /// @notice Thrown when targetRegion is an empty string.
    error EmptyRegion();

    /// @notice Thrown when targetRegion is longer than MAX_REGION_BYTES.
    error RegionTooLong();

    /// @notice Thrown when anchoring a report whose deterministic ID already exists.
    error ReportAlreadyExists();

    /// @notice Thrown when querying or revoking a report ID that does not exist.
    error ReportNotFound();

    /// @notice Thrown when revoking a report that has already been revoked.
    error AlreadyRevoked();

    /// @notice Attested geo-cloaking threat record anchored from subnet consensus.
    /// @param domainHash Keccak-256 hash of the normalized target domain or URL.
    /// @param evidenceHash Keccak-256 or SHA-256 digest of the off-chain differential probe bundle.
    /// @param cloakingDeltaBps Cloaking divergence score in basis points (0..10_000).
    /// @param timestamp Block timestamp when the report was anchored.
    /// @param attester Authorized validator/relayer address that anchored the report.
    /// @param revoked True if the report has been invalidated after anchoring.
    /// @param targetRegion Region tag probed by residential miners (e.g., "APAC-ID").
    struct ThreatReport {
        bytes32 domainHash;
        bytes32 evidenceHash;
        uint16 cloakingDeltaBps;
        uint40 timestamp;
        address attester;
        bool revoked;
        string targetRegion;
    }

    /// @notice Maximum valid cloaking delta in basis points (100.00%).
    uint16 public constant MAX_DELTA_BPS = 10_000;

    /// @notice Maximum byte length of a targetRegion tag (bounds storage and calldata cost).
    uint256 public constant MAX_REGION_BYTES = 24;

    /// @notice Contract owner authorized to manage attesters and transfer ownership.
    address public owner;

    /// @notice Address nominated by the owner that must call {acceptOwnership} to take over.
    address public pendingOwner;

    /// @notice Addresses authorized to anchor threat reports.
    mapping(address => bool) public attesters;

    /// @notice Most recent active (non-revoked) report ID per domain hash, or zero if none.
    mapping(bytes32 => bytes32) public latestReportByDomain;

    /// @notice Number of active (non-revoked) reports anchored per domain hash.
    mapping(bytes32 => uint32) public activeDomainReportCount;

    mapping(bytes32 => ThreatReport) private _reports;

    /// @dev Doubly linked list of active reports per domain, newest at head
    ///      (latestReportByDomain). `_prevReportInDomain` points toward older reports
    ///      (tail) and `_nextReportInDomain` points toward newer reports (head),
    ///      allowing O(1) unlink on revocation without unbounded traversal.
    mapping(bytes32 => bytes32) private _prevReportInDomain;
    mapping(bytes32 => bytes32) private _nextReportInDomain;

    /// @notice Emitted when contract ownership is transferred.
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    /// @notice Emitted when the owner nominates a new owner (step one of a two-step transfer).
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);

    /// @notice Emitted when an attester's authorization is granted or revoked.
    event AttesterUpdated(address indexed attester, bool allowed);

    /// @notice Emitted when a verified threat report is anchored on-chain.
    event ReportAnchored(
        bytes32 indexed reportId,
        bytes32 indexed domainHash,
        bytes32 indexed evidenceHash,
        uint16 cloakingDeltaBps,
        string targetRegion,
        address attester,
        uint40 timestamp
    );

    /// @notice Emitted when an anchored threat report is revoked.
    event ReportRevoked(bytes32 indexed reportId, address indexed revokedBy);

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    /// @notice Sets the deployer as the initial contract owner.
    constructor() {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    /// @notice Nominates a new owner. The nominee must call {acceptOwnership} to complete it.
    /// @dev Calling again replaces the pending nominee, which also lets the owner cancel a
    ///      mistaken nomination by nominating a correct address.
    /// @param newOwner Address nominated as the next owner.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    /// @notice Completes a two-step ownership transfer. Callable only by the pending owner.
    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert Unauthorized();
        address previousOwner = owner;
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnershipTransferred(previousOwner, msg.sender);
    }

    /// @notice Grants or revokes attester privileges for an address.
    /// @param attester Address to update.
    /// @param allowed True to authorize anchoring, false to revoke.
    function setAttester(address attester, bool allowed) external onlyOwner {
        if (attester == address(0)) revert ZeroAddress();
        attesters[attester] = allowed;
        emit AttesterUpdated(attester, allowed);
    }

    /// @notice Anchors a verified geo-cloaked threat report on-chain.
    /// @param domainHash Hash of the target domain or URL.
    /// @param evidenceHash Digest of the differential probe evidence bundle.
    /// @param cloakingDeltaBps Cloaking divergence in basis points (0..10_000).
    /// @param targetRegion Target region code (e.g., "APAC-ID"), at most MAX_REGION_BYTES bytes.
    /// @return reportId Deterministic report identifier: keccak256(abi.encode(domainHash, evidenceHash, targetRegion)).
    function anchorReport(
        bytes32 domainHash,
        bytes32 evidenceHash,
        uint16 cloakingDeltaBps,
        string calldata targetRegion
    ) external returns (bytes32 reportId) {
        if (!attesters[msg.sender]) revert Unauthorized();
        if (domainHash == bytes32(0) || evidenceHash == bytes32(0)) revert ZeroHash();
        if (cloakingDeltaBps > MAX_DELTA_BPS) revert InvalidDeltaBps();
        if (bytes(targetRegion).length == 0) revert EmptyRegion();
        if (bytes(targetRegion).length > MAX_REGION_BYTES) revert RegionTooLong();
        if (_isBlank(bytes(targetRegion))) revert EmptyRegion();

        reportId = keccak256(abi.encode(domainHash, evidenceHash, targetRegion));
        ThreatReport storage existing = _reports[reportId];
        if (existing.timestamp != 0 && !existing.revoked) revert ReportAlreadyExists();

        // forge-lint: disable-next-line(unsafe-typecast)
        uint40 ts = uint40(block.timestamp);
        _reports[reportId] = ThreatReport({
            domainHash: domainHash,
            evidenceHash: evidenceHash,
            cloakingDeltaBps: cloakingDeltaBps,
            timestamp: ts,
            attester: msg.sender,
            revoked: false,
            targetRegion: targetRegion
        });

        bytes32 prevHead = latestReportByDomain[domainHash];
        _prevReportInDomain[reportId] = prevHead;
        _nextReportInDomain[reportId] = bytes32(0);
        if (prevHead != bytes32(0)) {
            _nextReportInDomain[prevHead] = reportId;
        }
        latestReportByDomain[domainHash] = reportId;
        activeDomainReportCount[domainHash] += 1;

        emit ReportAnchored(reportId, domainHash, evidenceHash, cloakingDeltaBps, targetRegion, msg.sender, ts);
    }

    /// @notice Marks an existing report as revoked in O(1) time.
    /// @dev Callable only by the contract owner or the original active attester.
    /// @param reportId Deterministic identifier of the report to revoke.
    function revokeReport(bytes32 reportId) external {
        _revokeReport(reportId);
    }

    /// @notice Revokes multiple threat reports in a single owner transaction.
    /// @dev Reverts atomically via {_revokeReport} if any entry is missing or already revoked.
    /// @param reportIds List of deterministic report identifiers to revoke.
    function batchRevokeReports(bytes32[] calldata reportIds) external onlyOwner {
        uint256 len = reportIds.length;
        for (uint256 i = 0; i < len;) {
            _revokeReport(reportIds[i]);
            unchecked {
                ++i;
            }
        }
    }

    function _revokeReport(bytes32 reportId) private {
        ThreatReport storage report = _reports[reportId];
        if (report.timestamp == 0) revert ReportNotFound();
        if (msg.sender != owner && !(attesters[msg.sender] && msg.sender == report.attester)) {
            revert Unauthorized();
        }
        if (report.revoked) revert AlreadyRevoked();

        report.revoked = true;

        bytes32 domainHash = report.domainHash;
        if (activeDomainReportCount[domainHash] > 0) {
            activeDomainReportCount[domainHash] -= 1;
        }

        bytes32 prev = _prevReportInDomain[reportId];
        bytes32 next = _nextReportInDomain[reportId];
        if (latestReportByDomain[domainHash] == reportId) {
            latestReportByDomain[domainHash] = prev;
        }
        if (next != bytes32(0)) {
            _prevReportInDomain[next] = prev;
        }
        if (prev != bytes32(0)) {
            _nextReportInDomain[prev] = next;
        }
        delete _prevReportInDomain[reportId];
        delete _nextReportInDomain[reportId];

        emit ReportRevoked(reportId, msg.sender);
    }

    function _isBlank(bytes calldata raw) private pure returns (bool) {
        uint256 len = raw.length;
        for (uint256 i = 0; i < len;) {
            bytes1 b = raw[i];
            if (b == 0x20 || (b >= 0x09 && b <= 0x0d)) {
                unchecked {
                    ++i;
                }
                continue;
            }
            if (b == 0xc2 && i + 1 < len && raw[i + 1] == 0xa0) {
                unchecked {
                    i += 2;
                }
                continue;
            }
            return false;
        }
        return true;
    }

    /// @notice O(1) pre-sign lookup: is any active threat report anchored for this domain hash?
    /// @param domainHash Keccak-256 hash of the normalized domain.
    /// @return flagged True when at least one non-revoked report exists for the domain.
    /// @return latestReportId Newest active report ID, or zero when not flagged.
    /// @return cloakingDeltaBps Cloaking divergence of the newest active report, or zero.
    /// @return timestamp Anchor timestamp of the newest active report, or zero.
    function isDomainFlagged(bytes32 domainHash)
        external
        view
        returns (bool flagged, bytes32 latestReportId, uint16 cloakingDeltaBps, uint40 timestamp)
    {
        if (activeDomainReportCount[domainHash] == 0) {
            return (false, bytes32(0), 0, 0);
        }
        latestReportId = latestReportByDomain[domainHash];
        ThreatReport storage report = _reports[latestReportId];
        return (true, latestReportId, report.cloakingDeltaBps, report.timestamp);
    }

    /// @notice Fetches an anchored threat report by its deterministic ID.
    /// @param reportId Deterministic identifier of the report.
    /// @return The stored ThreatReport struct.
    function getReport(bytes32 reportId) external view returns (ThreatReport memory) {
        ThreatReport memory report = _reports[reportId];
        if (report.timestamp == 0) revert ReportNotFound();
        return report;
    }
}
