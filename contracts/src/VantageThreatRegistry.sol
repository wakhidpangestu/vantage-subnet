// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title VantageThreatRegistry
/// @notice Minimal on-chain Threat Attestation Registry for anchoring verified
///         geo-cloaked drainer evidence hashes produced by the Vantage Bittensor subnet.
/// @dev Subtensor remains the source of truth for miner/validator consensus, Yuma weights,
///      and TAO/alpha emissions. This contract provides an optional EVM audit trail for B2B
///      consumers (wallets, RPCs, blocklists) to verify attested evidence hashes.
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

    /// @notice Contract owner authorized to manage attesters and transfer ownership.
    address public owner;

    /// @notice Addresses authorized to anchor threat reports.
    mapping(address => bool) public attesters;

    mapping(bytes32 => ThreatReport) private _reports;

    /// @notice Emitted when contract ownership is transferred.
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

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

    /// @notice Transfers contract ownership to a new non-zero address.
    /// @param newOwner Address of the new owner.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        address previousOwner = owner;
        owner = newOwner;
        emit OwnershipTransferred(previousOwner, newOwner);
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
    /// @param targetRegion Target region code (e.g., "APAC-ID").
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

        reportId = keccak256(abi.encode(domainHash, evidenceHash, targetRegion));
        if (_reports[reportId].timestamp != 0) revert ReportAlreadyExists();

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

        emit ReportAnchored(reportId, domainHash, evidenceHash, cloakingDeltaBps, targetRegion, msg.sender, ts);
    }

    /// @notice Marks an existing report as revoked.
    /// @dev Callable only by the contract owner or the original active attester.
    /// @param reportId Deterministic identifier of the report to revoke.
    function revokeReport(bytes32 reportId) external {
        ThreatReport storage report = _reports[reportId];
        if (report.timestamp == 0) revert ReportNotFound();
        if (msg.sender != owner && !(attesters[msg.sender] && msg.sender == report.attester)) {
            revert Unauthorized();
        }
        if (report.revoked) revert AlreadyRevoked();

        report.revoked = true;
        emit ReportRevoked(reportId, msg.sender);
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
