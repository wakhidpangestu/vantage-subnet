// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title VantageThreatRegistry
/// @notice On-chain Threat Attestation Registry for anchoring verified
///         geo-cloaked drainer evidence hashes produced by the Vantage Bittensor subnet.
/// @dev Subtensor remains the source of truth for miner/validator consensus, Yuma weights,
///      and TAO/alpha emissions. This contract provides an optional EVM audit trail for B2B
///      consumers (wallets, RPCs, blocklists) to verify attested evidence hashes, M-of-N
///      EIP-712 validator quorum signatures, Merkle inclusion of miner observations, and
///      immutable append-only revision history. Wallets and RPC providers can call
///      {isDomainFlagged} for an O(1) pre-sign lookup by domain hash.
///
///      v3 adds a per-epoch Merkle threat registry: validators publish one Merkle root per
///      strictly increasing epoch (single authorized validator via {publishRoot}, or M-of-N
///      EIP-712 quorum via {publishRootQuorum}). Anyone can call {verifyThreat} with the leaf
///      fields and a sorted-pair proof to check inclusion against a published root. Leaves are
///      domain-separated and double-hashed (OpenZeppelin StandardMerkleTree layout) so an
///      internal node can never be presented as a leaf (second-preimage resistance).
///      Publication (roots and reports) can be paused in an emergency; reads never pause.
contract VantageThreatRegistry {
    /// @notice Thrown when the caller lacks permission for the requested action.
    error Unauthorized();

    /// @notice Thrown when a required address argument is the zero address.
    error ZeroAddress();

    /// @notice Thrown when domainHash, evidenceHash, or minerBundleRoot is zero.
    error ZeroHash();

    /// @notice Thrown when cloakingDeltaBps exceeds 10_000 (100.00%).
    error InvalidDeltaBps();

    /// @notice Thrown when targetRegion is an empty or whitespace-only string.
    error EmptyRegion();

    /// @notice Thrown when targetRegion is longer than MAX_REGION_BYTES.
    error RegionTooLong();

    /// @notice Thrown when anchoring a report whose deterministic ID already exists and is active.
    error ReportAlreadyExists();

    /// @notice Thrown when querying or revoking a report ID that does not exist.
    error ReportNotFound();

    /// @notice Thrown when revoking a report that has already been revoked.
    error AlreadyRevoked();

    /// @notice Thrown when a quorum threshold configuration is invalid for the attester set.
    error InvalidThreshold();

    /// @notice Thrown when fewer than the required number of quorum signatures are provided.
    error InsufficientSignatures();

    /// @notice Thrown when quorum signatures contain duplicate or unsorted signer addresses.
    error DuplicateOrUnsortedSigner();

    /// @notice Thrown when a signature is not 65 bytes or batch size exceeds uint16 bounds.
    error InvalidSignatureLength();

    /// @notice Thrown when an ECDSA signature has an invalid recovery byte v.
    error InvalidSignature();

    /// @notice Thrown when an ECDSA signature uses a malleable high-s value.
    error InvalidSignatureS();

    /// @notice Thrown when single-attester anchoring or revoking is disabled under quorum governance.
    error QuorumRequired();

    /// @notice Thrown when attempting to weaken quorum settings after quorum governance is locked.
    error QuorumLocked();

    /// @notice Thrown when evidenceUri is empty or whitespace-only.
    error EmptyEvidenceUri();

    /// @notice Thrown when evidenceUri is longer than MAX_URI_BYTES.
    error EvidenceUriTooLong();

    /// @notice Thrown when subtensorBlock is zero on a quorum-anchored report.
    error InvalidSubtensorBlock();

    /// @notice Thrown when querying a report revision index that does not exist.
    error RevisionNotFound();

    /// @notice Thrown when a Merkle proof exceeds MAX_MERKLE_PROOF_DEPTH.
    error ProofTooLong();

    /// @notice Thrown when single-key owner tries to modify attesters after attester governance is locked.
    error AttesterGovernanceIsLocked();

    /// @notice Thrown when a quorum governance action supplies an unexpected nonce.
    error InvalidGovernanceNonce();

    /// @notice Thrown when a publication function is called while the registry is paused.
    error EnforcedPause();

    /// @notice Thrown when {unpause} is called while the registry is not paused.
    error ExpectedPause();

    /// @notice Thrown when publishing a root for epoch zero.
    error InvalidEpoch();

    /// @notice Thrown when publishing a root for an epoch that already has a root.
    error EpochAlreadyPublished();

    /// @notice Thrown when publishing a root for an epoch lower than {latestEpoch}.
    error EpochNotMonotonic();

    /// @notice Thrown when an epoch jumps more than MAX_EPOCH_GAP past {latestEpoch}.
    error EpochGapTooLarge();

    /// @notice Thrown when publishing a Merkle root that was already published for any epoch.
    error RootAlreadyPublished();

    /// @notice Thrown when querying or revoking an epoch that has no published root.
    error RootNotFound();

    /// @notice Thrown when revoking an epoch root that was already revoked.
    error RootAlreadyRevoked();

    /// @notice Thrown when a root is published with a zero leaf count.
    error InvalidLeafCount();

    /// @notice Thrown when the genesis epoch is set after epochs started.
    error EpochsAlreadyStarted();

    /// @notice Attested geo-cloaking threat record anchored from subnet consensus.
    /// @param domainHash Keccak-256 hash of the normalized target domain or URL.
    /// @param evidenceHash Keccak-256 or SHA-256 digest of the off-chain differential probe bundle.
    /// @param cloakingDeltaBps Cloaking divergence score in basis points (0..10_000).
    /// @param timestamp Block timestamp when the report was anchored.
    /// @param attester Authorized validator/relayer address that submitted the anchor transaction.
    /// @param revoked True if the current revision has been invalidated after anchoring.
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

    /// @notice Parameters for anchoring a report with M-of-N EIP-712 validator quorum signatures.
    struct QuorumAnchorParams {
        bytes32 domainHash;
        bytes32 evidenceHash;
        bytes32 minerBundleRoot;
        uint16 cloakingDeltaBps;
        uint16 subtensorNetuid;
        uint64 subtensorBlock;
        string targetRegion;
        string evidenceUri;
    }

    /// @notice Provenance metadata linking an anchored report to Subtensor block context and off-chain evidence.
    struct ReportProvenance {
        bytes32 minerBundleRoot;
        uint64 subtensorBlock;
        uint16 subtensorNetuid;
        uint16 quorumSigners;
        uint32 revision;
        string evidenceUri;
    }

    /// @notice Immutable append-only audit snapshot for a single anchor/revoke lifecycle revision.
    struct ReportRevision {
        uint32 revision;
        uint16 cloakingDeltaBps;
        uint16 quorumSigners;
        uint16 subtensorNetuid;
        uint64 subtensorBlock;
        uint40 anchoredAt;
        uint40 revokedAt;
        address anchoredBy;
        address revokedBy;
        bytes32 minerBundleRoot;
        string evidenceUri;
    }

    /// @notice Per-epoch Merkle root of a verified threat batch. Packs into exactly two slots.
    /// @param root Sorted-pair Merkle root over double-hashed threat leaves (see {computeThreatLeaf}).
    /// @param leafCount Number of leaves in the batch (informational, must be non-zero).
    /// @param publishedAt Block timestamp of publication.
    /// @param signers 1 for single-validator publication, otherwise the quorum signer count.
    /// @param revoked True if the root was invalidated; {verifyThreat} then returns false.
    /// @param publisher Transaction sender (the validator, or the relayer for quorum publication).
    struct EpochRoot {
        bytes32 root;
        uint32 leafCount;
        uint40 publishedAt;
        uint16 signers;
        bool revoked;
        address publisher;
    }

    /// @notice Maximum valid cloaking delta in basis points (100.00%).
    uint16 public constant MAX_DELTA_BPS = 10_000;

    /// @notice Maximum byte length of a targetRegion tag (bounds storage and calldata cost).
    uint256 public constant MAX_REGION_BYTES = 24;

    /// @notice Maximum byte length of an off-chain evidence locator URI (IPFS/Arweave/HTTPS).
    uint256 public constant MAX_URI_BYTES = 256;

    /// @notice Maximum Merkle proof depth supported by {verifyMinerInclusion}.
    uint256 public constant MAX_MERKLE_PROOF_DEPTH = 32;

    /// @dev Upper bound on ECDSA signature s-value (secp256k1n / 2) to prevent signature malleability.
    uint256 private constant SECP256K1N_HALF =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev EIP-712 domain typehash.
    bytes32 private constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );

    /// @dev EIP-712 domain name hash.
    bytes32 private constant NAME_HASH = keccak256("VantageThreatRegistry");

    /// @dev EIP-712 domain version hash.
    bytes32 private constant VERSION_HASH = keccak256("2");

    /// @notice EIP-712 struct typehash for M-of-N quorum anchoring.
    bytes32 public constant QUORUM_ANCHOR_TYPEHASH = keccak256(
        "QuorumAnchor(bytes32 domainHash,bytes32 evidenceHash,bytes32 minerBundleRoot,uint16 cloakingDeltaBps,uint16 subtensorNetuid,uint64 subtensorBlock,string targetRegion,string evidenceUri,uint32 revision)"
    );

    /// @notice EIP-712 struct typehash for M-of-N quorum revocation.
    bytes32 public constant QUORUM_REVOKE_TYPEHASH =
        keccak256("QuorumRevoke(bytes32 reportId,uint32 revision,uint64 revokeNonce)");

    /// @notice EIP-712 struct typehash for M-of-N quorum attester management.
    bytes32 public constant QUORUM_SET_ATTESTER_TYPEHASH =
        keccak256("QuorumSetAttester(address attester,bool allowed,uint64 governanceNonce)");

    /// @notice EIP-712 struct typehash for M-of-N quorum configuration updates.
    bytes32 public constant QUORUM_CONFIG_TYPEHASH =
        keccak256("QuorumSetConfig(uint16 threshold,bool strictOnly,uint64 governanceNonce)");

    /// @notice EIP-712 struct typehash for M-of-N quorum epoch root publication.
    /// @dev `prevEpoch` is bound to {latestEpoch} at landing time, so a relayer cannot land a
    ///      later signed epoch first and strand an earlier signed one.
    bytes32 public constant PUBLISH_ROOT_TYPEHASH =
        keccak256("PublishRoot(uint64 epoch,bytes32 root,uint32 leafCount,uint64 prevEpoch)");

    /// @notice EIP-712 struct typehash for M-of-N quorum epoch root revocation.
    bytes32 public constant REVOKE_ROOT_TYPEHASH =
        keccak256("RevokeRoot(uint64 epoch,bytes32 root)");

    /// @notice Domain-separation tag mixed into every threat leaf.
    bytes32 public constant THREAT_LEAF_TAG = keccak256("VANTAGE_THREAT_LEAF_V1");

    /// @notice Maximum epoch jump allowed per root publication, the first one included (measured
    ///         from the genesis epoch). 256 Subtensor tempos is about 12 days of validator
    ///         downtime, and it bounds how far one bad publication can push {latestEpoch}.
    uint64 public constant MAX_EPOCH_GAP = 256;

    /// @notice Contract owner authorized to manage attesters and transfer ownership.
    address public owner;

    /// @notice Address nominated by the owner that must call {acceptOwnership} to take over.
    address public pendingOwner;

    /// @notice Addresses authorized to anchor threat reports (and sign quorum attestations).
    mapping(address => bool) public attesters;

    /// @notice Total number of currently authorized attester addresses.
    uint32 public attesterCount;

    /// @notice Configured validator quorum threshold (defaults to 1 for backward compatibility).
    uint16 public quorumThreshold;

    /// @notice When true, single-attester {anchorReport} is disabled and quorum anchoring is required.
    bool public strictQuorumOnly;

    /// @notice When true, unilateral {revokeReport} and {batchRevokeReports} are permanently disabled.
    bool public quorumRevokeOnly;

    /// @notice When true, single-key owner {setAttester} is permanently disabled in favor of {quorumSetAttester}.
    bool public attesterGovernanceLocked;

    /// @notice Replay-protection nonce for quorum attester governance actions.
    uint64 public governanceNonce;

    /// @notice Most recent active (non-revoked) report ID per domain hash, or zero if none.
    mapping(bytes32 => bytes32) public latestReportByDomain;

    /// @notice Number of active (non-revoked) reports anchored per domain hash.
    mapping(bytes32 => uint32) public activeDomainReportCount;

    /// @notice Per-report replay protection nonce incremented on each quorum revocation.
    mapping(bytes32 => uint64) public revokeNonces;

    /// @notice Total number of immutable revisions recorded for a deterministic report ID.
    mapping(bytes32 => uint32) public reportRevisionCount;

    mapping(bytes32 => ThreatReport) private _reports;
    mapping(bytes32 => ReportProvenance) private _provenance;
    mapping(bytes32 => mapping(uint32 => ReportRevision)) private _revisions;

    /// @dev Doubly linked list of active reports per domain, newest at head
    ///      (latestReportByDomain). `_prevReportInDomain` points toward older reports
    ///      (tail) and `_nextReportInDomain` points toward newer reports (head),
    ///      allowing O(1) unlink on revocation without unbounded traversal.
    mapping(bytes32 => bytes32) private _prevReportInDomain;
    mapping(bytes32 => bytes32) private _nextReportInDomain;

    /// @notice Highest epoch with a published root (zero before the first publication).
    /// @dev Packed with {paused} and {guardian} in a single slot so publish reads one slot.
    uint64 public latestEpoch;

    /// @notice When true, root publication and report anchoring revert. Reads and revocations work.
    bool public paused;

    /// @notice Optional emergency guardian allowed to {pause} (only the owner can {unpause}).
    address public guardian;

    /// @notice True once the first root is published or a genesis epoch is set; after that the
    ///         genesis epoch can no longer change. Shares the {latestEpoch} slot.
    bool public epochsStarted;

    /// @notice Epoch of a published root, or zero if the root was never published.
    mapping(bytes32 => uint64) public rootEpoch;

    mapping(uint64 => EpochRoot) private _epochRoots;

    /// @dev {latestEpoch} before the root of each epoch was stored, so revoking the latest root
    ///      can roll {latestEpoch} back and free that epoch for a corrected root.
    mapping(uint64 => uint64) private _prevEpochOf;

    /// @notice Emitted when contract ownership is transferred.
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    /// @notice Emitted when the owner nominates a new owner (step one of a two-step transfer).
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);

    /// @notice Emitted when an attester's authorization is granted or revoked.
    event AttesterUpdated(address indexed attester, bool allowed);

    /// @notice Emitted when quorum threshold or strict quorum mode is updated.
    event QuorumConfigUpdated(uint16 threshold, bool strictQuorumOnly);

    /// @notice Emitted when unilateral revocation is permanently locked in favor of quorum revocation.
    event QuorumRevokeLocked(bool quorumRevokeOnly);

    /// @notice Emitted when single-key owner attester management is permanently locked.
    event AttesterGovernanceLocked(address indexed lockedBy);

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

    /// @notice Emitted when a quorum-verified threat report is anchored with Subtensor provenance.
    event QuorumReportAnchored(
        bytes32 indexed reportId,
        uint32 indexed revision,
        bytes32 minerBundleRoot,
        uint16 subtensorNetuid,
        uint64 subtensorBlock,
        uint16 quorumSigners,
        string evidenceUri
    );

    /// @notice Emitted for every appended immutable revision snapshot.
    event ReportRevisionAnchored(
        bytes32 indexed reportId,
        uint32 indexed revision,
        uint16 cloakingDeltaBps,
        uint16 quorumSigners,
        address indexed anchoredBy
    );

    /// @notice Emitted when an anchored threat report is revoked.
    event ReportRevoked(bytes32 indexed reportId, address indexed revokedBy);

    /// @notice Emitted when an address joins the validator (attester) set.
    event ValidatorAdded(address indexed validator);

    /// @notice Emitted when an address leaves the validator (attester) set.
    event ValidatorRemoved(address indexed validator);

    /// @notice Emitted when a per-epoch threat Merkle root is published.
    event RootPublished(
        uint64 indexed epoch,
        bytes32 indexed root,
        address indexed publisher,
        uint32 leafCount,
        uint16 signers
    );

    /// @notice Emitted when a published epoch root is revoked.
    event RootRevoked(uint64 indexed epoch, bytes32 indexed root, address indexed revokedBy);

    /// @notice Emitted when publication is paused.
    event Paused(address indexed account);

    /// @notice Emitted when publication is unpaused.
    event Unpaused(address indexed account);

    /// @notice Emitted when the emergency guardian changes.
    event GuardianUpdated(address indexed previousGuardian, address indexed newGuardian);

    /// @notice Emitted when the owner sets the genesis epoch before the first root.
    event GenesisEpochSet(uint64 indexed epoch);

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert EnforcedPause();
        _;
    }

    /// @notice Sets the deployer as the initial contract owner with default single-attester compatibility.
    constructor() {
        owner = msg.sender;
        quorumThreshold = 1;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    /// @notice Computes the fork-safe EIP-712 domain separator dynamically from block.chainid and address(this).
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)
            )
        );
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
    /// @param allowed True to authorize anchoring and quorum signing, false to revoke.
    function setAttester(address attester, bool allowed) external onlyOwner {
        if (attesterGovernanceLocked) revert AttesterGovernanceIsLocked();
        // An owner decision cancels every pending quorum governance signature set.
        ++governanceNonce;
        _setAttester(attester, allowed);
    }

    /// @notice Sets (or clears with the zero address) the emergency guardian allowed to pause.
    /// @param newGuardian Guardian address, or address(0) to remove the guardian.
    function setGuardian(address newGuardian) external onlyOwner {
        emit GuardianUpdated(guardian, newGuardian);
        guardian = newGuardian;
    }

    /// @notice Pauses root publication and report anchoring. Callable by the owner or guardian.
    function pause() external {
        if (msg.sender != owner && msg.sender != guardian) revert Unauthorized();
        if (paused) revert EnforcedPause();
        paused = true;
        emit Paused(msg.sender);
    }

    /// @notice Resumes publication. Owner only, so a compromised guardian cannot flip-flop.
    function unpause() external onlyOwner {
        if (!paused) revert ExpectedPause();
        paused = false;
        emit Unpaused(msg.sender);
    }

    /// @notice Sets the epoch that the first root is measured from (MAX_EPOCH_GAP applies to it).
    /// @dev Owner only, and only before the first root, so real Subtensor epoch numbers can be
    ///      used without letting the first publisher pick any epoch.
    /// @param epoch Last epoch before the first publication, for example the current Subtensor epoch.
    function setGenesisEpoch(uint64 epoch) external onlyOwner {
        if (epochsStarted) revert EpochsAlreadyStarted();
        if (epoch == 0) revert InvalidEpoch();
        epochsStarted = true;
        latestEpoch = epoch;
        emit GenesisEpochSet(epoch);
    }

    /// @notice Returns true when `account` is in the validator (attester) set.
    function isValidator(address account) external view returns (bool) {
        return attesters[account];
    }

    /// @notice Permanently disables single-key owner {setAttester}; requires quorum governance to be active.
    function lockAttesterGovernance() external onlyOwner {
        if (!quorumRevokeOnly || !strictQuorumOnly || quorumThreshold < 2) revert QuorumRequired();
        // N-of-N would let one silent attester block every write, including its own removal.
        if (attesterCount <= quorumThreshold) revert InvalidThreshold();
        attesterGovernanceLocked = true;
        emit AttesterGovernanceLocked(msg.sender);
    }

    /// @notice Grants or revokes attester privileges via M-of-N EIP-712 validator quorum signatures.
    function quorumSetAttester(
        address attester,
        bool allowed,
        uint64 expectedNonce,
        bytes[] calldata signatures
    ) external {
        // Quorum governance starts only after the owner calls enableQuorumGovernance; before that
        // two attesters must not be able to change the set behind the owner.
        if (!quorumRevokeOnly) revert QuorumRequired();
        if (attester == address(0)) revert ZeroAddress();
        if (expectedNonce != governanceNonce) revert InvalidGovernanceNonce();
        bytes32 structHash =
            keccak256(abi.encode(QUORUM_SET_ATTESTER_TYPEHASH, attester, allowed, expectedNonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        uint256 minRequired = quorumThreshold < 2 ? 2 : quorumThreshold;
        _verifyQuorumSignatures(digest, signatures, minRequired);
        governanceNonce = expectedNonce + 1;
        _setAttester(attester, allowed);
    }

    function _setAttester(address attester, bool allowed) private {
        if (attester == address(0)) revert ZeroAddress();
        if (attesters[attester] != allowed) {
            if (!allowed) {
                // Any configured quorum (threshold > 1) must stay reachable, in every mode.
                if (quorumThreshold > 1 && attesterCount - 1 < quorumThreshold) {
                    revert InvalidThreshold();
                }
                attesterCount -= 1;
                emit ValidatorRemoved(attester);
            } else {
                attesterCount += 1;
                emit ValidatorAdded(attester);
            }
            attesters[attester] = allowed;
        }
        emit AttesterUpdated(attester, allowed);
    }

    /// @notice Configures the validator quorum threshold and whether single-attester anchoring is disabled.
    /// @param threshold Minimum distinct attester signatures required for quorum actions.
    /// @param strictOnly When true, {anchorReport} is disabled and only {anchorQuorumReport} is permitted.
    function setQuorumConfig(uint16 threshold, bool strictOnly) external onlyOwner {
        if (attesterGovernanceLocked) revert QuorumLocked();
        ++governanceNonce;
        _setQuorumConfig(threshold, strictOnly);
    }

    /// @notice Configures the validator quorum threshold via M-of-N EIP-712 validator quorum signatures.
    /// @param threshold Minimum distinct attester signatures required for quorum actions.
    /// @param strictOnly When true, {anchorReport} is disabled and only {anchorQuorumReport} is permitted.
    /// @param signatures Array of 65-byte ECDSA signatures sorted by recovered signer address.
    function quorumSetQuorumConfig(uint16 threshold, bool strictOnly, bytes[] calldata signatures)
        external
    {
        if (!quorumRevokeOnly) revert QuorumRequired();
        uint64 currentNonce = governanceNonce;
        bytes32 structHash =
            keccak256(abi.encode(QUORUM_CONFIG_TYPEHASH, threshold, strictOnly, currentNonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        uint256 minRequired = quorumThreshold < 2 ? 2 : quorumThreshold;
        _verifyQuorumSignatures(digest, signatures, minRequired);
        governanceNonce = currentNonce + 1;
        _setQuorumConfig(threshold, strictOnly);
    }

    function _setQuorumConfig(uint16 threshold, bool strictOnly) private {
        if (threshold == 0) revert InvalidThreshold();
        if (threshold > 1 && threshold > attesterCount) revert InvalidThreshold();
        if (strictOnly && threshold < 2) revert InvalidThreshold();
        if (quorumRevokeOnly && (!strictOnly || threshold < 2)) revert QuorumLocked();

        quorumThreshold = threshold;
        strictQuorumOnly = strictOnly;
        emit QuorumConfigUpdated(threshold, strictOnly);
    }

    /// @notice One-way lock that disables unilateral anchoring and unilateral revocation permanently.
    /// @param threshold Minimum distinct validator attester signatures (>= 2 and <= attesterCount).
    function enableQuorumGovernance(uint16 threshold) external onlyOwner {
        // Once attester governance is locked, threshold changes must go through quorum.
        if (attesterGovernanceLocked) revert QuorumLocked();
        if (threshold < 2 || threshold > attesterCount) revert InvalidThreshold();
        ++governanceNonce;
        quorumThreshold = threshold;
        strictQuorumOnly = true;
        quorumRevokeOnly = true;
        emit QuorumConfigUpdated(threshold, true);
        emit QuorumRevokeLocked(true);
    }

    /// @notice Anchors a verified geo-cloaked threat report on-chain (single-attester compatibility mode).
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
    ) external whenNotPaused returns (bytes32 reportId) {
        // A configured quorum (threshold > 1) closes the single-key path, so one attester cannot
        // anchor a report ID first and move the revision that pending quorum signatures cover.
        if (strictQuorumOnly || quorumThreshold > 1) revert QuorumRequired();
        if (!attesters[msg.sender]) revert Unauthorized();
        if (domainHash == bytes32(0) || evidenceHash == bytes32(0)) revert ZeroHash();
        if (cloakingDeltaBps > MAX_DELTA_BPS) revert InvalidDeltaBps();
        if (bytes(targetRegion).length == 0) revert EmptyRegion();
        if (bytes(targetRegion).length > MAX_REGION_BYTES) revert RegionTooLong();
        if (_isBlank(bytes(targetRegion))) revert EmptyRegion();

        reportId = keccak256(abi.encode(domainHash, evidenceHash, targetRegion));
        ThreatReport storage existing = _reports[reportId];
        if (existing.timestamp != 0 && !existing.revoked) revert ReportAlreadyExists();

        uint40 ts = _writeBaseReport(
            reportId, domainHash, evidenceHash, cloakingDeltaBps, targetRegion, msg.sender
        );
        uint32 rev = ++reportRevisionCount[reportId];

        _provenance[reportId] = ReportProvenance({
            minerBundleRoot: bytes32(0),
            subtensorBlock: 0,
            subtensorNetuid: 0,
            quorumSigners: 1,
            revision: rev,
            evidenceUri: ""
        });

        _revisions[reportId][rev] = ReportRevision({
            revision: rev,
            cloakingDeltaBps: cloakingDeltaBps,
            quorumSigners: 1,
            subtensorNetuid: 0,
            subtensorBlock: 0,
            anchoredAt: ts,
            revokedAt: 0,
            anchoredBy: msg.sender,
            revokedBy: address(0),
            minerBundleRoot: bytes32(0),
            evidenceUri: ""
        });

        emit ReportAnchored(
            reportId, domainHash, evidenceHash, cloakingDeltaBps, targetRegion, msg.sender, ts
        );
        emit ReportRevisionAnchored(reportId, rev, cloakingDeltaBps, 1, msg.sender);
    }

    /// @notice Anchors a threat report backed by M-of-N distinct EIP-712 validator attester signatures.
    /// @dev Always enforces at least 2 distinct valid attester signatures (or quorumThreshold if higher).
    ///      Signatures must be sorted in strictly ascending signer address order to prevent duplicates.
    /// @param params Structured quorum report payload including Merkle root, Subtensor block, and URI.
    /// @param signatures Array of 65-byte ECDSA signatures (r || s || v) sorted by recovered signer.
    /// @return reportId Deterministic report identifier: keccak256(abi.encode(domainHash, evidenceHash, targetRegion)).
    function anchorQuorumReport(QuorumAnchorParams calldata params, bytes[] calldata signatures)
        external
        whenNotPaused
        returns (bytes32 reportId)
    {
        _validateQuorumAnchorParams(params);

        reportId =
            keccak256(abi.encode(params.domainHash, params.evidenceHash, params.targetRegion));
        ThreatReport storage existing = _reports[reportId];
        if (existing.timestamp != 0 && !existing.revoked) revert ReportAlreadyExists();

        uint32 nextRevision = reportRevisionCount[reportId] + 1;
        bytes32 digest = _quorumAnchorDigest(nextRevision, params);
        uint256 minRequired = quorumThreshold < 2 ? 2 : quorumThreshold;
        uint16 signerCount = _verifyQuorumSignatures(digest, signatures, minRequired);

        _commitQuorumReport(reportId, nextRevision, signerCount, params);
    }

    /// @notice Marks an existing report as revoked in O(1) time (single-attester/owner mode).
    /// @dev Reverts with {QuorumRequired} once {enableQuorumGovernance} has been activated.
    /// @param reportId Deterministic identifier of the report to revoke.
    function revokeReport(bytes32 reportId) external {
        if (quorumRevokeOnly) revert QuorumRequired();
        _revokeReport(reportId);
    }

    /// @notice Revokes multiple threat reports in a single owner transaction.
    /// @dev Reverts with {QuorumRequired} once {enableQuorumGovernance} has been activated.
    /// @param reportIds List of deterministic report identifiers to revoke.
    function batchRevokeReports(bytes32[] calldata reportIds) external onlyOwner {
        if (quorumRevokeOnly) revert QuorumRequired();
        uint256 len = reportIds.length;
        for (uint256 i = 0; i < len;) {
            // Skip IDs revoked in the meantime, so one front-run revocation cannot revert the batch.
            if (!_reports[reportIds[i]].revoked) _revokeReport(reportIds[i]);
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Revokes an active report using M-of-N distinct EIP-712 validator attester signatures.
    /// @param reportId Deterministic identifier of the report to revoke.
    /// @param signatures Array of 65-byte ECDSA signatures sorted by recovered signer address.
    function revokeQuorumReport(bytes32 reportId, bytes[] calldata signatures) external {
        ThreatReport storage report = _reports[reportId];
        if (report.timestamp == 0) revert ReportNotFound();
        if (report.revoked) revert AlreadyRevoked();

        uint32 rev = reportRevisionCount[reportId];
        uint64 nonce = revokeNonces[reportId];
        bytes32 structHash = keccak256(abi.encode(QUORUM_REVOKE_TYPEHASH, reportId, rev, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));

        uint256 minRequired = quorumThreshold < 2 ? 2 : quorumThreshold;
        _verifyQuorumSignatures(digest, signatures, minRequired);

        revokeNonces[reportId] = nonce + 1;
        _unlinkAndMarkRevoked(reportId, report, msg.sender);
    }

    /// @notice Verifies whether a specific miner observation leaf belongs to an active report's Merkle root.
    /// @param reportId Deterministic identifier of the report.
    /// @param leafHash Keccak-256 leaf commitment of the miner observation.
    /// @param merkleProof Sorted-pair commutative Merkle proof siblings from leaf to root.
    /// @return True if the report exists, is not revoked, has a non-zero Merkle root, and the proof matches.
    function verifyMinerInclusion(
        bytes32 reportId,
        bytes32 leafHash,
        bytes32[] calldata merkleProof
    ) external view returns (bool) {
        if (merkleProof.length > MAX_MERKLE_PROOF_DEPTH) {
            revert ProofTooLong();
        }
        ThreatReport storage rep = _reports[reportId];
        ReportProvenance storage prov = _provenance[reportId];
        if (
            rep.timestamp == 0 || rep.revoked || prov.minerBundleRoot == bytes32(0)
                || leafHash == bytes32(0)
        ) {
            return false;
        }

        bytes32 computed = keccak256(abi.encodePacked(bytes1(0x00), leafHash));
        uint256 len = merkleProof.length;
        for (uint256 i = 0; i < len;) {
            bytes32 sibling = merkleProof[i];
            computed = uint256(computed) <= uint256(sibling)
                ? keccak256(abi.encodePacked(bytes1(0x01), computed, sibling))
                : keccak256(abi.encodePacked(bytes1(0x01), sibling, computed));
            unchecked {
                ++i;
            }
        }
        return computed == prov.minerBundleRoot;
    }

    /// @notice Publishes the Merkle root of a verified threat batch for `epoch` (single validator).
    /// @dev Disabled under strict quorum mode. Epochs must strictly increase; a root can only
    ///      ever be published once, for one epoch.
    /// @param epoch Strictly increasing epoch number (> latestEpoch, at most MAX_EPOCH_GAP ahead).
    /// @param root Sorted-pair Merkle root over leaves built by {computeThreatLeaf}.
    /// @param leafCount Number of leaves in the batch (non-zero).
    function publishRoot(uint64 epoch, bytes32 root, uint32 leafCount) external whenNotPaused {
        // A configured quorum closes the single-key path, so one attester cannot squat the epoch
        // or the root that the quorum signed.
        if (strictQuorumOnly || quorumThreshold > 1) revert QuorumRequired();
        if (!attesters[msg.sender]) revert Unauthorized();
        _validateRootPublication(epoch, root, leafCount);
        _storeRoot(epoch, root, leafCount, 1);
    }

    /// @notice Publishes an epoch root backed by M-of-N EIP-712 validator signatures (any relayer).
    /// @dev Signatures cover (epoch, root, leafCount) under {domainSeparator}; replay is impossible
    ///      because epochs strictly increase and roots are unique.
    /// @param signatures 65-byte ECDSA signatures sorted by strictly ascending signer address.
    function publishRootQuorum(
        uint64 epoch,
        bytes32 root,
        uint32 leafCount,
        bytes[] calldata signatures
    ) external whenNotPaused {
        _validateRootPublication(epoch, root, leafCount);
        // prevEpoch = latestEpoch: signatures for epoch e+1 only verify once epoch e has landed.
        bytes32 structHash =
            keccak256(abi.encode(PUBLISH_ROOT_TYPEHASH, epoch, root, leafCount, latestEpoch));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        uint256 minRequired = quorumThreshold < 2 ? 2 : quorumThreshold;
        uint16 signerCount = _verifyQuorumSignatures(digest, signatures, minRequired);
        _storeRoot(epoch, root, leafCount, signerCount);
    }

    /// @notice Revokes a published epoch root (owner, single-key mode only).
    /// @dev Reverts with {QuorumRequired} once {enableQuorumGovernance} has been activated.
    function revokeRoot(uint64 epoch) external onlyOwner {
        if (quorumRevokeOnly) revert QuorumRequired();
        _revokeRoot(epoch);
    }

    /// @notice Revokes a published epoch root with M-of-N EIP-712 validator signatures.
    /// @dev Signatures cover (epoch, root); a root can be revoked only once, so no nonce is needed.
    function revokeRootQuorum(uint64 epoch, bytes[] calldata signatures) external {
        // In single-key mode root revocation is owner-only; two attesters must not revoke roots.
        if (quorumThreshold < 2) revert QuorumRequired();
        bytes32 root = _epochRoots[epoch].root;
        if (root == bytes32(0)) revert RootNotFound();
        bytes32 structHash = keccak256(abi.encode(REVOKE_ROOT_TYPEHASH, epoch, root));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        uint256 minRequired = quorumThreshold < 2 ? 2 : quorumThreshold;
        _verifyQuorumSignatures(digest, signatures, minRequired);
        _revokeRoot(epoch);
    }

    /// @notice Latest published epoch and its root record (epoch 0 and an empty record if none).
    function latestRoot() external view returns (uint64 epoch, EpochRoot memory data) {
        epoch = latestEpoch;
        data = _epochRoots[epoch];
    }

    /// @notice Root record for a specific epoch. Reverts with {RootNotFound} if none was published.
    function getEpochRoot(uint64 epoch) external view returns (EpochRoot memory data) {
        data = _epochRoots[epoch];
        if (data.root == bytes32(0)) revert RootNotFound();
    }

    /// @notice Builds the leaf for a verified threat record.
    /// @dev leaf = keccak256(bytes.concat(keccak256(abi.encode(THREAT_LEAF_TAG, domainHash,
    ///      presentationCommitment, regionCode, verdict, epoch)))). Identical to an OpenZeppelin
    ///      StandardMerkleTree leaf with types [bytes32,bytes32,bytes32,bytes32,uint8,uint64] and
    ///      THREAT_LEAF_TAG as the first value. The inner hash input is 192 bytes and the outer one
    ///      32 bytes, so a leaf preimage can never collide with a 64-byte internal node preimage.
    /// @param domainHash keccak256 of the normalized domain.
    /// @param presentationCommitment Commitment to the 2PC-TLS presentation backing the verdict.
    /// @param regionCode Left-aligned ASCII region code, e.g. bytes32("APAC-ID").
    /// @param verdict Verdict code (off-chain convention: 1 benign, 2 suspicious, 3 malicious).
    /// @param epoch Epoch whose root commits to this leaf.
    function computeThreatLeaf(
        bytes32 domainHash,
        bytes32 presentationCommitment,
        bytes32 regionCode,
        uint8 verdict,
        uint64 epoch
    ) public pure returns (bytes32) {
        return keccak256(
            bytes.concat(
                keccak256(
                    abi.encode(
                        THREAT_LEAF_TAG,
                        domainHash,
                        presentationCommitment,
                        regionCode,
                        verdict,
                        epoch
                    )
                )
            )
        );
    }

    /// @notice Public inclusion check for wallets, DEXs and explorers.
    /// @dev Only leaf fields are accepted (never a raw leaf hash), so internal nodes cannot be
    ///      replayed as leaves. Returns false (never reverts) for unknown or revoked epochs and
    ///      for proofs longer than MAX_MERKLE_PROOF_DEPTH.
    /// @param proof Sorted-pair (commutative keccak256) sibling path from leaf to root.
    /// @return True when the leaf is included in the non-revoked root published for `epoch`.
    function verifyThreat(
        uint64 epoch,
        bytes32 domainHash,
        bytes32 presentationCommitment,
        bytes32 regionCode,
        uint8 verdict,
        bytes32[] calldata proof
    ) external view returns (bool) {
        EpochRoot storage rec = _epochRoots[epoch];
        bytes32 root = rec.root;
        if (root == bytes32(0) || rec.revoked || proof.length > MAX_MERKLE_PROOF_DEPTH) {
            return false;
        }
        bytes32 computed =
            computeThreatLeaf(domainHash, presentationCommitment, regionCode, verdict, epoch);
        uint256 len = proof.length;
        for (uint256 i = 0; i < len;) {
            computed = _commutativeKeccak(computed, proof[i]);
            unchecked {
                ++i;
            }
        }
        return computed == root;
    }

    /// @notice Fetches provenance metadata for an anchored report.
    function getReportProvenance(bytes32 reportId) external view returns (ReportProvenance memory) {
        if (_reports[reportId].timestamp == 0) revert ReportNotFound();
        return _provenance[reportId];
    }

    /// @notice Fetches an immutable historical revision snapshot (1-indexed).
    function getReportRevision(bytes32 reportId, uint32 revision)
        external
        view
        returns (ReportRevision memory)
    {
        if (revision == 0 || revision > reportRevisionCount[reportId]) {
            revert RevisionNotFound();
        }
        return _revisions[reportId][revision];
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

    function _validateRootPublication(uint64 epoch, bytes32 root, uint32 leafCount) private view {
        if (root == bytes32(0)) revert ZeroHash();
        if (leafCount == 0) revert InvalidLeafCount();
        if (epoch == 0) revert InvalidEpoch();
        uint64 last = latestEpoch;
        if (epoch == last) revert EpochAlreadyPublished();
        if (epoch < last) revert EpochNotMonotonic();
        // Applies to the first root too (last is 0 or the genesis epoch), so no publisher can
        // jump latestEpoch to the uint64 maximum.
        if (epoch - last > MAX_EPOCH_GAP) revert EpochGapTooLarge();
        if (rootEpoch[root] != 0) revert RootAlreadyPublished();
    }

    function _storeRoot(uint64 epoch, bytes32 root, uint32 leafCount, uint16 signers) private {
        _prevEpochOf[epoch] = latestEpoch;
        latestEpoch = epoch;
        epochsStarted = true;
        rootEpoch[root] = epoch;
        _epochRoots[epoch] = EpochRoot({
            root: root,
            leafCount: leafCount,
            // forge-lint: disable-next-line(unsafe-typecast)
            publishedAt: uint40(block.timestamp),
            signers: signers,
            revoked: false,
            publisher: msg.sender
        });
        emit RootPublished(epoch, root, msg.sender, leafCount, signers);
    }

    function _revokeRoot(uint64 epoch) private {
        EpochRoot storage rec = _epochRoots[epoch];
        bytes32 root = rec.root;
        if (root == bytes32(0)) revert RootNotFound();
        if (rec.revoked) revert RootAlreadyRevoked();
        rec.revoked = true;
        // Revoking the latest root rolls latestEpoch back, so a far-ahead bad root does not keep
        // blocking honest epochs and the revoked epoch can take a corrected root. The revoked root
        // stays in rootEpoch, so its old signatures can never republish it.
        if (epoch == latestEpoch) latestEpoch = _prevEpochOf[epoch];
        emit RootRevoked(epoch, root, msg.sender);
    }

    /// @dev OpenZeppelin Hashes.commutativeKeccak256 equivalent using scratch space.
    function _commutativeKeccak(bytes32 a, bytes32 b) private pure returns (bytes32 value) {
        if (uint256(a) > uint256(b)) (a, b) = (b, a);
        assembly ("memory-safe") {
            mstore(0x00, a)
            mstore(0x20, b)
            value := keccak256(0x00, 0x40)
        }
    }

    function _validateQuorumAnchorParams(QuorumAnchorParams calldata params) private pure {
        if (
            params.domainHash == bytes32(0) || params.evidenceHash == bytes32(0)
                || params.minerBundleRoot == bytes32(0)
        ) {
            revert ZeroHash();
        }
        if (params.cloakingDeltaBps > MAX_DELTA_BPS) revert InvalidDeltaBps();
        if (params.subtensorBlock == 0) revert InvalidSubtensorBlock();
        if (bytes(params.targetRegion).length == 0) revert EmptyRegion();
        if (bytes(params.targetRegion).length > MAX_REGION_BYTES) revert RegionTooLong();
        if (_isBlank(bytes(params.targetRegion))) revert EmptyRegion();
        if (bytes(params.evidenceUri).length == 0) revert EmptyEvidenceUri();
        if (bytes(params.evidenceUri).length > MAX_URI_BYTES) revert EvidenceUriTooLong();
        if (_isBlank(bytes(params.evidenceUri))) revert EmptyEvidenceUri();
    }

    function _quorumAnchorDigest(uint32 revision, QuorumAnchorParams calldata params)
        private
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                QUORUM_ANCHOR_TYPEHASH,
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
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _verifyQuorumSignatures(
        bytes32 digest,
        bytes[] calldata signatures,
        uint256 minRequired
    ) private view returns (uint16) {
        uint256 sigCount = signatures.length;
        if (sigCount < minRequired) revert InsufficientSignatures();
        if (sigCount > type(uint16).max) revert InvalidSignatureLength();

        address prevSigner = address(0);
        for (uint256 i = 0; i < sigCount;) {
            bytes calldata sig = signatures[i];
            if (sig.length != 65) revert InvalidSignatureLength();

            bytes32 r = bytes32(sig[0:32]);
            bytes32 s = bytes32(sig[32:64]);
            uint8 v = uint8(sig[64]);

            if (uint256(s) > SECP256K1N_HALF) revert InvalidSignatureS();
            if (v != 27 && v != 28) revert InvalidSignature();

            address signer = ecrecover(digest, v, r, s);
            if (signer == address(0) || !attesters[signer]) revert Unauthorized();
            if (uint160(signer) <= uint160(prevSigner)) revert DuplicateOrUnsortedSigner();
            prevSigner = signer;

            unchecked {
                ++i;
            }
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint16(sigCount);
    }

    function _commitQuorumReport(
        bytes32 reportId,
        uint32 revision,
        uint16 signerCount,
        QuorumAnchorParams calldata params
    ) private {
        uint40 ts = _writeBaseReport(
            reportId,
            params.domainHash,
            params.evidenceHash,
            params.cloakingDeltaBps,
            params.targetRegion,
            msg.sender
        );
        reportRevisionCount[reportId] = revision;

        _provenance[reportId] = ReportProvenance({
            minerBundleRoot: params.minerBundleRoot,
            subtensorBlock: params.subtensorBlock,
            subtensorNetuid: params.subtensorNetuid,
            quorumSigners: signerCount,
            revision: revision,
            evidenceUri: params.evidenceUri
        });

        _revisions[reportId][revision] = ReportRevision({
            revision: revision,
            cloakingDeltaBps: params.cloakingDeltaBps,
            quorumSigners: signerCount,
            subtensorNetuid: params.subtensorNetuid,
            subtensorBlock: params.subtensorBlock,
            anchoredAt: ts,
            revokedAt: 0,
            anchoredBy: msg.sender,
            revokedBy: address(0),
            minerBundleRoot: params.minerBundleRoot,
            evidenceUri: params.evidenceUri
        });

        emit ReportAnchored(
            reportId,
            params.domainHash,
            params.evidenceHash,
            params.cloakingDeltaBps,
            params.targetRegion,
            msg.sender,
            ts
        );
        emit ReportRevisionAnchored(
            reportId, revision, params.cloakingDeltaBps, signerCount, msg.sender
        );
        emit QuorumReportAnchored(
            reportId,
            revision,
            params.minerBundleRoot,
            params.subtensorNetuid,
            params.subtensorBlock,
            signerCount,
            params.evidenceUri
        );
    }

    function _writeBaseReport(
        bytes32 reportId,
        bytes32 domainHash,
        bytes32 evidenceHash,
        uint16 cloakingDeltaBps,
        string calldata targetRegion,
        address attesterAddr
    ) private returns (uint40 ts) {
        // forge-lint: disable-next-line(unsafe-typecast)
        ts = uint40(block.timestamp);
        _reports[reportId] = ThreatReport({
            domainHash: domainHash,
            evidenceHash: evidenceHash,
            cloakingDeltaBps: cloakingDeltaBps,
            timestamp: ts,
            attester: attesterAddr,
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
    }

    function _revokeReport(bytes32 reportId) private {
        ThreatReport storage report = _reports[reportId];
        if (report.timestamp == 0) revert ReportNotFound();
        if (msg.sender != owner) {
            // An attester may only self-revoke reports it anchored alone. A quorum-backed report
            // (relayed by an attester) needs the owner or a quorum, never a single key.
            if (
                !attesters[msg.sender] || msg.sender != report.attester
                    || _provenance[reportId].quorumSigners > 1
            ) {
                revert Unauthorized();
            }
        }
        if (report.revoked) revert AlreadyRevoked();

        _unlinkAndMarkRevoked(reportId, report, msg.sender);
    }

    function _unlinkAndMarkRevoked(bytes32 reportId, ThreatReport storage report, address revoker)
        private
    {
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

        uint32 rev = reportRevisionCount[reportId];
        if (rev != 0) {
            ReportRevision storage rec = _revisions[reportId][rev];
            // forge-lint: disable-next-line(unsafe-typecast)
            rec.revokedAt = uint40(block.timestamp);
            rec.revokedBy = revoker;
        }

        emit ReportRevoked(reportId, revoker);
    }

    function _isBlank(bytes calldata raw) private pure returns (bool) {
        uint256 len = raw.length;
        for (uint256 i = 0; i < len;) {
            bytes1 b = raw[i];
            // ASCII whitespace and control bytes (NUL included) count as blank.
            if (b <= 0x20 || b == 0x7f) {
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
}
