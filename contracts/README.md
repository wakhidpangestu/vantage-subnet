# Vantage Threat Attestation Registry (EVM)

> **Live on Subtensor EVM Testnet (Chain 945):** `VantageThreatRegistry` v3 is deployed live at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (block `8649830`, tx `0xfff052a7e15f0dcc532a4d4091a5e1dece5f2d0277e7fd2b53b4d010cb142f6f`, single attester threshold 1) as an optional on-chain Merkle auditability layer alongside native Bittensor Subtensor consensus.

Optional on-chain auditability layer for the Vantage Bittensor Subnet.

## Role vs. Bittensor Subtensor

Vantage runs its core incentive and consensus loop natively on **Bittensor Subtensor**:

- **Subtensor (Native):** Validator-to-miner probing (`VantageProbeSynapse`), Hard Gate verification, `/24` Sybil clustering, Yuma Consensus weights, and TAO/alpha emissions.
- **VantageThreatRegistry (EVM, Optional):** Anchors compact, deterministic evidence commitments (`domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`) plus optional M-of-N validator quorum provenance (`minerBundleRoot`, `subtensorNetuid`, `subtensorBlock`, `evidenceUri`) so B2B consumers (wallets, RPC providers, security blocklists) can audit threat timestamps, miner inclusion proofs, and revocations on EVM chains without duplicating Yuma Consensus or token emissions.

## Contract Overview

- `src/VantageThreatRegistry.sol`: Zero-dependency Solidity `0.8.24` (pinned) registry preserving full backward compatibility for `anchorReport`, `revokeReport`, `batchRevokeReports`, `isDomainFlagged`, and `getReport`, while adding v2 trustlessness and audit-trail capabilities:
  - **EIP-712 M-of-N Validator Quorum (`anchorQuorumReport`, `revokeQuorumReport`):** Verifies sorted distinct `attesters` signatures with dynamic `domainSeparator()` (`VantageThreatRegistry` v2), low-`s` ECDSA malleability enforcement (`s <= secp256k1n / 2`), and per-report `revokeNonces` replay protection.
  - **On-Chain Evidence Locator & Merkle Inclusion (`getReportProvenance`, `verifyMinerInclusion`):** Commits `minerBundleRoot`, `subtensorNetuid`, `subtensorBlock`, and `evidenceUri` (`<= 256` bytes) per anchored report, allowing any consumer to verify a specific miner observation leaf against the quorum-signed Merkle root via sorted-pair Keccak-256 verification.
  - **Immutable Append-Only Revision History (`reportRevisionCount`, `getReportRevision`):** Every anchor and revocation appends/updates an immutable `ReportRevision` snapshot (`1..reportRevisionCount[reportId]`), preserving historical scores, roots, URIs, timestamps, and revokers across revoke/re-anchor cycles.
  - **Governance Decentralization Guard (`setQuorumConfig`, `enableQuorumGovernance`):** Supports compatible single-attester MVP mode by default (`quorumThreshold = 1`, `strictQuorumOnly = false`, `quorumRevokeOnly = false`) and a one-way irreversible `enableQuorumGovernance(threshold >= 2)` lock that disables unilateral `anchorReport`, `revokeReport`, and `batchRevokeReports`.
- `test/VantageThreatRegistry.t.sol`: Zero-dependency Foundry unit, fuzz, and invariant tests covering legacy single-attester flows, M-of-N EIP-712 quorum signing, signature replay/malleability/unsorted/duplicate rejections, Merkle inclusion proofs, immutable revision snapshots, and one-way quorum governance locking.

## Security Model & Remaining Trust Assumptions

- **Subtensor Consensus Stays Off-EVM:** EVM contracts cannot natively verify Bittensor Yuma Consensus or raw residential HTTP/TLS captures. `VantageThreatRegistry` verifies threshold ECDSA signatures from registered validator attester keys; it does not replicate Subtensor staking or consensus on EVM.
- **Attester Membership Governance:** Adding or removing validator attesters (`setAttester`), adjusting `setQuorumConfig` (prior to `enableQuorumGovernance`), and triggering `enableQuorumGovernance` remain `onlyOwner` permissions (two-step ownership via `transferOwnership` / `acceptOwnership`). For production deployments, `owner` should be transferred to a multi-sig or timelock governance contract rather than a single EOA.
- **Evidence Availability:** `evidenceUri` (`MAX_URI_BYTES = 256`) points to off-chain storage (such as IPFS/Arweave/HTTPS). On-chain verification guarantees the URI and `minerBundleRoot` were signed by the validator quorum, while off-chain pinning/retention governs raw bundle availability.

### Off-chain parity (`api/registry_bridge.py`)

The gateway computes the exact same values the contract does, with a pure-Python Ethereum Keccak-256 (not NIST `sha3_256`) and zero external crypto dependencies:

- `compute_domain_hash(domain)` equals `keccak256(bytes(domain))` for the normalized domain.
- `compute_report_id(domainHash, evidenceBytes32, targetRegion)` equals `keccak256(abi.encode(domainHash, evidenceHash, targetRegion))`.
- `encode_is_domain_flagged_call(domainHash)` builds `isDomainFlagged(bytes32)` calldata for `eth_call`, and `query_onchain_registry(...)` wraps it via `httpx`.
- `compute_miner_observation_leaf(...)`, `build_merkle_tree_and_proof(...)`, and `verify_merkle_proof(...)` match Solidity's sorted-pair Keccak-256 `verifyMinerInclusion`.
- `eip712_domain_separator(...)`, `compute_quorum_anchor_digest(...)`, and `compute_quorum_revoke_digest(...)` match Solidity's `QUORUM_ANCHOR_TYPEHASH` and `QUORUM_REVOKE_TYPEHASH` byte-for-byte.

The `registry_commitment` field returned by `POST /v1/scan`, `GET /v1/check`, and `POST /v1/rpc` is the commitment an attester would anchor for that verdict. Anchoring on-chain remains a separate, attester-gated step.

## v3: Per-epoch Merkle threat registry

Validators publish one Merkle root per strictly increasing epoch. Anyone (wallet, DEX, explorer) checks a threat record against it with a free `eth_call`.

### Leaf format

```
leaf = keccak256(bytes.concat(keccak256(abi.encode(
    THREAT_LEAF_TAG,          // keccak256("VANTAGE_THREAT_LEAF_V1")
    domainHash,               // bytes32, keccak256 of the normalized domain
    presentationCommitment,   // bytes32, commitment to the 2PC-TLS presentation
    regionCode,               // bytes32, left-aligned ASCII, e.g. bytes32("APAC-ID")
    verdict,                  // uint8, 1 benign, 2 suspicious, 3 malicious
    epoch                     // uint64
))))
```

This is the OpenZeppelin `StandardMerkleTree` layout (double hash) with types `[bytes32,bytes32,bytes32,bytes32,uint8,uint64]` and the tag as the first value. Internal nodes use sorted-pair `keccak256(a || b)` (OpenZeppelin `MerkleProof` style), so off-chain trees can be built with `@openzeppelin/merkle-tree`. Because `verifyThreat` only accepts leaf fields (never a raw leaf hash) and the leaf preimage is 192 bytes versus 64 bytes for a node, an internal node can never be passed off as a leaf.

### Hardening summary

| Area | Behavior |
| --- | --- |
| Ownership | Two-step: `transferOwnership(nominee)` then `acceptOwnership()` by the nominee. |
| Validators | `setAttester` (owner) or `quorumSetAttester` (M-of-N, nonce protected, only after `enableQuorumGovernance`). Every owner governance call bumps `governanceNonce`, so it cancels pending quorum signatures. Emits `ValidatorAdded` / `ValidatorRemoved`. A removal that would make a configured quorum unreachable reverts. `lockAttesterGovernance` rejects an N-of-N threshold. |
| Root publication | `publishRoot` (single validator, closed as soon as `quorumThreshold > 1` or strict mode) or `publishRootQuorum` (M-of-N EIP-712, any relayer). Epoch must be > `latestEpoch` and at most `MAX_EPOCH_GAP` (256) ahead, the first root included (measured from 0 or from the owner-set genesis epoch). A root can be published only once across all epochs. The signed `PublishRoot` struct binds `prevEpoch = latestEpoch`, so a relayer cannot land a later signed epoch first. |
| Genesis epoch | `setGenesisEpoch(epoch)` (owner, once, before the first root) lets real Subtensor epoch numbers be used without letting the first publisher pick any epoch. |
| Revocation | `revokeRoot` (owner, before quorum governance) or `revokeRootQuorum` (needs `quorumThreshold >= 2`). A revoked root makes `verifyThreat` return false and can never be republished. Revoking the latest root rolls `latestEpoch` back, so the epoch can take a corrected root and a bad far-ahead root stops blocking honest epochs. `batchRevokeReports` skips IDs that were revoked in the meantime. |
| Emergency stop | `pause()` by owner or `guardian`, `unpause()` by owner only. Pausing blocks `publishRoot*`, `anchorReport`, `anchorQuorumReport`. All reads and revocations keep working. |
| Errors and events | Custom errors only; indexed `RootPublished`, `RootRevoked`, `ValidatorAdded`, `ValidatorRemoved`, `OwnershipTransferStarted`, `OwnershipTransferred`, `Paused`, `Unpaused`, `GuardianUpdated`. |
| Storage | `EpochRoot` packs into 2 slots; `latestEpoch`, `paused`, `guardian` share one slot. No external calls, so no reentrancy surface. |

### ABI summary (v3 additions)

| Function | Kind | Notes |
| --- | --- | --- |
| `publishRoot(uint64 epoch, bytes32 root, uint32 leafCount)` | write | validator only |
| `publishRootQuorum(uint64 epoch, bytes32 root, uint32 leafCount, bytes[] signatures)` | write | EIP-712 `PublishRoot(uint64 epoch,bytes32 root,uint32 leafCount,uint64 prevEpoch)` with `prevEpoch` = the registry `latestEpoch` when the call lands, signatures sorted by signer |
| `revokeRoot(uint64 epoch)` / `revokeRootQuorum(uint64 epoch, bytes[] signatures)` | write | EIP-712 `RevokeRoot(uint64 epoch,bytes32 root)` |
| `verifyThreat(uint64 epoch, bytes32 domainHash, bytes32 presentationCommitment, bytes32 regionCode, uint8 verdict, bytes32[] proof)` | view | returns bool, never reverts |
| `computeThreatLeaf(...)` | pure | same field order as above |
| `latestRoot()` | view | `(uint64 epoch, EpochRoot)` |
| `getEpochRoot(uint64 epoch)` | view | reverts `RootNotFound` if missing |
| `latestEpoch()`, `rootEpoch(bytes32)`, `isValidator(address)`, `paused()`, `guardian()`, `pendingOwner()` | view | |
| `pause()`, `unpause()`, `setGuardian(address)`, `acceptOwnership()` | write | |

`EpochRoot` = `(bytes32 root, uint32 leafCount, uint40 publishedAt, uint16 signers, bool revoked, address publisher)`. The EIP-712 domain is name `VantageThreatRegistry`, version `2`, current `chainid`, contract address.

### How a wallet or DEX verifies a domain

1. Get the leaf fields and proof for the domain from the Vantage API or the validator batch file for an epoch.
2. Call `verifyThreat(epoch, domainHash, presentationCommitment, regionCode, verdict, proof)` with `eth_call`. `true` means the record is in the non-revoked root that validators published for that epoch.
3. Use `latestRoot()` to find the newest epoch, or `getEpochRoot(epoch)` for history (explorer view).

```bash
cast call $REGISTRY "verifyThreat(uint64,bytes32,bytes32,bytes32,uint8,bytes32[])(bool)" \
  $EPOCH $DOMAIN_HASH $COMMITMENT $REGION 3 "[$P0,$P1]" --rpc-url $RPC_URL
```

### Off-chain counterpart

`api/threat_merkle.py` builds leaves, the OpenZeppelin-layout tree, proofs, the `PublishRoot` / `RevokeRoot` EIP-712 digests and the calldata for `publishRoot`, `publishRootQuorum` and `verifyThreat`. `testOffchainPythonDigestIsAcceptedOnchain` signs a digest that the Python module produced and the contract accepts it, so the two sides cannot drift apart unnoticed.

### Security review

A 3-pass, 12-agent solidity-auditor scan (pashov/skills v4.2) reviewed `src/` and `script/` at commit `3dcd79b`. It raised 16 findings and 32 leads; every finding is fixed and has a regression test in `test/VantageThreatRegistryAudit.t.sol`. The full report is in [`audit/2026-12-13-solidity-auditor.md`](audit/2026-12-13-solidity-auditor.md). Leads that stay open by design (owner-only pause and unpause, the relayer recorded as publisher, no signature deadline, the newest report as the `isDomainFlagged` head) are listed there.

## Usage (Foundry)

The contract and Foundry test suite are zero-dependency and self-contained (no `forge-std` install required):

```bash
forge fmt --check
forge build
forge test -vvv
forge test --gas-report
```

### Dry-run a deployment

`script/DeployVantageThreatRegistry.s.sol` reads everything from environment variables:

| Variable | Required | Meaning |
| --- | --- | --- |
| `DEPLOYER_PRIVATE_KEY` | no | Broadcast key. When unset, use `--account` / `--ledger` on the CLI. |
| `VANTAGE_VALIDATORS` | no | Comma-separated validator addresses to authorize. |
| `VANTAGE_GUARDIAN` | no | Emergency guardian allowed to pause. |
| `VANTAGE_NEW_OWNER` | no | Starts a two-step ownership transfer (for example to a multisig). |
| `VANTAGE_GENESIS_EPOCH` | no | Last epoch before the first root, for example the current Subtensor epoch. |
| `VANTAGE_QUORUM_THRESHOLD` | no | `>= 2` calls `enableQuorumGovernance`, so the registry never runs in single-key mode. Recommended for any shared deployment. |

Without `--broadcast` nothing is sent:

```bash
anvil &
forge script script/DeployVantageThreatRegistry.s.sol --rpc-url http://127.0.0.1:8545
```

### Deploy to a testnet (Sepolia / Base Sepolia)

```bash
export RPC_URL=https://sepolia.base.org        # or your Sepolia RPC
export VANTAGE_VALIDATORS=0xValidator1,0xValidator2
forge script script/DeployVantageThreatRegistry.s.sol --rpc-url $RPC_URL --account deployer --broadcast
```

Keep keys in an encrypted keystore (`cast wallet import deployer --interactive`) or an untracked env file; never commit them.

### Live deployment

| Network | Address | Deployed | Mode |
| --- | --- | --- | --- |
| Subtensor EVM testnet (chain 945) | `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` | block 8649830, tx `0xfff052a7e15f0dcc532a4d4091a5e1dece5f2d0277e7fd2b53b4d010cb142f6f` | single attester (threshold 1) |

The on-chain runtime bytecode is byte-identical to `forge inspect VantageThreatRegistry deployedBytecode` from this tree. Proof: [`artifacts/phase3/evm_registry_v3_proof.json`](../artifacts/phase3/evm_registry_v3_proof.json). The earlier pre-audit build at `0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42` is superseded.

Roots are published with `python -m scripts.ops.publish_epoch_root` (see [`docs/operations.md`](../docs/operations.md)).

### Deploy to Bittensor EVM (chain 945 testnet)

`forge script` cannot simulate against Subtensor EVM: its blocks carry no `mixHash`, so forge stops with ``prevrandao` not set``. `script/deploy-chain945.ps1` deploys with `forge create` and configures with `cast send` instead, then reads the state back and checks it.

```powershell
cast wallet import vantage-deployer --interactive   # you type the key and a password
cd contracts
./script/deploy-chain945.ps1 -Validators 0xYourValidator -DryRun   # preflight only, sends nothing
./script/deploy-chain945.ps1 -Validators 0xYourValidator
```

Add `-QuorumThreshold 2 -Validators 0xA,0xB,0xC` to start in M-of-N mode, `-GenesisEpoch N` to anchor epoch numbers, and `-Guardian 0x...` for an emergency pause key. Measured on chain 945 with `eth_estimateGas` (2026-12-13): 4,659,316 gas for the deployment, about 0.047 TAO at 10 gwei.
