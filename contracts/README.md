# Vantage Threat Attestation Registry (EVM)

> **Frozen / Excluded from Track 1 Submission Scope:** This Solidity EVM registry is an optional post-hackathon auditability prototype and is frozen outside active Track 1 Bittensor subnet consensus proof.

Optional on-chain auditability layer for the Vantage Bittensor Subnet.

## Role vs. Bittensor Subtensor

Vantage runs its core incentive and consensus loop natively on **Bittensor Subtensor**:

- **Subtensor (Native):** Validator-to-miner probing (`VantageProbeSynapse`), Hard Gate verification, `/24` Sybil clustering, Yuma Consensus weights, and TAO/alpha emissions.
- **VantageThreatRegistry (EVM, Optional):** Anchors compact, deterministic evidence commitments (`domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`) plus optional M-of-N validator quorum provenance (`minerBundleRoot`, `subtensorNetuid`, `subtensorBlock`, `evidenceUri`) so B2B consumers (wallets, RPC providers, security blocklists) can audit threat timestamps, miner inclusion proofs, and revocations on EVM chains without duplicating Yuma Consensus or token emissions.

## Contract Overview

- `src/VantageThreatRegistry.sol`: Zero-dependency Solidity `^0.8.24` registry preserving full backward compatibility for `anchorReport`, `revokeReport`, `batchRevokeReports`, `isDomainFlagged`, and `getReport`, while adding v2 trustlessness and audit-trail capabilities:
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

## Usage (Foundry)

The contract and Foundry test suite are zero-dependency and self-contained (no `forge-std` install required):

```bash
forge build
forge test -vv
```
