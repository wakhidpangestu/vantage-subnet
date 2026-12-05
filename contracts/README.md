# Vantage Threat Attestation Registry (EVM)

> **Frozen / Excluded from Track 1 Submission Scope:** This Solidity EVM registry is an optional post-hackathon auditability prototype and is frozen outside active Track 1 Bittensor subnet consensus proof.

Optional on-chain auditability layer for the Vantage Bittensor Subnet.

## Role vs. Bittensor Subtensor

Vantage runs its core incentive and consensus loop natively on **Bittensor Subtensor**:

- **Subtensor (Native):** Validator-to-miner probing (`VantageProbeSynapse`), Hard Gate verification, `/24` Sybil clustering, Yuma Consensus weights, and TAO/alpha emissions.
- **VantageThreatRegistry (EVM, Optional):** Anchors compact, deterministic evidence commitments (`domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`) produced by consensus-verified subnet probes so B2B consumers (wallets, RPC providers, security blocklists) can audit threat timestamps and revocations on EVM chains without duplicating Yuma Consensus or token emissions.

## Contract Overview

- `src/VantageThreatRegistry.sol`: Zero-dependency Solidity `^0.8.24` registry with `owner` + `attesters` role gating, deterministic `reportId = keccak256(abi.encode(domainHash, evidenceHash, targetRegion))`, basis-point bounds (`0..10_000`), report revocation, a region length bound, two-step ownership transfer, and an O(1) per-domain flag index (`isDomainFlagged`).
- `test/VantageThreatRegistry.t.sol`: Foundry unit tests covering anchoring, role enforcement, zero-hash guards, duplicate prevention, invalid BPS rejection, region bounds, revocation flows, two-step ownership (events, nominee replacement, guard rails), and the domain flag index (anchor, revoke, head fallback, skipped revoked entries, per-domain isolation, re-anchor).

## Wave 7 Registry Upgrades

- **Region bound:** `MAX_REGION_BYTES = 24` and `RegionTooLong()` cap the `targetRegion` tag so a report cannot bloat storage or calldata.
- **Two-step ownership:** `transferOwnership(newOwner)` only nominates (`pendingOwner`, `OwnershipTransferStarted`). The nominee must call `acceptOwnership()` (`OwnershipTransferred`). The owner can replace a mistaken nomination by nominating again.
- **O(1) domain index for wallets and RPCs:** `latestReportByDomain` and `activeDomainReportCount` are updated in `anchorReport` and `revokeReport`.
  `isDomainFlagged(bytes32 domainHash)` returns `(flagged, latestReportId, cloakingDeltaBps, timestamp)` for the newest **active** report.
  Revoking the newest report moves the head to the next newest active report (each revoked entry is skipped at most once through an internal linked list), and to zero when none remain.

### Off-chain parity (`api/registry_bridge.py`)

The gateway computes the same values the contract does, with a pure-Python Ethereum Keccak-256 (not NIST `sha3_256`):

- `compute_domain_hash(domain)` equals `keccak256(bytes(domain))` for the lowercased domain.
- `compute_report_id(domainHash, evidenceBytes32, targetRegion)` equals `keccak256(abi.encode(domainHash, evidenceHash, targetRegion))`.
- `encode_is_domain_flagged_call(domainHash)` builds the `isDomainFlagged(bytes32)` calldata for `eth_call`, and `query_onchain_registry(...)` is an optional `httpx` JSON-RPC helper around it.

The `registry_commitment` field returned by `POST /v1/scan`, `GET /v1/check`, and `POST /v1/rpc` is the commitment an attester would anchor for that verdict. Anchoring on-chain remains a separate, attester-gated step.

## Usage (Foundry)

If `lib/forge-std` is not installed yet:

```bash
forge install foundry-rs/forge-std --no-commit
```

Build and run tests:

```bash
forge build
forge test -vv
```
