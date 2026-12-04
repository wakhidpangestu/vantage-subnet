# Vantage Threat Attestation Registry (EVM)

> **Frozen / Excluded from Track 1 Submission Scope:** This Solidity EVM registry is an optional post-hackathon auditability prototype and is frozen outside active Track 1 Bittensor subnet consensus proof.

Optional on-chain auditability layer for the Vantage Bittensor Subnet.

## Role vs. Bittensor Subtensor

Vantage runs its core incentive and consensus loop natively on **Bittensor Subtensor**:

- **Subtensor (Native):** Validator-to-miner probing (`VantageProbeSynapse`), Hard Gate verification, `/24` Sybil clustering, Yuma Consensus weights, and TAO/alpha emissions.
- **VantageThreatRegistry (EVM, Optional):** Anchors compact, deterministic evidence commitments (`domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`) produced by consensus-verified subnet probes so B2B consumers (wallets, RPC providers, security blocklists) can audit threat timestamps and revocations on EVM chains without duplicating Yuma Consensus or token emissions.

## Contract Overview

- `src/VantageThreatRegistry.sol`: Zero-dependency Solidity `^0.8.24` registry with `owner` + `attesters` role gating, deterministic `reportId = keccak256(abi.encode(domainHash, evidenceHash, targetRegion))`, basis-point bounds (`0..10_000`), and report revocation.
- `test/VantageThreatRegistry.t.sol`: Foundry unit tests covering anchoring, role enforcement, zero-hash guards, duplicate prevention, invalid BPS rejection, and revocation flows.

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
