# Architecture

## Overview

Vantage separates Bittensor subnet consensus (`subnet/`), offline adversarial simulation (`simulator/`), threat-feed API gateway (`api/`), and split-screen inspection UI (`web/`).

## Role Split: 3-Profile Differential Probing

To keep execution realistic for residential nodes without requiring miners to own US datacenter IPs:

- **Validator Baseline (Profile A):** The validator (or a dedicated baseline worker) fetches the target URL from a standard US Datacenter IP without a wallet provider.
- **Geo-Miner Probe (Profile B):** Regional miners (`APAC-ID`, `APAC-SG`, `LATAM-BR`, `EU-DE`) fetch the target from local/regional egress without a mock wallet.
- **Geo-Miner Drainer Trigger (Profile C):** Regional miners render the page in an isolated Playwright context injecting read-only `window.ethereum` and EIP-6963 mock providers to observe whether a geo-targeted drainer activates.

## Implemented & Planned Modules

1. `subnet/protocol.py` (`VantageProbeSynapse` with `target_url`, `target_region`, `probe_tier`, `asn_tier`, `ip_prefix_hash`, `dom_hash`, `drainer_signals`, `cloaking_delta`, `evidence_hash`)
2. `subnet/reward.py` (Hard Gate `passes_hard_gate`, 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS`, `/24` Sybil clustering, `EMA` + `^1.5` sharpening, safe zero-total `normalize_weights`)
3. `subnet/validator.py` (`BaseValidator` with global per-domain cooldown deduplication, challenge nonce dispatch, and epoch scoring)
4. `subnet/miner.py` (`BaseMiner` binding `nonce`, `region`, `asn`, and `dom_hash` into `evidence_hash`)
5. `subnet/prober/` (`curl_cffi` Tier-1 fast probe + isolated `playwright` Tier-2 browser probe with read-only mock wallet)
6. `subnet/detector/` (DOM spoofing analyzer, `eth-abi` drainer selector decoder, and Cloaking Delta scorer)
7. `api/` (FastAPI gateway with `<250ms` cached verdict on `POST /v1/scan`, async live probe fallback, `X-API-Key` metering, and query-param sanitization)
8. `web/` (Next.js split-screen diff inspector: US Validator Baseline vs Regional Miner Drainer Evidence + live Yuma weight table)
