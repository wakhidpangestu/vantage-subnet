# Architecture

## Overview

Vantage separates the Bittensor subnet consensus layer (`subnet/`), offline anti-gaming verification (`simulator/`), B2B gateway & telemetry API (`api/`), frontend inspector (`web/`), and optional browser guard wedge (`extension/`).

## End-to-End Components

1. **Control & Incentive Layer (`subnet/`):**
   - `protocol.py`: Defines `ChallengeSynapse` and Bittensor-ready `VantageProbeSynapse` (`target_url`, `required_regions`, `probe_tier`, `nonce`, `deadline_ms`, `geo_metadata`, `dom_hash`, `drainer_signals`, `evidence_hash`).
   - `prober/`: Hybrid 2-tier stack (`tls_probe.py` via `curl_cffi` fast path <1s; `browser_probe.py` via isolated `playwright`/`camoufox` with read-only mock `window.ethereum` + EIP-6963 honeypot).
   - `detector/`: `dom_analyzer.py` (brand spoofing & JS hook scanner), `evm_abi.py` (decode `0x095ea7b3` approve, `0xa22cb465` setApprovalForAll, `0xd505accf` Permit/Permit2/Seaport), and `cloaking_diff.py` (3-profile Cloaking Delta calculation).
   - `validator.py` & `reward.py`: Dispatches nonced challenges across US Datacenter vs APAC/LATAM/EU Residential cohorts, validates canary witness tokens and RTT/ASN bounds, and submits CRv3 weights.
2. **Offline Simulator (`simulator/`):**
   - `yuma_sim.py`: Deterministic testbed for `/24` Sybil clustering, datacenter spoofing, canary failure slashing, and WAF handling.
3. **API Gateway (`api/`):**
   - FastAPI + SQLite WAL (`POST /v1/scan`, `GET /v1/feed`, `X-API-Key` credit metering, SSE/WebSocket telemetry, URL query-param sanitization).
4. **Web Inspector (`web/`) & Extension (`extension/`):**
   - Next.js App Router dashboard with Geo-Vantage map, side-by-side split-screen diff (US Datacenter vs APAC/LATAM Residential), EVM calldata decoder view, and live Yuma miner weights.

## 3-Profile Differential Probing Flow

For high-risk or suspected cloaked URLs, Vantage compares three vantage profiles:
- **Profile A:** US Datacenter IP baseline without wallet provider.
- **Profile B:** Target Residential Region (`ID`/`SG`/`BR`/`DE`) without wallet provider.
- **Profile C:** Target Residential Region + Read-Only Mock Web3 Wallet (`window.ethereum` / EIP-6963).

A high **Cloaking Delta** between A and B/C paired with deterministic malice signals confirms a geo-cloaked drainer.
