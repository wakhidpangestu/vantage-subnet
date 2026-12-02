# Architecture

## Overview

This monorepo separates the Bittensor protocol layer (`subnet/`), offline incentive verification (`simulator/`), external API gateway (`api/`), and frontend telemetry (`web/`).

## Data Flow

1. **Validator (`subnet/validator.py`)** generates a `ChallengeSynapse` with a fresh cryptographic `nonce`.
2. **Miners (`subnet/miner.py`)** execute the domain task and return `result` + `evidence_hash` + `latency_ms`.
3. **Reward Engine (`subnet/reward.py`)** verifies evidence integrity, scores correctness/novelty/latency, and outputs normalized epoch weights.
4. **API & Web (`api/`, `web/`)** expose verified subnet intelligence and live weight distributions to external consumers and judges.
