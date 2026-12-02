# Bittensor Global Hackathon 2026 Monorepo

Monorepo for **Track 1: Build a Subnet** (2026 Bittensor Global Hackathon, deadline Jan 12, 2027).

## Structure

- `subnet/` : Core Bittensor subnet package (`protocol.py`, `reward.py`, `validator.py`, `miner.py`)
- `simulator/` : Offline Yuma consensus and anti-gaming incentive simulator (`yuma_sim.py`)
- `api/` : Gateway and telemetry API (`server.py`)
- `web/` : Frontend dashboard and live subnet topology UI
- `docs/` : Architecture, incentive mechanism math, and GTM pitch docs
- `scripts/` : Local simulation and testnet helper scripts
- `tests/` : Unit and incentive-robustness tests

## Quick Start

```bash
# Run offline incentive simulator
python scripts/run_local_sim.py

# Run test suite
pytest -q
```
