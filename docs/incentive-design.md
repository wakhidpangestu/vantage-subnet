# Incentive Mechanism Design (30% Judging Weight)

## Reward Formula

Each miner observation is scored in `[0.0, 1.0]`:

- Invalid evidence (`evidence_valid == False`): immediate `0.0`
- Valid evidence:
  `score = 0.60 * correctness + 0.25 * novelty + 0.15 * speed_score`

## Anti-Gaming Defenses

1. **Nonced Challenges:** Every synapse includes a fresh nonce bound into `evidence_hash`, blocking static replay attacks.
2. **Novelty Weighting:** Rewards unique, non-copied signals so Sybil clones splitting identical answers lose emission share.
3. **Latency Decay:** Penalizes slow or proxied forwarding nodes.
4. **Offline Simulation (`simulator/yuma_sim.py`):** Validates emission fairness before deploying to Bittensor Testnet.
