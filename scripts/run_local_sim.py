"""Run a quick offline incentive simulation across honest, slow, and invalid miners."""

from simulator.yuma_sim import SimulatedMiner, run_epoch_simulation


def main() -> None:
    miners = [
        SimulatedMiner(uid=1, label="honest_fast", correctness=0.95, novelty=0.90, latency_ms=250.0),
        SimulatedMiner(uid=2, label="honest_slow", correctness=0.95, novelty=0.70, latency_ms=3500.0),
        SimulatedMiner(uid=3, label="sybil_clone", correctness=0.95, novelty=0.05, latency_ms=400.0),
        SimulatedMiner(uid=4, label="invalid_proof", correctness=1.00, novelty=1.00, latency_ms=100.0, evidence_valid=False),
    ]
    weights = run_epoch_simulation(miners)
    print("Epoch simulated weights:")
    for miner in miners:
        print(f"  UID {miner.uid} ({miner.label}): {weights[miner.uid]:.6f}")


if __name__ == "__main__":
    main()
