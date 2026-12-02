"""Run offline adversarial simulations for Vantage Subnet incentive robustness."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from simulator.yuma_sim import SimulatedMiner, run_epoch_simulation  # noqa: E402


def main() -> None:
    miners = [
        SimulatedMiner(
            uid=1,
            label="honest_residential_id_a",
            correctness=0.96,
            geo_score=0.95,
            consensus_score=1.0,
            discovery_novelty=0.90,
            latency_ms=1400.0,
            asn_tier="residential",
            ip_prefix_hash="pref_id_101",
            dom_hash="dom_permit2_abc",
        ),
        SimulatedMiner(
            uid=2,
            label="honest_residential_id_b_same_dom",
            correctness=0.96,
            geo_score=0.92,
            consensus_score=1.0,
            discovery_novelty=0.60,
            latency_ms=1900.0,
            asn_tier="residential",
            ip_prefix_hash="pref_id_202",
            dom_hash="dom_permit2_abc",
        ),
        SimulatedMiner(
            uid=3,
            label="sybil_clone_1_same_slash24",
            correctness=0.96,
            geo_score=0.90,
            consensus_score=1.0,
            discovery_novelty=0.50,
            latency_ms=1200.0,
            asn_tier="residential",
            ip_prefix_hash="pref_sybil_99",
            dom_hash="dom_permit2_abc",
        ),
        SimulatedMiner(
            uid=4,
            label="sybil_clone_2_same_slash24",
            correctness=0.96,
            geo_score=0.90,
            consensus_score=1.0,
            discovery_novelty=0.50,
            latency_ms=1210.0,
            asn_tier="residential",
            ip_prefix_hash="pref_sybil_99",
            dom_hash="dom_permit2_abc",
        ),
        SimulatedMiner(
            uid=5,
            label="vps_datacenter_testnet_node",
            correctness=0.95,
            geo_score=0.80,
            consensus_score=1.0,
            discovery_novelty=0.50,
            latency_ms=350.0,
            asn_tier="datacenter",
            ip_prefix_hash="pref_vps_55",
            dom_hash="dom_permit2_abc",
        ),
        SimulatedMiner(
            uid=6,
            label="waf_blocked_residential",
            correctness=0.0,
            geo_score=0.90,
            latency_ms=1800.0,
            asn_tier="residential",
            status_class="waf_blocked",
        ),
        SimulatedMiner(
            uid=7,
            label="canary_trap_spoofer",
            correctness=1.0,
            geo_score=0.95,
            latency_ms=900.0,
            canary_passed=False,
        ),
    ]
    weights = run_epoch_simulation(miners)
    print("Epoch simulated weights (Vantage Hard Gate + 5-Factor + Tier Multiplier):")
    for miner in miners:
        print(f"  UID {miner.uid} ({miner.label}): {weights[miner.uid]:.6f}")


if __name__ == "__main__":
    main()
