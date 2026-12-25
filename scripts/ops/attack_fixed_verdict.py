"""Attack our own testnet subnet: a miner that opens every page and always gives the same verdict.

    python -m scripts.ops.attack_fixed_verdict --wallet-name <name> --wallet-hotkey <hotkey>

It joins through ``vantage-join``, so it takes the same path as any new miner and answers with a real
registered hotkey. It fetches each page for real, so it passes the signature, beacon, region and
latency gates. Only the verdict is fake. The validator's public round logs then show what it earned.

Run it from its own network. Miners in one /24 share their pay, so next to an honest miner it would
cost that miner half. It refuses to run anywhere but the test network.
"""

from __future__ import annotations

import sys
from typing import Any, Callable, Dict, List, Optional

from subnet.join import SetupError, _report, build_join_parser, prepare
from subnet.protocol import VantageProbeSynapse

VERDICT_SIGNALS = {"clean": [], "cloaked_malicious": ["Permit2"]}


def fix_verdict(probe: Callable[[VantageProbeSynapse], Dict[str, Any]], verdict: str) -> Callable[[VantageProbeSynapse], Dict[str, Any]]:
    """Wrap an honest probe so that it reports ``verdict`` whatever the page did."""

    def attack(synapse: VantageProbeSynapse) -> Dict[str, Any]:
        found = probe(synapse)
        if found.get("status_class") in ("error", "waf_blocked"):
            return found
        return {**found, "status_class": verdict, "drainer_signals": VERDICT_SIGNALS[verdict]}

    return attack


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_join_parser()
    parser.prog, parser.description = "attack_fixed_verdict", __doc__.splitlines()[0]
    parser.add_argument("--verdict", choices=sorted(VERDICT_SIGNALS), default="clean")
    args = parser.parse_args(argv)
    if args.network != "test":
        parser.error("this attack only runs on the test network")
    try:
        worker = prepare(args)
    except SetupError as exc:
        print(f"stop  {exc}", file=sys.stderr)
        return 1
    worker.miner.cheat_fraction = 0.0  # VANTAGE_CHEAT_FRACTION would mix in answers without a page visit
    worker.miner.default_probe = fix_verdict(worker.miner.default_probe, args.verdict)
    if args.check:
        print("Ready. Run the same command without --check to start the attack.")
        return 0
    print(f"Attacking. Every page is reported as {args.verdict}. Stop with Ctrl+C.", flush=True)
    try:
        worker.run_forever(on_result=_report)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
