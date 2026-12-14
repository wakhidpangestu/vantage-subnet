"""``python -m subnet {miner|validator} [options]``: thin forwarder to :func:`subnet.cli.main`."""

from subnet.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
