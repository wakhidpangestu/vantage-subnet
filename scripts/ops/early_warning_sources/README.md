# Can free public sources name sites before MetaMask or Scam Sniffer?

Offline study, 25 December 2026, rounds 27 July to 17 December 2026 (first half to 6 October). It reads
git history of public lists only and contacts no listed site. Research scripts, not part of the subnet.

Work folder `W` holds the scripts, a checkout of this repository as `repo`, and these clones:

- `mm` MetaMask/eth-phishing-detect and `ss` scamsniffer/scam-database, with `--filter=blob:none --no-checkout`
- `pd` Phishing-Database/Phishing.Database and `pdc` Phishing-Database/phishing, same options plus `--shallow-since=2026-07-01`
- `op_full` openphish/public_feed, full clone
- `chains` ethereum-lists/chains, and `crux.csv.gz` from zakird/crux-top-lists (current)

Run in `W`: `pdf.py`, `fetch.py`, `cand.py`, `base.py`, `train.py`, `select_.py` (first half only), `final.py`.
`manifest.json` pins the daily list snapshots. `per_day.csv` and `result.json` hold counts, no site names.
`result.json` applies the rule of 200 sites per round; `per_day.csv` does not.
