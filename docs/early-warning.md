# Early Warning: Paid for Finding Threats First

A miner that names a phishing site before the public blocklists do gets paid from its own share of emission. The public lists decide who was right, seven days later. No validator opinion is involved.

**Status, 25 December 2026:** the pool is switched on in the NetUID 682 validator (every public round from epoch 48 carries it), and no miner has earned from it yet. Rounds up to epoch 141 ran under the first rule, which burned the 30% nobody earned. The rule below has applied since epoch 142, so an unused pool no longer changes the weights.

## Why we added it

The probe score pays for answering well, not for finding anything. We simulated 20,000 rounds with the scoring code and two equal home miners. When 0.86% of sites hide, a miner that finds every hidden site earned `1.0009x` what a miner that finds none earned. With two idle miners against one finder and no TLSNotary proof, the finder earned `0.993x`. The simulation left out canary rounds.

With this pool the same finder, if it is right on 10 of 20 names a day, earns about `1.78x`.

## One round

A round is one UTC day and closes at `06:00`.

| Step | Who | What happens |
| :--- | :--- | :--- |
| Commit | Miner | Writes the round, the number of sites and a SHA-256 on chain. The sites stay secret, so nobody can copy them |
| Reveal | Miner | Attaches the list to its signed probe answers after the deadline |
| Resolve | Public lists | Seven days later a site is a **hit** if MetaMask or Scam Sniffer listed it in between, otherwise a **miss** |
| Pay | Validator | Pays the pool in proportion to net hits over the last 14 rounds |

## Rules and what each one stops

| Rule | Stops |
| :--- | :--- |
| A site already listed at the deadline is void | Copying a public list |
| The commitment states the number of sites. A hidden or altered list counts as that many misses | Showing only the lucky guesses |
| The first round to name a site owns it, and miners in the same round split one hit | Copying another miner after its reveal, or with a second hotkey |
| A miss costs a third of a hit | Naming everything |
| Pay starts at 20 resolved sites with the 95% lower bound of the hit rate at `25%` or more | Guessing, also when spread over many hotkeys |
| Only sites with their own domain count, by the [Public Suffix List](../subnet/data/public_suffix_list.dat) | Planting free pages on shared hosts, and naming `co.uk` to collect every new site below it |
| A list entry for a popular real site counts as a miss | Profiting from a list's mistakes |
| At most 200 sites per round | Flooding |

The pool is up to `30%` of the miners' emission and pays in full at 100 net hits in the window. It takes only what was earned: with no net hits the weights do not change, so the pool costs nothing while nobody uses it. Until 25 December 2026 the unearned part was burned.

## Tested on real list history

We replayed 143 rounds, 27 July to 16 December 2026, on daily snapshots of both lists. On average `427.2` new sites with their own domain were listed each day. A guesser could only use names that were public that day.

| Strategy | Hits | Misses | Hit rate | Share of the pool earned |
| :--- | ---: | ---: | ---: | ---: |
| Copies the public lists | `0` | `0` | none, all void | `0%` |
| Guesses other endings (`.com`, `.xyz`, ...) | `65` | `28,441` | `0.2%` | `0%` |
| Guesses the next number in a name | `267` | `20,913` | `1.3%` | `0%` |
| Same guesses, split over 20 hotkeys | `267` | `20,913` | `1.3%` | `0%` |
| *Simulated* scout, 10 of 20 right each day | `1,421` | `1,430` | `49.8%` | `92.4%` |
| Copies that scout one day later | `0` | `1,420` | `0%` | `0%` |
| *Simulated* scout, 2 of 4 right | `286` | `286` | `50.0%` | `18.7%` |
| *Simulated* scout, 4 of 20 right | `569` | `2,288` | `19.9%` | `0%` |

The simulated scouts are told future listings. They show what the rules pay for a given skill. They do not show that a miner has it.

File: [`early_warning_replay.json`](../artifacts/real_world/early_warning_replay.json). Reproduce it with the snapshots from [real-world evidence, section 1](real-world-evidence.md#1-the-free-blocklists-do-not-cover-each-other):

```bash
python -m scripts.ops.early_warning replay --manifest artifacts/real_world/blocklist_manifest.json --snapshots /tmp/snapshots
```

## Can free phishing feeds earn it?

No. We checked on 25 December 2026, because a miner that only forwards someone else's free feed should not be paid as a finder. We took every name the feeds published before each day's deadline that was on neither list yet, over 144 rounds from 27 July to 17 December 2026.

| Source | Names kept | Listed within 7 days, first half | Second half |
| :--- | :--- | ---: | ---: |
| OpenPhish public feed | all | `36` of `5,794` (`0.6%`) | `28` of `4,940` (`0.6%`) |
| OpenPhish public feed | crypto brand or word | `11` of `206` (`5.3%`) | `7` of `137` (`5.1%`) |
| Phishing.Database, active list | all | `0` of `312` | `10` of `558` (`1.8%`) |
| Phishing.Database, active list | crypto brand or word | `0` of `6` | `8` of `20` (`40%`, all from one batch) |
| Phishing.Database, submissions | all | `1` of `316` (`0.3%`) | `29` of `712` (`4.1%`) |
| Phishing.Database, submissions | crypto brand or word | `0` of `7` | `18` of `39` (`46%`) |

We picked the best filter on the first half and read the second half once: `4` hits and `109` misses, so no pay. No filter on any source reached the 20 resolved sites and the `25%` lower bound in any 14-round window, so none earned a share. OpenPhish had shown only `0.3%` of the newly listed sites before MetaMask or Scam Sniffer did.

The two Phishing.Database rows with a crypto word look good but are not a result. We saw them after opening the second half, and the names come in small batches. The submissions row never had more than 15 resolved names in a window. Earning the pool takes a source of your own, such as pages found by probing. We have not shown one yet.

File: [`early_warning_sources.json`](../artifacts/real_world/early_warning_sources.json). It applies the limit of 200 sites per round, which the table does not. Research scripts, pinned snapshots and daily counts: [commit `a519fc1`](https://github.com/wakhidpangestu/vantage-subnet/tree/a519fc1feee6160fb81bd08b4aeb80c0dd1bed2d/scripts/ops/early_warning_sources).

## Known limits

- **Planted domains.** A miner can register a bad domain, commit it, and report it to a list. Each hit then costs a domain and a list reviewer's approval. One net hit pays up to `4.2%` of one day of miner emission in total, so on a subnet that pays miners more than a few hundred dollars a day this could be profitable. It is harmless on testnet. Before mainnet, a hit needs a second signal that the miner does not control, such as stolen funds on chain.
- **A real threat can miss.** A list may take longer than seven days or never add the site. Reporting the site to the lists is allowed and useful, because it protects their users too.
- **Scam Sniffer's public list is seven days late by design**, so most hits will come from MetaMask.
- **The hit rate a skilled miner can reach is unknown.** We will publish it from live rounds, also if it is zero.
- **One validator reads the commitments.** They are on chain and the lists are public, so anyone can check a settlement, but nobody else does yet.

## Run it

Miner, once a day before `06:00` UTC. `vantage-join` reads the same folder and attaches the reveals. For `vantage-miner` and the Rust miner, set `VANTAGE_EARLY_WARNING_DIR` to it. Keep the folder: a commitment whose list is lost counts as all misses.

```bash
python -m scripts.ops.early_warning commit --dir .vantage_runtime/early_warning --sites sites.txt \
  --wallet-name vantage-miner --wallet-hotkey default --submit
```

Without `--submit` it prints the commitment and sends nothing.

Validator: install the timers, then add one option to the validator and restart it. The timers alone pay nobody.

```bash
sudo scripts/deploy/early-warning.sh --python "$PWD/.venv/bin/python" --user <validator user>
vantage-validator ... --early-warning-dir .vantage_runtime/early_warning --round-log-dir .vantage_runtime/rounds
```

The timers run `watch` every five minutes and `settle` daily at 06:20 UTC. The option is safe to switch on right away: no weight moves until a miner earns credit. That takes at least seven days, because a round settles a week after it closes.

`settlement.json` lists every settled round, the commit and SHA-256 of each list snapshot, and the credit per hotkey. The round log records its hash and the credit used, so `scripts.ops.recompute_round` still reaches the same weights.

Code: [`subnet/early_warning.py`](../subnet/early_warning.py), [`scripts/ops/early_warning.py`](../scripts/ops/early_warning.py). Tests: [`test_early_warning.py`](../tests/unit/core/test_early_warning.py).
