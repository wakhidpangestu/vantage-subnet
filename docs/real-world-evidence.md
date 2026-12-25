# Real-World Evidence

Measured on 23 and 25 December 2026 on live data. Every number here comes from a file in [`artifacts/real_world/`](../artifacts/real_world/), and the scripts that made them are in this repository.

| Question | Result |
| :--- | :--- |
| Is one free blocklist enough? | No. MetaMask's list covers `27.3%` of all listed domains, Scam Sniffer's public list `75.5%` |
| Do the lists catch up with each other? | Mostly not. `89.6%` of new MetaMask domains never reached Scam Sniffer's public list |
| Do phishing sites hide from datacenters? | Few of the listed ones do: `6` of `696` live sites (`0.86%`, 95% CI `0.40%` to `1.87%`) |
| Does the page detector recognise real phishing pages? | Few of them: `13.0%` of `685` readable listed pages (`6.3%` before 25 December), with `0` of `334` popular and `3` of `261` crypto sites flagged by mistake |
| Can the domain name alone warn earlier? | Partly. It flags `51.9%` of domains MetaMask added in the following ten days, and `0.08%` of popular sites |

## 1. The free blocklists do not cover each other

We took one snapshot a day of MetaMask `eth-phishing-detect` and Scam Sniffer `scam-database` from 26 July to 23 December 2026, `151` days.

- Together they list `466,487` domains. Only `11,431` are on both.
- MetaMask added `84,255` domains that we could follow for at least 30 days. Scam Sniffer's public list already had `1,234`, added `7,493` later (7 days later at the median) and never had `75,528`.
- Scam Sniffer added `13,701`. MetaMask never had `4,731` of them (`34.5%`).

A wallet that reads one list misses what the other one knows. Vantage reads both on every check.

**Limits.** Scam Sniffer publishes its public list seven days late by design, and its paid API is not measured here. A listing is a claim by the list, not proof.

Reproduce it. The manifest pins every snapshot by commit and SHA-256:

```bash
python -m scripts.ops.blocklist_study download --manifest artifacts/real_world/blocklist_manifest.json --dir /tmp/snapshots
python -m scripts.ops.blocklist_study report --manifest artifacts/real_world/blocklist_manifest.json --dir /tmp/snapshots --out gap.json
```

Files: [`blocklist_gap.json`](../artifacts/real_world/blocklist_gap.json), [`blocklist_manifest.json`](../artifacts/real_world/blocklist_manifest.json).

## 2. The lists also name real sites

Scam Sniffer's public list contained `44` sites from Chrome's top 100,000, including `www.bing.com` and `coinpaprika.com`. Blocking every entry would break real browsing. When Scam Sniffer alone lists a popular site, Vantage answers `REVIEW_DISPUTED_LISTING` instead of blocking. A MetaMask listing always blocks.

File: [`popular_sites_on_blocklists.json`](../artifacts/real_world/popular_sites_on_blocklists.json).

## 3. How many listed phishing sites hide from datacenters

We fetched `1,500` freshly listed phishing sites twice from a home connection and twice from an Azure virtual machine. Both are in Indonesia, so the kind of network is the main difference. `696` sites were live at home.

- `6` sites (`0.86%`, 95% CI `0.40%` to `1.87%`) showed the home visitor their page and sent the datacenter to `google.com`. One imitated Anthropic and two offered a Porsche NFT claim.
- The script first counted `10` (`1.44%`). Four were Blogspot pages where Google rate-limited the datacenter, which is not cloaking. We removed them after seeing the result, so both numbers are in the file. The script now excludes that case.
- In a control group of `300` popular sites, `0` of `219` live ones met the same rule.

**What this means.** Cloaking by network is real, but it is rare among sites that are already listed. That is why the public-list check and the domain model come first, and the home-against-datacenter comparison is for sites nobody has listed.

**Limits**

- Every target was already on a list. Sites that hide well are less likely to be there, so the share among unlisted sites may be higher. We have not measured it.
- Plain HTTP only. Sites that cloak in JavaScript are missed.
- One country and one home connection. The six sites may come from about three operators.
- Vantage's page detector did not flag the HTML of these pages as harmful. The study found them by where the datacenter was sent. The validator now records the same signal as a lead for a person to review ([`operations.md`, section 7b](operations.md#7b-review-sites-that-send-the-datacenter-elsewhere)). It has not found a live site yet.

File: [`field_study.json`](../artifacts/real_world/field_study.json). Method: [`operations.md`, section 8](operations.md#8-field-study-how-many-sites-hide-from-datacenters).

## 4. The domain model, tested on later domains

The model scores a domain name. It was trained on lists up to 13 December and tested on domains added after that, and on real sites it had not seen.

| Test set | Old model | Current model |
| :--- | :---: | :---: |
| New MetaMask domains flagged (`4,147`) | `76.8%` | `51.9%` |
| New Scam Sniffer domains flagged (`2,064`) | `28.0%` | `13.5%` |
| Real crypto sites wrongly flagged | `31%` | `1.5%` of `650` |
| Popular sites wrongly flagged | `8.5%` | `0.08%` of `100,000` |

The old model caught more because it flagged almost a third of real crypto sites. Tuned to the same 1% error on crypto sites, it catches `36%` and `7.8%`.

**Limits.** The current model still flags `11` of `20` leading DeFi sites on name alone, so the product checks a list of known sites first. A score only ever gives a caution, never a block. Two model settings were chosen on the same test window, so expect slightly lower numbers on later domains.

Files: [`origin_model.json`](../artifacts/real_world/origin_model.json), [`origin_model_previous.json`](../artifacts/real_world/origin_model_previous.json), training script [`train_domain_classifier.py`](../scripts/ml/train_domain_classifier.py).

## 5. How many real phishing pages the page detector recognises

Until 25 December 2026 we had only tested the page detector on patterns we wrote ourselves. We then ran it on real pages from the MetaMask, Scam Sniffer and OpenPhish lists.

The first run was poor: it flagged about one readable page in ten. Most kits are copies of the real site, and the copy still names the original: in a "saved from" comment, in its canonical address, or in its links. We added rules for that, froze them, and ran them once on sites that were in none of our earlier lists.

| Test set, sites not used before | Old detector | New detector |
| :--- | :---: | :---: |
| Listed phishing pages flagged (`685` readable) | `6.3%` | `13.0%` (95% CI `10.7%` to `15.7%`) |
| Popular sites wrongly flagged (`334`) | `0` | `0` |
| Crypto project sites wrongly flagged (`261`) | `3` | `3` |

**What this means.** The detector now finds twice as many, and it still misses most of them. The public lists and the domain model do most of the work of the product. On the data we used to choose the rules the new detector reached `20.0%`; the lower test number is the one that counts.

**Limits**

- A listed site is not always still a phishing page. This is a share of listed readable pages, not of confirmed phishing pages.
- The hosts are new, but they come from the same lists, so one campaign can be in both sets.
- Plain HTTP from a datacenter. Pages that need JavaScript are counted apart (`13` of `90` flagged), and sites that hide from datacenters are not in the test.
- Not every listed page is a crypto trick. In the scan we used to choose the rules, `137` of `489` readable pages were copies of one video streaming spam page without a crypto word.
- We also tried a text classifier and a mix of the domain model with page words on that scan. Neither is used: both would accuse real crypto projects for a few points more.
- One known false alarm from the earlier scan is not fixed: a crypto site that calls `eth_sendTransaction` in its own page code.

File: [`page_recall.json`](../artifacts/real_world/page_recall.json), script [`page_recall.py`](../scripts/ops/page_recall.py). The scans hold phishing HTML and stay private.

## 6. What the product does with this

`GET https://vantage-subnet.vercel.app/api/check?url=<site>` needs no key and runs on the portal, so it keeps working when the subnet's machines are off. The Chrome extension, the Telegram bot and the portal use it.

| Verdict | Meaning | Extension |
| :--- | :--- | :--- |
| `BLOCKED_PUBLIC_BLOCKLIST` | On MetaMask's or Scam Sniffer's list | Blocks wallet requests |
| `REVIEW_DISPUTED_LISTING` | Only Scam Sniffer lists it and it is a popular site | Warns |
| `CAUTION_LOOKALIKE_DOMAIN` | On neither list, but the name looks like listed phishing | Warns |
| `UNKNOWN_UNSCANNED` | On neither list and no miner has opened it | Says it is not confirmed safe |

It never answers "safe".
