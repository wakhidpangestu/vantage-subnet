# Miner Guide

Cross-references: [README](../README.md) | [Mechanism](mechanism.md) | [Configuration](configuration.md) | [Limitations](LIMITATIONS.md)

Run a Vantage miner on Bittensor testnet (NetUID 682) from a home or mobile connection. You need no GPU. A datacenter VM works too, but its scores are multiplied by `0.25` instead of `1.0`.

Before you start:

- The validator runs since **Dec 23, 2026** and is planned to run to Jan 23, 2027. You can register and start answering challenges now.
- Testnet TAO and testnet alpha have no market value.
- Your node will open suspicious URLs. It only sends read-only requests, never signs anything and blocks private addresses, but the request leaves from your IP. Read [Security and acceptable use](../.github/SECURITY.md) first.
- Use a new wallet made for this. Never put a mainnet coldkey on a mining machine.

## 1. Install

You need Python `3.10+` and git.

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[subnet,browser]"
playwright install chromium
```

Without Chromium the miner still answers with a plain HTTP fetch, but it misses pages that need JavaScript.

## 2. Create a wallet and register

```bash
btcli wallet create -w vantage-miner -H default
btcli subnets burn-cost 682 -n test
btcli subnets register --netuid 682 -n test -w vantage-miner -H default
```

Registration is paid in testnet TAO, which you can ask for in the Bittensor Discord.

## 3. Start mining

```bash
vantage-join --check   # look, change nothing
vantage-join           # mine
```

It opens the hotkey made in step 2, finds your UID on chain and your region and provider from your IP address, checks the relay, and says what to fix if something is missing. It asks `ipinfo.io` for the region and provider; pass `--region` and `--asn` to skip that. On a phone hotspot or SIM router, add `--mobile`.

- **No open port is needed.** The miner fetches its work from a relay, so it runs behind CGNAT and on mobile connections.
- **Your keys stay on your machine.** The hotkey signs locally, and the coldkey is never used.
- **You need nobody's approval.** The relay takes the list of registered hotkeys from the validator. That list is refreshed once per round, so for about 20 minutes after you register you can see `relay answered 401`. The miner keeps trying by itself.
- **Your miner opens real phishing pages.** That is the job. It only reads them: it submits nothing and holds no browser wallet. The owner of such a page sees your IP address, and with Chromium installed the page's scripts run in a separate headless browser. Do not mine from a network where such visits are not allowed.
- **Covered countries today:** Indonesia, Singapore, Brazil, Germany and the United States. From anywhere else `vantage-join` stops, because a miner must not claim a region it is not in.

## 4. Other ways to run

**With an open port.** Forward TCP `8091` to the machine and start `vantage-miner`. The validator then calls you directly:

```bash
vantage-miner --mode bittensor --network test --netuid 682 \
  --wallet-name vantage-miner --wallet-hotkey default \
  --uid <YOUR_UID> --region <REGION> --asn <YOUR_ASN> --asn-tier residential \
  --host 0.0.0.0 --port 8091 --external-ip <YOUR_PUBLIC_IP>
```

It publishes its address on chain and accepts only signed requests from validators that hold a permit. Leave `--allow-open` and `--allow-local-canary` off: both are for local demos.

**With the Rust miner.** It uses less memory, needs Rust `1.100` or newer, and has no browser of its own:

```bash
cargo build --release --manifest-path rust/Cargo.toml -p vantage-cli

export VANTAGE_MINER_SR25519_SEED_HEX=<hotkey secretSeed, hex>
./rust/target/release/vantage miner \
  --uid <YOUR_UID> --region <REGION> --asn <YOUR_ASN> --asn-tier residential \
  --allowed-hotkeys 5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq --require-btauth \
  --relay-url https://48-193-41-41.sslip.io
```

The seed is the `secretSeed` field of your **hotkey** file. Send it to nobody. The address after `--allowed-hotkeys` is the public hotkey of the validator (UID 0).

**Do not set `--ip-prefix-hash`.** Before 25 December 2026 both miners sent a placeholder there by default. The validator compares it with the address it sees, so every blind canary failed and the score went back to `0`. Update if your copy is older.

## 5. What you are paid for

```text
score = (0.35 detection + 0.25 location + 0.20 consensus and novelty + 0.10 evidence + 0.10 speed)
        x network tier x Sybil decay
```

| Do | Because |
| :--- | :--- |
| Return the page exactly as you saw it | The validator parses your evidence itself. A fabricated page fails a blind canary and resets your score to `0` |
| Use one hotkey per connection | Hotkeys on the same IP prefix split one score, and the split is then squared |
| Stay online | A new UID starts at `0` and gains 20% of its round score per round |
| Mine from a network nobody else covers | Two networks that agree are worth more than one alone, and uncovered regions are what the subnet lacks |

Speed matters little: any answer under 800 ms already gets full speed credit.

**Report what you see.** About a quarter of the pages are hidden tests. Your pay is multiplied by how well you name them, so answering "clean" every time earns nothing. A new miner is paid at half rate until it has seen three threats and one clean page.

A second source of income is open and nobody has earned from it yet: name phishing sites before MetaMask or Scam Sniffer list them and share up to 30% of miner emission. The [early-warning guide](early-warning.md) has the rules and the daily command. `vantage-join` attaches your lists by itself.

## 6. Check that it works

```bash
btcli subnets show 682 -n test
```

| Symptom | Likely cause |
| :--- | :--- |
| No requests arrive | The validator is paused, the port is not reachable from outside, or your first round after registering has not come yet |
| `401` in the log | The caller is not a permitted validator, or your clock is more than 60 seconds off. From the relay: you registered minutes ago, or the seed belongs to another hotkey |
| `403` from the relay | The UID belongs to another hotkey now. Run `vantage-join --check` |
| Score stays at a quarter of what you expect | Your IP is in a datacenter range, or a VPN is on |
| Score is `0` | A canary failed, or answers arrive after the deadline. Check that your copy is newer than 25 December 2026 |
| `active = False` on chain | Normal for miners: only weight setting updates that flag |
