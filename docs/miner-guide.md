# Miner Guide

Cross-references: [README](../README.md) | [Mechanism](mechanism.md) | [Configuration](configuration.md) | [Limitations](LIMITATIONS.md)

Run a Vantage miner on Bittensor testnet (NetUID 682) from a home or mobile connection. You need no GPU. A datacenter VM works too, but its scores are multiplied by `0.25` instead of `1.0`.

Before you start:

- The validator runs since **Dec 23, 2026** and is planned to run to Jan 23, 2027. You can register and start answering challenges now.
- Testnet TAO and testnet alpha have no market value.
- Your node will open suspicious URLs. It only sends read-only requests, never signs anything and blocks private addresses, but the request leaves from your IP. Read [Security and acceptable use](../.github/SECURITY.md) first.
- Use a new wallet made for this. Never put a mainnet coldkey on a mining machine.

## 1. Install

You need Python `3.10+` and git. Rust (`1.100` or newer) is needed only for the no-open-port setup in step 4.

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[browser]" "bittensor>=11.3.11,<12"
playwright install chromium
```

Without Chromium the miner still answers with a plain HTTP fetch, but it misses pages that need JavaScript.

## 2. Create a wallet and register

```bash
btcli wallet create -w vantage-miner -H default
btcli subnets burn-cost 682 -n test
btcli subnets register 682 -n test -w vantage-miner -H default
btcli subnets show 682 -n test
```

Registration is paid in testnet TAO, which you can ask for in the Bittensor Discord. The last command lists the subnet: find your hotkey and note its **UID**.

## 3. If your router can forward a port

Forward TCP `8091` to the machine, then start the miner:

```bash
vantage-miner --mode bittensor --network test --netuid 682 \
  --wallet-name vantage-miner --wallet-hotkey default \
  --uid <YOUR_UID> --region <REGION> --asn <YOUR_ASN> --asn-tier residential \
  --host 0.0.0.0 --port 8091 --external-ip <YOUR_PUBLIC_IP>
```

- `--region` is where the connection really is, for example `APAC-ID`, `LATAM-BR` or `EU-DE`. The validator checks the claim, and a false one scores `0.0`.
- `--asn` is your provider's network number. `curl -s https://ipinfo.io/org` prints it.
- The miner publishes its address on chain and accepts only signed requests from validators that hold a permit. Leave `--allow-open` and `--allow-local-canary` off: both are for local demos.

## 4. If you are behind CGNAT or cannot open a port

Most mobile and many home connections cannot accept inbound traffic. The Rust miner can pull work from a relay instead:

```bash
cargo build --release --manifest-path rust/Cargo.toml -p vantage-cli

export VANTAGE_MINER_SR25519_SEED_HEX=<hotkey secretSeed, hex>
./rust/target/release/vantage miner \
  --uid <YOUR_UID> --region <REGION> --asn <YOUR_ASN> --asn-tier residential \
  --allowed-hotkeys 5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq --require-btauth \
  --relay-url https://48-193-41-41.sslip.io
```

The seed is the `secretSeed` field of your **hotkey** file. Keep it on your machine and send nobody the seed; the coldkey is never needed here. The address after `--allowed-hotkeys` is the public hotkey of the validator (UID 0).

You need nobody's approval. The relay takes the list of registered hotkeys from the validator and lets yours pull the work of your own UID. That list is refreshed once per round, so for about 20 minutes after you register the log can show `relay pull HTTP 401`. The miner keeps trying by itself.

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

A second source of income is built but not live yet: name phishing sites before MetaMask or Scam Sniffer list them and share up to 30% of miner emission. The [early-warning guide](early-warning.md) has the rules and the daily command. The Rust relay miner cannot take part yet.

## 6. Check that it works

```bash
btcli subnets show 682 -n test
```

| Symptom | Likely cause |
| :--- | :--- |
| No requests arrive | The validator is paused, the port is not reachable from outside, or your first round after registering has not come yet |
| `401` in the log | The caller is not a permitted validator, or your clock is more than 60 seconds off. From the relay: you registered minutes ago, or the seed belongs to another hotkey |
| `403` from the relay | `--uid` is not the UID of your hotkey |
| Score stays at a quarter of what you expect | Your IP is in a datacenter range, or a VPN is on |
| Score is `0` | Region claim does not match your IP, a canary failed, or answers arrive after the deadline |
| `active = False` on chain | Normal for miners: only weight setting updates that flag |
