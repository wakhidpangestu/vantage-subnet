# Configuration reference

Cross-references: [README](../README.md) | [Operations](operations.md) | [Architecture](architecture.md) | [Mechanism](mechanism.md) | [Economics](economics.md)

Every environment variable the Vantage code reads, grouped by component. The list was generated
from the source (`api/`, `subnet/`, `scripts/`, `rust/crates/`, `clients/`, `web/src/`,
`scripts/deploy/`) and checked by hand. `.env.example` holds a starter set; anything not set there falls
back to the default below.

"Used by" names the component that reads the variable: `py-gw` is the FastAPI gateway
(`api/server.py`), `rs-gw` is the Rust Axum gateway (`vantage gateway`, the production image),
`py-subnet` is the Python miner and validator (`subnet/`), `rs-cli` is the `vantage` binary.
Flags are on when set to `1`, `true` or `yes`.

Secrets (anything named `*_SECRET`, `*_SEED_HEX`, `*_API_KEY(S)`) belong in an untracked `.env`
or your secret store, never in git.

## Gateway: storage, caching and network identity

| Variable | Used by | Default | Purpose |
| --- | --- | --- | --- |
| `VANTAGE_DB_PATH` | py-gw, rs-gw, py-subnet | `vantage.db` | SQLite (WAL) file for scans, feed, API keys and metering. |
| `VANTAGE_NETUID` | py-gw, rs-gw, py-subnet | unset (`/health` shows `null`) | Subnet id reported by `/health` and telemetry (682 on Finney testnet). |
| `VANTAGE_VALIDATOR_STATE_PATH` | py-gw, rs-gw | unset | Validator state JSON the gateway reads for live miner telemetry. Without it `/v1/telemetry` serves a labeled `synthetic_cohort` local fallback (refused when `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`). |
| `VANTAGE_SCAN_CACHE_TTL_S` | py-gw, rs-gw | `600` (1..86400) | Cache lifetime of a cloaked or suspicious scan. |
| `VANTAGE_CLEAN_SCAN_CACHE_TTL_S` | py-gw, rs-gw | `60` (1..3600) | Cache lifetime of a clean scan (short, so a site that turns malicious is rescanned soon). |
| `VANTAGE_DISABLE_SYNTHETIC_FALLBACK` | py-gw, rs-gw, web | off | Refuse synthetic (simulated) scans and simulated feed items. Required in production mode. |
| `VANTAGE_CANARY_HOSTS` | py-gw, rs-core | empty | Comma list of extra hostnames treated as the local canary. |
| `VANTAGE_ALLOW_LOCAL_CANARY` | py-gw, rs-gw | off | Allow probes to the local canary on loopback (demo and tests only). |
| `VANTAGE_ALLOW_LOOPBACK_PORTS` | py-gw, rs-gw, py-subnet | empty | Comma list of loopback ports the SSRF guard lets through (for a local RPC such as anvil on 8545). Leave empty in production. |
| `VANTAGE_VERIFIED_ORIGINS` | py-subnet, rs-core | empty | Extra comma-separated domains treated as verified DeFi origins (never reported as threats). |

## Gateway: security, auth and rate limits

| Variable | Used by | Default | Purpose |
| --- | --- | --- | --- |
| `VANTAGE_PRODUCTION_MODE` | py-gw, rs-gw | off | Fail closed at startup unless the security invariants hold (API keys required, explicit CORS, synthetic fallback off, no local canary, bound miner endpoints). |
| `VANTAGE_REQUIRE_API_KEY` | py-gw, rs-gw | off | Reject requests without a valid `X-API-Key`. With an empty key list the gateway answers 503. |
| `VANTAGE_API_KEYS` | py-gw, rs-gw | empty | Comma list of accepted static API keys (issued demo keys live in the database). |
| `VANTAGE_CORS_ORIGINS` | py-gw, rs-gw | `*` when empty | Comma list of allowed browser origins. Always set it for a shared deployment. |
| `VANTAGE_RATE_LIMIT_PER_MIN` | py-gw, rs-gw | `60` | Write and scan requests per minute per key or client. |
| `VANTAGE_READ_RATE_LIMIT_PER_MIN` | py-gw, rs-gw | `180` | Read requests (`/v1/check`, `/v1/feed`, `/v1/merkle/*`, `/mcp`) per minute per client. |
| `VANTAGE_DEMO_HOST_RATE_LIMIT_PER_MIN` | py-gw | 3 x `VANTAGE_RATE_LIMIT_PER_MIN` | Per-host cap in open demo metering mode. |
| `VANTAGE_KEY_ISSUE_RATE_LIMIT_PER_MIN` | py-gw, rs-gw | `10` | How many demo API keys one client can issue per minute (`POST /v1/keys`). |
| `VANTAGE_TRUST_REVERSE_PROXY` | py-gw, rs-gw | off | Read the client IP from proxy headers. Only behind a proxy you control. |
| `VANTAGE_TRUSTED_PROXIES` | py-gw, rs-gw, witness | empty | Comma list of proxy IPs or CIDRs whose forwarding headers are trusted. |
| `VANTAGE_TRUST_X_FORWARDED_FOR` | witness (rs, py) | off | Let the egress witness read `X-Forwarded-For`. |

## Gateway: miners, consensus and witnesses

| Variable | Used by | Default | Purpose |
| --- | --- | --- | --- |
| `VANTAGE_MINER_ENDPOINTS` | py-gw, rs-gw | empty | Comma list `uid@url` or `uid\|ed25519:<64hex>@url` of miners the gateway queries for live consensus scans. rs-gw also takes `uid\|<ss58>@url`, and `uid\|<ss58>@relay+https://<relay>` for a miner behind the CGNAT relay. See [public scans through testnet miners](operations.md#public-scans-through-testnet-miners). |
| `VANTAGE_MINER_BINDINGS` | py-gw, rs-gw | empty | Same as above as a JSON array of `{"uid", "endpoint", "hotkey"}`. |
| `VANTAGE_HMAC_SECRET` | py-gw, rs-gw, py-subnet, rs-cli | empty | Shared secret for HMAC-signed miner responses (local and demo setups; production uses Ed25519 hotkeys). |
| `VANTAGE_VALIDATOR_CALLER_SEED_HEX` | py-gw, rs-gw, rs-cli | empty | 32-byte hex seed of the Ed25519 caller key the gateway or validator signs miner requests with. |
| `VANTAGE_GATEWAY_SR25519_SEED_HEX` | rs-gw | empty | 32-byte hex seed of the gateway's own Bittensor hotkey. When set, every bound miner is called with `btauth/1` and needs an SS58 hotkey in its binding. Use a separate hotkey, never a copy of the validator's. |
| `VANTAGE_MINER_SCANS_PER_MIN` | rs-gw | `30` | Public scans per minute handed to miners, over all callers together. Past the limit the gateway answers alone (`single_host_canary`). `0` turns miner scans off. |
| `VANTAGE_CALLER_HOTKEY` | rs-cli | derived from the seed | Override the caller hotkey string sent to miners. |
| `VANTAGE_WITNESS_SECRET` | py-gw, rs-gw, py-subnet, witness | empty | Shared secret for signed egress-witness attestations. |
| `VANTAGE_RUNTIME_WITNESS_SECRET` | py-gw, rs-gw, py-subnet | empty | Secret for runtime (Tier-1/Tier-2 sandbox) witness attestations. |
| `VANTAGE_RUNTIME_WITNESS_PUBKEYS` | py-gw, rs-gw | empty | Comma list of trusted runtime witness public keys (asymmetric alternative to the secret). |
| `VANTAGE_REQUIRE_RTT_ATTESTATION` | py-subnet, rs-cli | off (`1` in the compose files) | Require a signed RTT attestation before a miner's region claim counts. |
| `VANTAGE_REQUIRE_RTT` | py-subnet | off | Alias of `VANTAGE_REQUIRE_RTT_ATTESTATION` for the Python validator. |
| `VANTAGE_RTT_WITNESS_SECRET` | py-subnet | empty | Secret the Python validator uses to check RTT witness signatures. |
| `VANTAGE_EGRESS_WITNESS_URL` | py-subnet | empty | Egress witness the Python validator asks to confirm a miner's real exit IP. |
| `VANTAGE_DISCOVERY_BLOCKLIST` | py-subnet | unset (novelty stays `0.5`) | Blocklist snapshot from `python -m subnet.discovery_baseline`, used to grade new findings. Same as `--discovery-blocklist`. |
| `VANTAGE_ROUND_LOG_DIR` | py-subnet | unset (no logs) | Directory for one public round log per epoch. Same as `--round-log-dir`. |
| `VANTAGE_ALLOW_UNCORROBORATED_SYNC` | py-subnet | off | Let the validator sync single-miner (uncorroborated) malicious findings to the gateway. Off keeps only quorum-backed findings. |

## Pre-click simulation and the on-chain registry

| Variable | Used by | Default | Purpose |
| --- | --- | --- | --- |
| `VANTAGE_SIMULATION_RPC_URL` | py-gw, rs-gw | empty (static analysis only) | EVM RPC used to `eth_call`-simulate a transaction in `/v1/guard` and `/v1/rpc`. |
| `VANTAGE_TLSN_BIN` | rs-gw, rs-miner, rs-validator, py-validator | empty (TLSNotary off) | Path to the `vantage-tlsn` binary (`cargo build --release --manifest-path rust/tlsn-witness/Cargo.toml`): the gateway's `POST /v1/witness/tlsn/verify` and the validator verify presentations with it, the miner proves with it. |
| `VANTAGE_TLSN_NOTARY_KEYS` | rs-gw, rs-validator, py-validator | empty (TLSNotary off) | Comma-separated SEC1-compressed secp256k1 notary public keys (hex) whose attestations are accepted. On a validator this also turns on TLSN scoring for https targets: Q_evid 1.0 with a matching witness, 0.5 without one, response failed for a forged or mismatched one. Print a notary's key with `vantage-tlsn notary`. |
| `VANTAGE_TLSN_NOTARY_ADDR` | rs-miner | empty (no witnesses) | `host:port` of the validator's `vantage-tlsn notary`; with `VANTAGE_TLSN_BIN`, the miner notarizes every https target (nonce in `X-Vantage-Nonce`) into `result.tlsn_witness`. |
| `VANTAGE_CLUSTER_EXTRA_TARGETS` | rs-cluster | empty | Up to 4 comma-separated https URLs every local-cluster miner also probes in its own region, to exercise real TLS targets such as TLSNotary witnesses. |
| `VANTAGE_SOLANA_SIMULATION_RPC_URL` | rs-gw | empty (no Solana execution) | Solana JSON-RPC the Rust gateway forks accounts from to execute `solana_signTransaction` / `solana_signAllTransactions` / `solana_signAndSendTransaction` wire transactions in LiteSVM. Must pass the public-host SSRF check. Some public nodes refuse `getMultipleAccounts` above about 10 keys; requests are batched by 10. |
| `VANTAGE_SIMULATION_FAIL_CLOSED` | py-gw, rs-gw | off | Block the transaction when the simulation RPC cannot be reached. |
| `VANTAGE_EVM_RPC_URL` | rs-gw, py-subnet | empty | RPC of the chain that hosts `VantageThreatRegistry` (chain 945: `https://test.chain.opentensor.ai`). |
| `VANTAGE_REGISTRY_ADDRESS` | rs-gw, py-subnet | empty | Registry address. Live chain 945 deployment: `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`. With both set, `/v1/check` and `/v1/guard` block origins flagged on-chain. |
| `VANTAGE_EVM_RPC_TIMEOUT_S` | py-subnet | `2.0` | Timeout for registry `eth_call`s. |

## Miner, relay and browser runtime

| Variable | Used by | Default | Purpose |
| --- | --- | --- | --- |
| `VANTAGE_ALLOWED_HOTKEYS` | rs-cli miner, witness | empty | Comma list of validator hotkeys a miner (or witness) accepts requests from. Empty means no caller is accepted unless `--allow-open`. |
| `VANTAGE_MINER_KEYPAIR_SEED_HEX` | rs-cli miner | empty | 32-byte hex seed of the miner's Ed25519 + ML-DSA-65 egress-witness identity (separate from Bittensor sr25519 hotkey auth). |
| `VANTAGE_EARLY_WARNING_DIR` | py miner, rs miner | empty | Folder with this miner's [early-warning](early-warning.md) lists. Lists whose deadline has passed are attached to probe answers. |
| `VANTAGE_PLAYWRIGHT_BRIDGE_URL` | rs miner | empty | Tier-2 browser bridge the Rust miner forwards `playwright_readonly` probes to. |
| `VANTAGE_RELAY_URL` | rs-cli miner, validator | empty | CGNAT relay; the miner pulls work from it instead of binding an inbound port. |
| `VANTAGE_RELAY_MINER_HMAC_SECRET` | rs-cli miner, relay | empty | Secret for miners without a Bittensor hotkey. A miner started with `VANTAGE_MINER_SR25519_SEED_HEX` signs with that hotkey and needs no secret. |
| `VANTAGE_RELAY_VALIDATOR_HMAC_SECRET` | rs-cli relay | empty | Secret validators use to authenticate to the relay. |
| `VANTAGE_RELAY_MINER_HOTKEYS` | rs-cli relay | empty | Comma list of miner hotkeys the relay accepts. |
| `VANTAGE_RELAY_VALIDATOR_HOTKEYS` | rs-cli relay | empty | Comma list of validator hotkeys the relay accepts. |
| `VANTAGE_RELAY_MINER_UID_BINDINGS` | rs-cli relay | empty | Comma list `HOTKEY=UID`: which miner hotkey may serve which UID. |
| `VANTAGE_RELAY_MINER_ROSTER` | rs-cli relay | unset | Path of the validator state JSON. Every hotkey in its `uid_hotkeys` may then pull the work of its own UID, without an entry in the lists above. Same as `--miner-roster`. |
| `VANTAGE_CANARY_BEACON_SECRET` | rs-cli canary and cluster, py validator (`--canary-beacon-secret`) | empty (beacon not checked); `vantage cluster` falls back to a fixed local value | Secret the canary signs its beacon with, so a miner cannot fake a canary visit. Never sent to miners. Always set your own outside a local demo. |
| `VANTAGE_CANARY_PUBLIC_URL`, `VANTAGE_CANARY_PUBLIC_URLS` | py validator | `http://$VANTAGE_EXTERNAL_IP:<port>` | Base URL(s) or wildcard hostname templates (`https://{rand}.canary.example`, `https://*.canary.example`) for blind canary rotation behind a reverse proxy. |
| `VANTAGE_CANARY_TRUST_PROXY`, `VANTAGE_CANARY_TRUSTED_PROXIES` | py canary, rs canary | off, empty | Trust `X-Forwarded-For` / `X-Real-IP` on the canary origin only from loopback or the listed proxy CIDRs so reverse-proxied canaries track real miner egress IPs. |
| `VANTAGE_STRICT_TIER2` | py-subnet, rs-cli | off (`1` when `VANTAGE_PRODUCTION_MODE=1`) | Strict production/benchmark mode: fail closed when Playwright Tier-2 is unavailable on miners and reject HTTP-fallback or synthetic evidence on validators. |
| `VANTAGE_ASN_DB_PATH` | rs-core, py-subnet, witness | unset (built-in ASN rules only) | Optional ASN override database for the datacenter (0.25x) tier check. |
| `VANTAGE_BROWSER_BACKEND` | py-subnet | `playwright` | Tier-2 backend: `playwright` or `lightpanda`. |
| `VANTAGE_LIGHTPANDA_CDP_URL` | py-subnet | empty | CDP endpoint of a Lightpanda instance (for example `ws://127.0.0.1:9222`). |
| `VANTAGE_BROWSER_MAX_CONCURRENCY` | py-subnet | `4` | Browser pages run at once by the browser prober. |
| `VANTAGE_BROWSER_RECYCLE_AFTER` | py-subnet | `32` | Restart a browser after this many probes. |
| `VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2` | py-subnet | off | Fail a Tier-2 probe instead of falling back when Playwright is missing. |
| `VANTAGE_REQUIRE_BROWSER_SANDBOX` | py-subnet, sandbox image | off | Refuse browser probes outside the verified sandbox container. |
| `VANTAGE_REQUIRE_UID_10001` | py-subnet | off | Refuse browser probes unless running as the unprivileged sandbox user. |
| `VANTAGE_SANDBOX_UID` | py-subnet | `10001` | UID the sandbox check expects. |
| `VANTAGE_SANDBOX_MARKER` | sandbox entrypoint, py-subnet | `/tmp/.vantage-sandbox-active` | Marker file the entrypoint writes after it verifies the sandbox. |
| `VANTAGE_SANDBOX_ACTIVE`, `VANTAGE_SANDBOX_VERIFIED` | set by `scripts/deploy/sandbox-entrypoint.sh` | | Do not set by hand: the entrypoint derives them from its own checks. |
| `VANTAGE_SANDBOX_TEST_MODE` | py-subnet | off | Test-only: skip the root-owned-file check of the browser sandbox. |

## Egress witness service

| Variable | Used by | Default | Purpose |
| --- | --- | --- | --- |
| `VANTAGE_WITNESS_REGION` | witness (rs, py) | `GLOBAL` (required by the witness compose file) | Region label the witness signs (for example `APAC-ID`). |
| `VANTAGE_WITNESS_PQC_ENABLED` | witness, compose | `1` | Sign egress-witness attestations with Ed25519 + ML-DSA-65 (witness layer only). |
| `VANTAGE_WITNESS_PQC_SEED_HEX` | rs witness, rs cluster | random per start when `VANTAGE_WITNESS_PQC_ENABLED=1` | 32-byte hex seed of the witness hybrid key. Set it to keep a stable identity across restarts. |
| `VANTAGE_WITNESS_ED25519_SEED_HEX` | py witness | unset (no Ed25519 signature) | 32-byte hex seed of the Python witness's Ed25519 key. |
| `VANTAGE_WITNESS_EPOCH_SALT` | witness (rs, py) | unset | Optional salt mixed into the witness epoch binding. |
| `VANTAGE_CALLER_HMAC_SECRET` | witness, relay | required by the witness compose file | Secret callers use to authenticate to the witness. |
| `VANTAGE_WITNESS_HOST`, `VANTAGE_WITNESS_PORT` | py witness, compose | `127.0.0.1`, `8096` | Bind address of the Python witness. |

## Web app (`web/`, server side unless prefixed `NEXT_PUBLIC_`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `VANTAGE_GATEWAY_URL` | `http://127.0.0.1:8080` | Gateway the `/api/gateway/[...path]` proxy forwards to. HTTPS in production. |
| `VANTAGE_API_BASE`, `VANTAGE_API_URL`, `NEXT_PUBLIC_API_URL` | | Other names for the same target. Precedence: `VANTAGE_API_BASE`, then `VANTAGE_GATEWAY_URL`, then `VANTAGE_API_URL`, then `NEXT_PUBLIC_API_URL`. |
| `VANTAGE_API_KEY` | empty | API key the proxy injects server side when the gateway requires one. |
| `VANTAGE_GATEWAY_API_KEY` | falls back to `VANTAGE_API_KEY` | Key used by the Telegram guard route. |
| `NEXT_PUBLIC_DIRECT_API` | off | `1` lets the browser call the gateway directly instead of through the proxy (needs CORS on the gateway). |
| `VANTAGE_FINNEY_RPC_URL` | `https://test.finney.opentensor.ai` | Subtensor RPC for the NetUID 682 status panel. |
| `VANTAGE_EVM_TESTNET_RPC_URL` | `https://test.chain.opentensor.ai` | EVM RPC for the registry panel. The registry address itself is `REGISTRY_CONTRACT_ADDRESS` in `web/src/lib/testnet-telemetry.mjs`. |

## Telegram bot (`clients/telegram/`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `VANTAGE_GATEWAY_URL` | empty (static guard only) | Gateway the bot asks before answering. |
| `VANTAGE_API_KEY` | empty | Key sent to that gateway. |

## Deployment scripts

| Variable | Used by | Default | Purpose |
| --- | --- | --- | --- |
| `VANTAGE_UPSTREAM` | `scripts/deploy/vps` Caddy | `vantage-gateway:8080` | Upstream Caddy proxies to. |
| `VANTAGE_PUBLIC_HOST` | `scripts/deploy/vps` | required | Public hostname for TLS (your domain or `<ip-with-dashes>.sslip.io`). |
| `VANTAGE_INSTALL_DIR`, `VANTAGE_REPO_URL` | `bootstrap-ubuntu.sh` | `/opt/vantage-subnet`, this repo | Where and from which repo the VPS bootstrap installs. |
| `VANTAGE_WITH_LOCAL_WITNESS` | `bootstrap-ubuntu.sh` | `0` | Also start a witness on the gateway host. |
| `VANTAGE_WITNESS_URLS` | `verify_multi_region_egress.py`, compose | empty | Witness URLs the multi-region egress check calls. Passed to the gateway containers but not read by the gateway. |
| `VANTAGE_MINER_UID`, `VANTAGE_MINER_HOTKEY`, `VANTAGE_WITNESS_SS58` | `verify_multi_region_egress.py` | `1`, empty, empty | Identity used by that check. |

## Contract deployment and root publishing (Foundry, not `VANTAGE_*`)

| Variable | Used by | Purpose |
| --- | --- | --- |
| `DEPLOYER_PRIVATE_KEY` | `contracts/script/DeployVantageThreatRegistry.s.sol` | Optional broadcast key. Prefer an encrypted keystore (`cast wallet import ... --interactive`). |
| `VANTAGE_VALIDATORS`, `VANTAGE_GUARDIAN`, `VANTAGE_NEW_OWNER`, `VANTAGE_GENESIS_EPOCH`, `VANTAGE_QUORUM_THRESHOLD` | same script | See [`contracts/README.md`](../contracts/README.md). |
| `ETH_PASSWORD` | Foundry | Path of a keystore password file. `deploy-chain945.ps1` sets it to a temporary file and deletes it afterwards. |

Chain 945 (Subtensor EVM) cannot run `forge script`, so deployments there use
`contracts/script/deploy-chain945.ps1`, and epoch roots are published with
`python -m scripts.ops.publish_epoch_root` (see [`docs/operations.md`](operations.md)).
