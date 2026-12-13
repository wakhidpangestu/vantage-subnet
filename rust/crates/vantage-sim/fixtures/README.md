# vantage-sim test fixtures

`src/SimFixtures.sol` holds the contracts the simulation tests deploy and execute in revm:
an ERC-20 (`SimToken`), an ERC-721-style collection (`SimNft`), an allowance drainer disguised as an
airdrop claim (`SimDrainer`) and a 1:1 swap venue (`SimSwap`).

The `*.hex` files are their creation bytecode, committed so `cargo test` needs no Solidity
toolchain. Regenerate after editing the Solidity:

```bash
cd rust/crates/vantage-sim/fixtures
forge build
for c in SimToken SimNft SimDrainer SimSwap; do forge inspect src/SimFixtures.sol:$c bytecode > $c.hex; done
rm -rf out cache
```
