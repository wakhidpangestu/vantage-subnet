//! End-to-end simulations on an in-memory chain: real contracts (fixtures/src/SimFixtures.sol,
//! compiled with solc 0.8.24) are deployed and executed by revm.

use revm::primitives::{Address, Bytes, U256};
use vantage_sim::{
    execute_commit, memory_db, simulate, AssetChangeKind, ForkEnv, SimRequest, SimStatus,
};

fn initcode(name: &str) -> Vec<u8> {
    let path = format!("{}/fixtures/{name}.hex", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect("fixture");
    hex::decode(text.trim().trim_start_matches("0x")).expect("hex")
}

fn sel(sig: &str) -> [u8; 4] {
    let h = revm::primitives::keccak256(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn addr_word(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    w
}

fn call(sig: &str, args: &[[u8; 32]]) -> Bytes {
    let mut out = sel(sig).to_vec();
    for a in args {
        out.extend_from_slice(a);
    }
    Bytes::from(out)
}

fn u(v: U256) -> [u8; 32] {
    v.to_be_bytes()
}

fn req(from: Address, to: Option<Address>, data: Bytes) -> SimRequest {
    SimRequest {
        from,
        to,
        data,
        value: U256::ZERO,
        gas_limit: 3_000_000,
    }
}

struct World {
    db: revm::database::CacheDB<revm::database::EmptyDB>,
    env: ForkEnv,
    user: Address,
    sink: Address,
    token: Address,
    nft: Address,
    drainer: Address,
}

fn world() -> World {
    let env = ForkEnv::default();
    let mut db = memory_db();
    let deployer = Address::repeat_byte(0xd0);
    let user = Address::repeat_byte(0x11);
    let sink = Address::repeat_byte(0x5c);

    let token = execute_commit(
        &mut db,
        env,
        &req(deployer, None, initcode("SimToken").into()),
    )
    .unwrap()
    .unwrap();
    let nft = execute_commit(
        &mut db,
        env,
        &req(deployer, None, initcode("SimNft").into()),
    )
    .unwrap()
    .unwrap();
    let mut drainer_code = initcode("SimDrainer");
    drainer_code.extend_from_slice(&addr_word(sink));
    let drainer = execute_commit(&mut db, env, &req(deployer, None, drainer_code.into()))
        .unwrap()
        .unwrap();

    let mint = call(
        "mint(address,uint256)",
        &[addr_word(user), u(U256::from(1_000_000_000u64))],
    );
    execute_commit(&mut db, env, &req(deployer, Some(token), mint)).unwrap();
    let mint_nft = call(
        "mint(address,uint256)",
        &[addr_word(user), u(U256::from(7))],
    );
    execute_commit(&mut db, env, &req(deployer, Some(nft), mint_nft)).unwrap();

    World {
        db,
        env,
        user,
        sink,
        token,
        nft,
        drainer,
    }
}

#[test]
fn unlimited_approval_to_unknown_spender_is_blocked() {
    let mut w = world();
    let data = call(
        "approve(address,uint256)",
        &[addr_word(w.drainer), u(U256::MAX)],
    );
    let out = simulate(&mut w.db, w.env, &req(w.user, Some(w.token), data), &[]).unwrap();
    assert_eq!(out.status, SimStatus::Success);
    assert!(out.block_recommended);
    let c = &out.asset_changes[0];
    assert_eq!(c.kind, AssetChangeKind::Erc20Approval);
    assert!(c.unlimited && c.affects_sender);
    assert_eq!(c.to, w.drainer);
}

#[test]
fn same_approval_to_a_trusted_router_passes() {
    let mut w = world();
    let router = Address::repeat_byte(0x77);
    let data = call(
        "approve(address,uint256)",
        &[addr_word(router), u(U256::MAX)],
    );
    let out = simulate(
        &mut w.db,
        w.env,
        &req(w.user, Some(w.token), data),
        &[router],
    )
    .unwrap();
    assert!(!out.block_recommended, "{:?}", out.warnings);
}

#[test]
fn drainer_claim_moves_tokens_and_is_blocked() {
    let mut w = world();
    // The user approved the "airdrop" earlier; claim() now pulls the balance to the sink.
    let approve = call(
        "approve(address,uint256)",
        &[addr_word(w.drainer), u(U256::MAX)],
    );
    execute_commit(&mut w.db, w.env, &req(w.user, Some(w.token), approve)).unwrap();

    let claim = call("claim(address)", &[addr_word(w.token)]);
    let out = simulate(&mut w.db, w.env, &req(w.user, Some(w.drainer), claim), &[]).unwrap();
    assert_eq!(out.status, SimStatus::Success);
    assert!(out.block_recommended);
    let moved = out
        .asset_changes
        .iter()
        .find(|c| c.kind == AssetChangeKind::Erc20Transfer)
        .expect("transfer decoded from the token's own event");
    assert_eq!(moved.from, w.user);
    assert_eq!(moved.to, w.sink);
    assert_eq!(moved.amount, U256::from(1_000_000_000u64));
}

#[test]
fn plain_transfer_to_a_friend_is_not_blocked() {
    let mut w = world();
    let friend = Address::repeat_byte(0xf1);
    let data = call(
        "transfer(address,uint256)",
        &[addr_word(friend), u(U256::from(10_000_000u64))],
    );
    let out = simulate(&mut w.db, w.env, &req(w.user, Some(w.token), data), &[]).unwrap();
    assert_eq!(out.status, SimStatus::Success);
    assert!(!out.block_recommended, "{:?}", out.warnings);
    assert_eq!(out.asset_changes.len(), 1);
}

#[test]
fn set_approval_for_all_is_blocked() {
    let mut w = world();
    let data = call(
        "setApprovalForAll(address,bool)",
        &[addr_word(w.drainer), u(U256::from(1))],
    );
    let out = simulate(&mut w.db, w.env, &req(w.user, Some(w.nft), data), &[]).unwrap();
    assert!(out.block_recommended);
    assert_eq!(
        out.asset_changes[0].kind,
        AssetChangeKind::NftApprovalForAll
    );
}

#[test]
fn revert_reason_is_decoded_and_blocked() {
    let mut w = world();
    let out = simulate(
        &mut w.db,
        w.env,
        &req(w.user, Some(w.drainer), call("fail()", &[])),
        &[],
    )
    .unwrap();
    assert_eq!(out.status, SimStatus::Revert);
    assert_eq!(out.revert_reason.as_deref(), Some("airdrop ended"));
    assert!(out.block_recommended);
}

#[test]
fn simulation_does_not_change_state() {
    let mut w = world();
    let approve = call(
        "approve(address,uint256)",
        &[addr_word(w.drainer), u(U256::MAX)],
    );
    simulate(&mut w.db, w.env, &req(w.user, Some(w.token), approve), &[]).unwrap();
    // claim() after a simulated (not committed) approval pulls nothing.
    let claim = call("claim(address)", &[addr_word(w.token)]);
    let out = simulate(&mut w.db, w.env, &req(w.user, Some(w.drainer), claim), &[]).unwrap();
    assert!(out.asset_changes.is_empty());
    assert!(!out.block_recommended);
}

#[test]
fn swap_that_pays_back_is_not_blocked() {
    let mut w = world();
    let deployer = Address::repeat_byte(0xd0);
    let token_out = execute_commit(
        &mut w.db,
        w.env,
        &req(deployer, None, initcode("SimToken").into()),
    )
    .unwrap()
    .unwrap();
    let swap = execute_commit(
        &mut w.db,
        w.env,
        &req(deployer, None, initcode("SimSwap").into()),
    )
    .unwrap()
    .unwrap();
    let fund = call(
        "mint(address,uint256)",
        &[addr_word(swap), u(U256::from(500_000_000u64))],
    );
    execute_commit(&mut w.db, w.env, &req(deployer, Some(token_out), fund)).unwrap();
    // Exact (not unlimited) approval to the swap, as a careful wallet would set.
    let approve = call(
        "approve(address,uint256)",
        &[addr_word(swap), u(U256::from(100_000_000u64))],
    );
    execute_commit(&mut w.db, w.env, &req(w.user, Some(w.token), approve)).unwrap();

    let data = call(
        "swap(address,address,uint256)",
        &[
            addr_word(w.token),
            addr_word(token_out),
            u(U256::from(100_000_000u64)),
        ],
    );
    let out = simulate(&mut w.db, w.env, &req(w.user, Some(swap), data), &[]).unwrap();
    assert_eq!(out.status, SimStatus::Success);
    assert!(!out.block_recommended, "{:?}", out.warnings);
    assert_eq!(out.asset_changes.len(), 2);
    assert!(out
        .asset_changes
        .iter()
        .any(|c| c.to == w.user && c.asset == token_out));
}
