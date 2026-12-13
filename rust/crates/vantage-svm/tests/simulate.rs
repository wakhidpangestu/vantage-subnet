//! Solana drains executed for real in LiteSVM with the shipped SPL Token program.

use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::Message;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction::Transaction;
use vantage_svm::{addr, simulate, MemorySource, TOKEN_PROGRAM};

const SYSTEM: &str = "11111111111111111111111111111111";

fn key(n: u8) -> Address {
    Address::new_from_array([n; 32])
}

fn mint_account(supply: u64) -> Account {
    let mut d = vec![0u8; 82];
    d[36..44].copy_from_slice(&supply.to_le_bytes());
    d[44] = 6;
    d[45] = 1;
    Account {
        lamports: 1_461_600,
        data: d,
        owner: addr(TOKEN_PROGRAM),
        executable: false,
        rent_epoch: u64::MAX,
    }
}

fn token_account(mint: Address, owner: Address, amount: u64) -> Account {
    let mut d = vec![0u8; 165];
    d[0..32].copy_from_slice(&mint.to_bytes());
    d[32..64].copy_from_slice(&owner.to_bytes());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    Account {
        lamports: 2_039_280,
        data: d,
        owner: addr(TOKEN_PROGRAM),
        executable: false,
        rent_epoch: u64::MAX,
    }
}

fn wallet(lamports: u64) -> Account {
    Account {
        lamports,
        data: vec![],
        owner: addr(SYSTEM),
        executable: false,
        rent_epoch: u64::MAX,
    }
}

struct World {
    src: MemorySource,
    user: Address,
    attacker: Address,
    usdc: Address,
    user_usdc: Address,
    attacker_usdc: Address,
    bonk: Address,
    user_bonk: Address,
    pool: Address,
    pool_bonk: Address,
    pool_usdc: Address,
}

fn world() -> World {
    let (user, attacker, pool) = (key(1), key(2), key(3));
    let (usdc, bonk) = (key(10), key(11));
    let (user_usdc, attacker_usdc, user_bonk, pool_bonk, pool_usdc) =
        (key(20), key(21), key(22), key(23), key(24));
    let mut m = MemorySource::default();
    m.0.insert(user, wallet(5_000_000_000));
    m.0.insert(attacker, wallet(1_000_000_000));
    m.0.insert(pool, wallet(1_000_000_000));
    m.0.insert(usdc, mint_account(10_000_000_000));
    m.0.insert(bonk, mint_account(10_000_000_000));
    m.0.insert(user_usdc, token_account(usdc, user, 1_000_000_000));
    m.0.insert(attacker_usdc, token_account(usdc, attacker, 0));
    m.0.insert(user_bonk, token_account(bonk, user, 0));
    m.0.insert(pool_bonk, token_account(bonk, pool, 5_000_000_000));
    m.0.insert(pool_usdc, token_account(usdc, pool, 0));
    World {
        src: m,
        user,
        attacker,
        usdc,
        user_usdc,
        attacker_usdc,
        bonk,
        user_bonk,
        pool,
        pool_bonk,
        pool_usdc,
    }
}

fn ix(data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction {
        program_id: addr(TOKEN_PROGRAM),
        accounts,
        data,
    }
}

fn transfer(from: Address, to: Address, owner: Address, amount: u64) -> Instruction {
    let mut d = vec![3u8];
    d.extend_from_slice(&amount.to_le_bytes());
    ix(
        d,
        vec![
            AccountMeta::new(from, false),
            AccountMeta::new(to, false),
            AccountMeta::new_readonly(owner, true),
        ],
    )
}

fn approve(acct: Address, delegate: Address, owner: Address, amount: u64) -> Instruction {
    let mut d = vec![4u8];
    d.extend_from_slice(&amount.to_le_bytes());
    ix(
        d,
        vec![
            AccountMeta::new(acct, false),
            AccountMeta::new_readonly(delegate, false),
            AccountMeta::new_readonly(owner, true),
        ],
    )
}

fn set_owner(acct: Address, owner: Address, new_owner: Address) -> Instruction {
    let mut d = vec![6u8, 2, 1];
    d.extend_from_slice(&new_owner.to_bytes());
    ix(
        d,
        vec![
            AccountMeta::new(acct, false),
            AccountMeta::new_readonly(owner, true),
        ],
    )
}

fn system_transfer(from: Address, to: Address, lamports: u64) -> Instruction {
    let mut d = vec![2u8, 0, 0, 0];
    d.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: addr(SYSTEM),
        accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
        data: d,
    }
}

fn tx(payer: Address, ixs: &[Instruction]) -> VersionedTransaction {
    Transaction::new_unsigned(Message::new(ixs, Some(&payer))).into()
}

#[test]
fn set_authority_takeover_is_blocked() {
    let w = world();
    let out = simulate(
        &w.src,
        w.user,
        &[tx(w.user, &[set_owner(w.user_usdc, w.user, w.attacker)])],
    )
    .unwrap();
    assert!(out.transactions[0].ok, "{out:#?}");
    assert!(out.block_recommended);
    assert!(out.findings.iter().any(|f| f.starts_with("Ownership")));
    assert!(
        out.transactions[0]
            .logs_tail
            .iter()
            .any(|l| l.contains(TOKEN_PROGRAM)),
        "real SPL token program ran"
    );
}

#[test]
fn unlimited_approve_is_blocked() {
    let w = world();
    let out = simulate(
        &w.src,
        w.user,
        &[tx(
            w.user,
            &[approve(w.user_usdc, w.attacker, w.user, u64::MAX)],
        )],
    )
    .unwrap();
    assert!(out.block_recommended, "{out:#?}");
    let after = out.token_changes[0].after.clone().unwrap();
    assert_eq!(after.delegate.unwrap(), w.attacker.to_string());
    assert_eq!(after.delegated_amount, u64::MAX);
}

#[test]
fn sign_all_sweep_batch_is_blocked() {
    let w = world();
    let batch = [
        tx(
            w.user,
            &[transfer(
                w.user_usdc,
                w.attacker_usdc,
                w.user,
                1_000_000_000,
            )],
        ),
        tx(
            w.user,
            &[system_transfer(w.user, w.attacker, 4_000_000_000)],
        ),
    ];
    let out = simulate(&w.src, w.user, &batch).unwrap();
    assert!(out.transactions.iter().all(|t| t.ok), "{out:#?}");
    assert!(out.block_recommended);
    assert!(out.sol_change_lamports < -4_000_000_000);
}

#[test]
fn partial_payment_to_a_friend_passes() {
    let w = world();
    let out = simulate(
        &w.src,
        w.user,
        &[tx(
            w.user,
            &[transfer(w.user_usdc, w.attacker_usdc, w.user, 25_000_000)],
        )],
    )
    .unwrap();
    assert!(out.transactions[0].ok);
    assert!(!out.block_recommended, "{out:#?}");
}

#[test]
fn full_balance_swap_with_inflow_passes() {
    let w = world();
    // User pays all USDC to the pool and receives BONK back in the same transaction.
    let t = tx(
        w.user,
        &[
            transfer(w.user_usdc, w.pool_usdc, w.user, 1_000_000_000),
            transfer(w.pool_bonk, w.user_bonk, w.pool, 2_000_000_000),
        ],
    );
    let out = simulate(&w.src, w.user, &[t]).unwrap();
    assert!(out.transactions[0].ok, "{out:#?}");
    assert!(!out.block_recommended, "{out:#?}");
    let _ = (w.usdc, w.bonk);
}

#[test]
fn overdraw_fails_inside_the_token_program() {
    let w = world();
    let out = simulate(
        &w.src,
        w.user,
        &[tx(
            w.user,
            &[transfer(
                w.user_usdc,
                w.attacker_usdc,
                w.user,
                2_000_000_000,
            )],
        )],
    )
    .unwrap();
    assert!(!out.transactions[0].ok);
    assert!(out.findings.iter().any(|f| f.contains("would fail")));
    assert!(
        out.token_changes.is_empty(),
        "failed transaction leaves state unchanged"
    );
}

#[test]
fn wire_roundtrip() {
    let w = world();
    let t = tx(w.user, &[approve(w.user_usdc, w.attacker, w.user, 5)]);
    let enc = vantage_svm::encode_transaction(&t);
    let dec = vantage_svm::decode_transaction(&enc).unwrap();
    assert_eq!(
        dec.message.static_account_keys(),
        t.message.static_account_keys()
    );
}
