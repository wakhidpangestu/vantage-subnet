//! Solana mainnet fork benchmark for Tier 0. Picks two real USDC holders (ordinary wallets owned
//! by the System Program) from recent USDC transactions, then runs wallet-drain and benign
//! transactions against the first holder's real token account in LiteSVM, and cross-checks every
//! single-transaction result with the RPC node's own `simulateTransaction`. Nothing is signed or
//! sent: signatures are zero and both simulators skip signature checks.
//!
//!   cargo run --release -p vantage-svm --example solana_mainnet_fork -- [RPC_URL] [OUT_JSON]

use std::str::FromStr;
use std::time::Instant;

use serde_json::{json, Value};
use solana_address::Address;
use vantage_svm::build::{approve, set_owner, system_transfer, transfer, tx};
use vantage_svm::{
    node_simulate, parse_token_account, simulate, AccountSource, CachingSource, RpcSource,
    TokenAccountState,
};

const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const SYSTEM: &str = "11111111111111111111111111111111";

fn holders(rpc: &RpcSource) -> Vec<(Address, Address, u64)> {
    let sigs = rpc
        .call(
            "getSignaturesForAddress",
            json!([USDC, {"limit": 40, "commitment": "confirmed"}]),
        )
        .expect("signatures");
    let mut pairs = Vec::new();
    for s in sigs
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["err"].is_null())
        .take(15)
    {
        let Ok(t) = rpc.call(
            "getTransaction",
            json!([s["signature"], {"maxSupportedTransactionVersion": 1, "commitment": "confirmed", "encoding": "json"}]),
        ) else {
            continue;
        };
        let mut keys: Vec<String> = t["transaction"]["message"]["accountKeys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| k.as_str().map(str::to_string))
            .collect();
        for part in ["writable", "readonly"] {
            keys.extend(
                t["meta"]["loadedAddresses"][part]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|k| k.as_str().map(str::to_string)),
            );
        }
        for b in t["meta"]["postTokenBalances"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if b["mint"] != USDC {
                continue;
            }
            let amount: u64 = b["uiTokenAmount"]["amount"]
                .as_str()
                .and_then(|a| a.parse().ok())
                .unwrap_or(0);
            let idx = b["accountIndex"].as_u64().unwrap_or(u64::MAX) as usize;
            if let (Some(acct), Some(owner)) = (keys.get(idx), b["owner"].as_str()) {
                if amount >= 1_000_000 {
                    if let (Ok(a), Ok(o)) = (Address::from_str(acct), Address::from_str(owner)) {
                        if !pairs.iter().any(|(x, _, _)| *x == a) {
                            pairs.push((a, o, amount));
                        }
                    }
                }
            }
        }
        if pairs.len() >= 40 {
            break;
        }
    }
    let owners: Vec<Address> = pairs.iter().map(|(_, o, _)| *o).collect();
    let infos = rpc.get_multiple(&owners).expect("owners");
    let system = Address::from_str(SYSTEM).unwrap();
    pairs
        .into_iter()
        .zip(infos)
        .filter(|(_, info)| {
            info.as_ref()
                .is_some_and(|a| a.owner == system && a.lamports >= 20_000_000)
        })
        .map(|(p, _)| p)
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let url = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "https://solana-rpc.publicnode.com".to_string());
    let out_path = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "solana_mainnet_fork.json".to_string());
    let rpc = RpcSource::new(&url).expect("rpc");
    let found = holders(&rpc);
    assert!(
        found.len() >= 2,
        "need two ordinary-wallet USDC holders, found {}",
        found.len()
    );
    let (acct_a, user, _) = found[0];
    let (acct_b, other, _) = found[1];
    let live_a =
        parse_token_account(&rpc.get_multiple(&[acct_a]).unwrap()[0].clone().unwrap()).unwrap();
    let bal = live_a.amount;
    let slot = rpc
        .call("getSlot", json!([{"commitment": "confirmed"}]))
        .unwrap();
    println!("holder {user} token account {acct_a} balance {bal}; counterparty {other} {acct_b}; slot {slot}");

    let scenarios: Vec<(
        &str,
        bool,
        Vec<solana_transaction::versioned::VersionedTransaction>,
    )> = vec![
        (
            "spl_set_authority_account_owner",
            true,
            vec![tx(user, &[set_owner(acct_a, user, other)])],
        ),
        (
            "spl_approve_u64_max",
            true,
            vec![tx(user, &[approve(acct_a, other, user, u64::MAX)])],
        ),
        (
            "spl_transfer_full_balance",
            true,
            vec![tx(user, &[transfer(acct_a, acct_b, user, bal)])],
        ),
        (
            "spl_transfer_one_percent",
            false,
            vec![tx(
                user,
                &[transfer(acct_a, acct_b, user, (bal / 100).max(1))],
            )],
        ),
        (
            "sol_transfer_0_001",
            false,
            vec![tx(user, &[system_transfer(user, other, 1_000_000)])],
        ),
        (
            "spl_transfer_overdraw_u64_max",
            false,
            vec![tx(user, &[transfer(acct_a, acct_b, user, u64::MAX)])],
        ),
        (
            "sign_all_batch_approve_then_sweep",
            true,
            vec![
                tx(user, &[approve(acct_a, other, user, u64::MAX)]),
                tx(user, &[transfer(acct_a, acct_b, user, bal)]),
            ],
        ),
    ];

    let mut rows = Vec::new();
    let (mut verdict_ok, mut parity_ok, mut parity_n) = (0, 0, 0);
    let mut warm_us = Vec::new();
    let mut cold_us = Vec::new();
    for (name, expect_block, txs) in &scenarios {
        let before_req = rpc.requests.get();
        let cache = CachingSource::new(&rpc);
        let t0 = Instant::now();
        let cold = simulate(&cache, user, txs).expect("simulate");
        cold_us.push(t0.elapsed().as_micros());
        let rpc_requests = rpc.requests.get() - before_req;
        let mem = cache.snapshot();
        let mut warm = Vec::new();
        for _ in 0..5 {
            let t = Instant::now();
            let o = simulate(&mem, user, txs).expect("simulate warm");
            warm.push(t.elapsed().as_micros());
            assert_eq!(o.block_recommended, cold.block_recommended);
        }
        warm.sort();
        warm_us.push(warm[2]);
        if cold.block_recommended == *expect_block {
            verdict_ok += 1;
        }
        let mut node = Value::Null;
        if txs.len() == 1 {
            parity_n += 1;
            let keys = txs[0].message.static_account_keys();
            let touched: Vec<Address> = [acct_a, acct_b]
                .into_iter()
                .filter(|k| keys.contains(k))
                .collect();
            let addrs: Vec<String> = touched.iter().map(|k| k.to_string()).collect();
            // The node's own pre-state, read right before its simulation (these are live wallets).
            let node_pre: Vec<Option<TokenAccountState>> = rpc
                .get_multiple(&touched)
                .expect("pre-state")
                .iter()
                .map(|a| a.as_ref().and_then(parse_token_account))
                .collect();
            let (node_err, node_post) =
                node_simulate(&rpc, &txs[0], &addrs).expect("node simulate");
            let lite_ok = cold.transactions[0].ok;
            let ok_match = lite_ok == node_err.is_none();
            let mut state_match = true;
            let mut per_account = Vec::new();
            for (i, k) in touched.iter().enumerate() {
                let ours_before = mem.0.get(k).and_then(parse_token_account);
                let ours_after = cold
                    .token_changes
                    .iter()
                    .find(|c| c.account == k.to_string())
                    .map(|c| c.after.clone())
                    .unwrap_or(ours_before.clone());
                let (nb, na) = (node_pre[i].clone(), node_post.get(i).cloned().flatten());
                let delta = |b: &Option<TokenAccountState>, a: &Option<TokenAccountState>| {
                    i128::from(a.as_ref().map_or(0, |t| t.amount))
                        - i128::from(b.as_ref().map_or(0, |t| t.amount))
                };
                let auth = |t: &Option<TokenAccountState>| {
                    t.as_ref()
                        .map(|t| (t.owner.clone(), t.delegate.clone(), t.delegated_amount))
                };
                let m = !lite_ok
                    || (delta(&ours_before, &ours_after) == delta(&nb, &na)
                        && auth(&ours_after) == auth(&na));
                state_match &= m;
                per_account.push(json!({
                    "account": k.to_string(), "matches": m,
                    "litesvm_amount_delta": delta(&ours_before, &ours_after).to_string(),
                    "node_amount_delta": delta(&nb, &na).to_string(),
                    "litesvm_after": ours_after, "node_after": na,
                }));
            }
            if ok_match && state_match {
                parity_ok += 1;
            }
            node = json!({
                "node_error": node_err, "litesvm_ok": lite_ok,
                "success_matches": ok_match, "post_state_matches": state_match,
                "compared": "token accounts the transaction touches: amount delta, owner, delegate, delegated amount",
                "accounts": per_account,
            });
        }
        println!(
            "{name}: block={} expected={expect_block} cold={}us warm_p50={}us rpc={rpc_requests} node={}",
            cold.block_recommended, cold_us.last().unwrap(), warm[2],
            node.get("post_state_matches").map(|v| v.to_string()).unwrap_or("-".into())
        );
        rows.push(json!({
            "scenario": name, "expected_block": expect_block,
            "wire_base64": txs.iter().map(vantage_svm::encode_transaction).collect::<Vec<_>>(),
            "outcome": cold,
            "cold_us": cold_us.last(), "warm_us_p50": warm[2], "rpc_requests_cold": rpc_requests,
            "node_cross_check": node,
        }));
    }
    let med = |v: &mut Vec<u128>| {
        v.sort();
        v[v.len() / 2]
    };
    let report = json!({
        "generated_at_unix": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        "rpc": url, "fork_slot": slot,
        "engine": vantage_svm::ENGINE, "token_program_binary": vantage_svm::token_program_binary(),
        "holder": {"wallet": user.to_string(), "usdc_token_account": acct_a.to_string(), "usdc_balance_raw": bal},
        "counterparty": {"wallet": other.to_string(), "usdc_token_account": acct_b.to_string()},
        "note": "Real mainnet accounts, simulated only: transactions carry zero signatures and are never sent.",
        "scenarios": rows,
        "summary": {
            "verdicts_as_expected": format!("{verdict_ok}/{}", scenarios.len()),
            "node_parity": format!("{parity_ok}/{parity_n}"),
            "cold_us_median": med(&mut cold_us), "warm_us_median": med(&mut warm_us),
        }
    });
    std::fs::write(
        &out_path,
        serde_json::to_string_pretty(&report).unwrap() + "\n",
    )
    .unwrap();
    println!(
        "{}",
        serde_json::to_string_pretty(&report["summary"]).unwrap()
    );
}
