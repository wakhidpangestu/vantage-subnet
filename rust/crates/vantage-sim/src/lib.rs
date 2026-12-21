//! Tier-0 transaction simulation with a real EVM.
//!
//! A pending wallet transaction is executed in [revm](https://github.com/bluealloy/revm) against
//! chain state that is either forked lazily from an RPC ([`RpcDb`]) or built in memory. Nothing is
//! broadcast. The asset impact is read from what the contracts actually emitted during execution
//! (ERC-20 / ERC-721 `Transfer` and `Approval`, `ApprovalForAll`, Permit2 `Approval` / `Permit`),
//! not guessed from calldata, so a drainer that hides its call behind a proxy or a multicall is
//! still caught.

pub mod rpc_db;

use std::time::Instant;

use revm::context::{BlockEnv, CfgEnv, Context, TxEnv};
use revm::context_interface::result::{ExecutionResult, Output};
use revm::database::{CacheDB, EmptyDB};
use revm::database_interface::{Database, DatabaseRef};
use revm::primitives::{hardfork::SpecId, keccak256, Address, Bytes, Log, TxKind, B256, U256};
use revm::{ExecuteCommitEvm, ExecuteEvm, MainBuilder, MainContext};
use serde::{Deserialize, Serialize};

/// Re-export of the revm version this crate is built on, so callers use matching types.
pub use revm as revm_reexport;
pub use rpc_db::{RpcDb, RpcDbError};

/// Engine id reported in results.
pub const ENGINE: &str = "revm-43";

/// A pending transaction as a wallet would send it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimRequest {
    pub from: Address,
    /// `None` deploys a contract.
    pub to: Option<Address>,
    #[serde(default)]
    pub data: Bytes,
    #[serde(default)]
    pub value: U256,
    #[serde(default = "default_gas")]
    pub gas_limit: u64,
}

fn default_gas() -> u64 {
    30_000_000
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetChangeKind {
    Erc20Transfer,
    Erc20Approval,
    NftTransfer,
    NftApprovalForAll,
    Permit2Approval,
    Permit2Permit,
    NativeTransfer,
}

/// One effect the transaction had, decoded from an emitted event (or the call value).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetChange {
    pub kind: AssetChangeKind,
    /// Token contract (or the zero address for native value).
    pub asset: Address,
    pub from: Address,
    pub to: Address,
    /// Token amount, token id for NFTs, or 1/0 for `ApprovalForAll` on/off.
    pub amount: U256,
    pub unlimited: bool,
    /// True when the change moves the sender's assets or grants control over them.
    pub affects_sender: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SimStatus {
    Success,
    Revert,
    Halt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimOutcome {
    pub engine: &'static str,
    pub status: SimStatus,
    pub gas_used: u64,
    pub revert_reason: Option<String>,
    pub output: Bytes,
    pub logs: usize,
    pub asset_changes: Vec<AssetChange>,
    /// Plain-language findings a guard can act on.
    pub warnings: Vec<String>,
    /// True when a finding should stop the user from signing.
    pub block_recommended: bool,
    pub accounts_touched: usize,
    pub storage_slots_touched: usize,
    pub elapsed_us: u128,
}

#[derive(Debug, thiserror::Error)]
pub enum SimError {
    #[error("simulation failed: {0}")]
    Evm(String),
    #[error(transparent)]
    Rpc(#[from] RpcDbError),
}

/// Fork context taken from the RPC block header.
#[derive(Debug, Clone, Copy)]
pub struct ForkEnv {
    pub chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub base_fee: u64,
    pub coinbase: Address,
}

impl Default for ForkEnv {
    fn default() -> Self {
        Self {
            chain_id: 1,
            number: 1,
            timestamp: 1_700_000_000,
            gas_limit: 30_000_000,
            base_fee: 0,
            coinbase: Address::ZERO,
        }
    }
}

impl ForkEnv {
    pub fn from_rpc(db: &RpcDb) -> Result<Self, SimError> {
        let chain_id = db.chain_id()?;
        let (number, timestamp, gas_limit, base_fee, coinbase) = db.block_header()?;
        Ok(Self {
            chain_id,
            number,
            timestamp,
            gas_limit,
            base_fee,
            coinbase,
        })
    }
}

/// Event topics, computed once from their canonical signatures.
struct Topics {
    transfer: B256,
    approval: B256,
    approval_for_all: B256,
    permit2_approval: B256,
    permit2_permit: B256,
}

fn topics() -> Topics {
    Topics {
        transfer: keccak256("Transfer(address,address,uint256)"),
        approval: keccak256("Approval(address,address,uint256)"),
        approval_for_all: keccak256("ApprovalForAll(address,address,bool)"),
        permit2_approval: keccak256("Approval(address,address,address,uint160,uint48)"),
        permit2_permit: keccak256("Permit(address,address,address,uint160,uint48,uint48)"),
    }
}

fn topic_addr(t: &B256) -> Address {
    Address::from_slice(&t.as_slice()[12..])
}

fn word(data: &[u8], i: usize) -> U256 {
    data.get(i * 32..i * 32 + 32)
        .map(U256::from_be_slice)
        .unwrap_or_default()
}

/// Unlimited for practical purposes: at least 2^255, or the max of Permit2's uint160 amount.
fn is_unlimited(v: U256, uint160: bool) -> bool {
    if uint160 {
        v >= (U256::from(1u8) << 159)
    } else {
        v >= (U256::from(1u8) << 255)
    }
}

/// Decode the asset impact of the emitted logs for `sender`.
pub fn decode_asset_changes(sender: Address, logs: &[Log]) -> Vec<AssetChange> {
    let t = topics();
    let mut out = Vec::new();
    for log in logs {
        let tp = log.data.topics();
        let Some(t0) = tp.first() else { continue };
        let data = log.data.data.as_ref();
        if *t0 == t.transfer && tp.len() == 3 {
            let (from, to) = (topic_addr(&tp[1]), topic_addr(&tp[2]));
            out.push(AssetChange {
                kind: AssetChangeKind::Erc20Transfer,
                asset: log.address,
                from,
                to,
                amount: word(data, 0),
                unlimited: false,
                affects_sender: from == sender,
            });
        } else if *t0 == t.transfer && tp.len() == 4 {
            let (from, to) = (topic_addr(&tp[1]), topic_addr(&tp[2]));
            out.push(AssetChange {
                kind: AssetChangeKind::NftTransfer,
                asset: log.address,
                from,
                to,
                amount: U256::from_be_slice(tp[3].as_slice()),
                unlimited: false,
                affects_sender: from == sender,
            });
        } else if *t0 == t.approval && tp.len() == 3 {
            let (owner, spender) = (topic_addr(&tp[1]), topic_addr(&tp[2]));
            let amount = word(data, 0);
            out.push(AssetChange {
                kind: AssetChangeKind::Erc20Approval,
                asset: log.address,
                from: owner,
                to: spender,
                amount,
                unlimited: is_unlimited(amount, false),
                affects_sender: owner == sender && !amount.is_zero(),
            });
        } else if *t0 == t.approval_for_all && tp.len() == 3 {
            let (owner, operator) = (topic_addr(&tp[1]), topic_addr(&tp[2]));
            let on = !word(data, 0).is_zero();
            out.push(AssetChange {
                kind: AssetChangeKind::NftApprovalForAll,
                asset: log.address,
                from: owner,
                to: operator,
                amount: U256::from(on as u8),
                unlimited: on,
                affects_sender: owner == sender && on,
            });
        } else if (*t0 == t.permit2_approval || *t0 == t.permit2_permit) && tp.len() == 4 {
            let (owner, token, spender) =
                (topic_addr(&tp[1]), topic_addr(&tp[2]), topic_addr(&tp[3]));
            let amount = word(data, 0);
            out.push(AssetChange {
                kind: if *t0 == t.permit2_approval {
                    AssetChangeKind::Permit2Approval
                } else {
                    AssetChangeKind::Permit2Permit
                },
                asset: token,
                from: owner,
                to: spender,
                amount,
                unlimited: is_unlimited(amount, true),
                affects_sender: owner == sender && !amount.is_zero(),
            });
        }
    }
    out
}

/// Decode `Error(string)` and `Panic(uint256)` revert payloads.
pub fn decode_revert(output: &[u8]) -> Option<String> {
    if output.len() >= 4 + 64 && output[..4] == [0x08, 0xc3, 0x79, 0xa0] {
        let len = U256::from_be_slice(&output[36..68]).saturating_to::<usize>();
        let start = 68usize;
        let end = start.checked_add(len)?;
        return output
            .get(start..end)
            .map(|b| String::from_utf8_lossy(b).into_owned());
    }
    if output.len() == 36 && output[..4] == [0x4e, 0x48, 0x7b, 0x71] {
        return Some(format!(
            "Panic(0x{:x})",
            U256::from_be_slice(&output[4..36])
        ));
    }
    if output.len() >= 4 {
        return Some(format!("custom error 0x{}", hex::encode(&output[..4])));
    }
    None
}

fn findings(
    req: &SimRequest,
    changes: &[AssetChange],
    known_safe: &[Address],
) -> (Vec<String>, bool) {
    let mut warnings = Vec::new();
    let mut block = false;
    // Something comes back to the sender (a swap, a withdrawal): an outflow alone is then normal.
    let has_inflow = changes.iter().any(|c| {
        matches!(
            c.kind,
            AssetChangeKind::Erc20Transfer | AssetChangeKind::NftTransfer
        ) && c.to == req.from
            && c.from != req.from
    });
    let target_trusted = req.to.is_some_and(|to| known_safe.contains(&to));
    for c in changes.iter().filter(|c| c.affects_sender) {
        let trusted = known_safe.contains(&c.to);
        match c.kind {
            AssetChangeKind::Erc20Approval
            | AssetChangeKind::Permit2Approval
            | AssetChangeKind::Permit2Permit
                if c.unlimited && !trusted =>
            {
                warnings.push(format!(
                    "Unlimited allowance on token {:#x} granted to {:#x}",
                    c.asset, c.to
                ));
                block = true;
            }
            AssetChangeKind::NftApprovalForAll if !trusted => {
                warnings.push(format!(
                    "Full control of every NFT in collection {:#x} granted to {:#x}",
                    c.asset, c.to
                ));
                block = true;
            }
            AssetChangeKind::Erc20Transfer | AssetChangeKind::NftTransfer
                if req.to.is_some_and(|to| to != c.asset) && !target_trusted =>
            {
                // The user called some contract and it moved the user's tokens elsewhere.
                warnings.push(format!(
                    "Contract {:#x} moved your token {:#x} to {:#x}",
                    req.to.unwrap_or_default(),
                    c.asset,
                    c.to
                ));
                if !has_inflow {
                    warnings.push("Nothing is sent back to you in this transaction".to_string());
                    block = true;
                }
            }
            _ => {}
        }
    }
    (warnings, block)
}

fn build_env(env: ForkEnv, req: &SimRequest) -> (CfgEnv, BlockEnv, TxEnv) {
    let mut cfg = CfgEnv::new_with_spec(SpecId::PRAGUE);
    cfg.chain_id = env.chain_id;
    cfg.disable_nonce_check = true;
    cfg.disable_balance_check = true;
    cfg.disable_base_fee = true;
    cfg.disable_block_gas_limit = true;
    cfg.disable_eip3607 = true;

    let block = BlockEnv {
        number: U256::from(env.number),
        timestamp: U256::from(env.timestamp),
        gas_limit: env.gas_limit.max(req.gas_limit),
        basefee: 0,
        beneficiary: env.coinbase,
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };

    let tx = TxEnv::builder()
        .caller(req.from)
        .kind(match req.to {
            Some(to) => TxKind::Call(to),
            None => TxKind::Create,
        })
        .data(req.data.clone())
        .value(req.value)
        .gas_limit(req.gas_limit)
        .gas_price(0)
        .chain_id(Some(env.chain_id))
        .build_fill();
    (cfg, block, tx)
}

/// Execute `req` and commit its state changes (fixture setup: deployments, mints, approvals).
/// Returns the created contract address for deployments.
pub fn execute_commit<DB>(
    db: &mut DB,
    env: ForkEnv,
    req: &SimRequest,
) -> Result<Option<Address>, SimError>
where
    DB: Database + revm::DatabaseCommit,
    DB::Error: std::fmt::Display,
{
    let (cfg, block, tx) = build_env(env, req);
    let mut evm = Context::mainnet()
        .with_db(db)
        .with_cfg(cfg)
        .with_block(block)
        .build_mainnet();
    match evm
        .transact_commit(tx)
        .map_err(|e| SimError::Evm(e.to_string()))?
    {
        ExecutionResult::Success { output, .. } => Ok(match output {
            Output::Create(_, addr) => addr,
            Output::Call(_) => None,
        }),
        other => Err(SimError::Evm(format!(
            "setup transaction failed: {other:?}"
        ))),
    }
}

/// Execute `req` against `db` without committing anything.
pub fn simulate<DB>(
    db: DB,
    env: ForkEnv,
    req: &SimRequest,
    known_safe: &[Address],
) -> Result<SimOutcome, SimError>
where
    DB: Database,
    DB::Error: std::fmt::Display,
{
    let started = Instant::now();
    let (cfg, block, tx) = build_env(env, req);

    let mut evm = Context::mainnet()
        .with_db(db)
        .with_cfg(cfg)
        .with_block(block)
        .build_mainnet();
    let result = evm.transact(tx).map_err(|e| SimError::Evm(e.to_string()))?;

    let accounts_touched = result.state.len();
    let storage_slots_touched = result.state.values().map(|a| a.storage.len()).sum();
    let (status, gas_used, logs, output, revert_reason) = match result.result {
        ExecutionResult::Success {
            gas, logs, output, ..
        } => {
            let out = match output {
                Output::Call(b) => b,
                Output::Create(b, _) => b,
            };
            (SimStatus::Success, gas.tx_gas_used(), logs, out, None)
        }
        ExecutionResult::Revert { gas, logs, output } => {
            let reason = decode_revert(&output);
            (SimStatus::Revert, gas.tx_gas_used(), logs, output, reason)
        }
        ExecutionResult::Halt { reason, gas, logs } => (
            SimStatus::Halt,
            gas.tx_gas_used(),
            logs,
            Bytes::new(),
            Some(format!("{reason:?}")),
        ),
    };

    let mut asset_changes = decode_asset_changes(req.from, &logs);
    if !req.value.is_zero() {
        asset_changes.push(AssetChange {
            kind: AssetChangeKind::NativeTransfer,
            asset: Address::ZERO,
            from: req.from,
            to: req.to.unwrap_or_default(),
            amount: req.value,
            unlimited: false,
            affects_sender: true,
        });
    }
    let (mut warnings, mut block_recommended) = findings(req, &asset_changes, known_safe);
    if status != SimStatus::Success {
        warnings.push(format!(
            "Transaction would fail on-chain ({})",
            revert_reason
                .clone()
                .unwrap_or_else(|| "no reason".to_string())
        ));
        block_recommended = true;
    }

    Ok(SimOutcome {
        engine: ENGINE,
        status,
        gas_used,
        revert_reason,
        output,
        logs: logs.len(),
        asset_changes,
        warnings,
        block_recommended,
        accounts_touched,
        storage_slots_touched,
        elapsed_us: started.elapsed().as_micros(),
    })
}

/// Warm the cache before execution: ask the node for the transaction's access list
/// (`eth_createAccessList`), then fetch every listed account and storage slot in one JSON-RPC
/// batch. Execution afterwards runs from memory; anything the access list missed is still read
/// lazily, so the result never depends on the prefetch being complete.
/// `extra_accounts` are always fetched (pass the fork's coinbase).
/// Returns the number of accounts and slots prefetched (0 when the node cannot build a list,
/// for example because the transaction reverts).
pub fn prefetch_access_list(
    cache: &mut CacheDB<RpcDb>,
    req: &SimRequest,
    extra_accounts: &[Address],
) -> Result<(usize, usize), SimError> {
    use revm::primitives::StorageKey;
    use serde_json::{json, Value};

    let mut tx = json!({
        "from": format!("{:#x}", req.from),
        "data": format!("0x{}", hex::encode(&req.data)),
        "value": format!("{:#x}", req.value),
        "gas": format!("0x{:x}", req.gas_limit),
    });
    if let Some(to) = req.to {
        tx["to"] = json!(format!("{to:#x}"));
    }
    let tag = cache.db.block_tag().to_string();
    let list = match cache.db.call("eth_createAccessList", json!([tx, tag])) {
        Ok(v) => v,
        Err(_) => return Ok((0, 0)),
    };
    let mut accounts: Vec<Address> = vec![req.from];
    if let Some(to) = req.to {
        accounts.push(to);
    }
    // revm also loads the block beneficiary (fee recipient), which no access list mentions.
    for a in extra_accounts {
        if !accounts.contains(a) {
            accounts.push(*a);
        }
    }
    let mut slots: Vec<(Address, StorageKey)> = Vec::new();
    for item in list["accessList"].as_array().cloned().unwrap_or_default() {
        let Some(addr) = item["address"]
            .as_str()
            .and_then(|a| a.parse::<Address>().ok())
        else {
            continue;
        };
        if !accounts.contains(&addr) {
            accounts.push(addr);
        }
        for k in item["storageKeys"].as_array().cloned().unwrap_or_default() {
            if let Some(key) = k
                .as_str()
                .and_then(|k| StorageKey::from_str_radix(k.trim_start_matches("0x"), 16).ok())
            {
                slots.push((addr, key));
            }
        }
    }

    let mut calls: Vec<(&str, Value)> = Vec::new();
    for a in &accounts {
        let addr = format!("{a:#x}");
        calls.push(("eth_getBalance", json!([addr, tag])));
        calls.push(("eth_getTransactionCount", json!([addr, tag])));
        calls.push(("eth_getCode", json!([addr, tag])));
    }
    for (a, k) in &slots {
        calls.push((
            "eth_getStorageAt",
            json!([format!("{a:#x}"), format!("{k:#x}"), tag]),
        ));
    }
    let res = cache.db.call_batch(&calls)?;
    let hex_u256 = |v: &Value| {
        U256::from_str_radix(v.as_str().unwrap_or("0x0").trim_start_matches("0x"), 16)
            .unwrap_or_default()
    };
    for (i, a) in accounts.iter().enumerate() {
        let balance = hex_u256(&res[3 * i]);
        let nonce = u64::from_str_radix(
            res[3 * i + 1]
                .as_str()
                .unwrap_or("0x0")
                .trim_start_matches("0x"),
            16,
        )
        .unwrap_or(0);
        let raw = hex::decode(
            res[3 * i + 2]
                .as_str()
                .unwrap_or("0x")
                .trim_start_matches("0x"),
        )
        .unwrap_or_default();
        let code = revm::bytecode::Bytecode::new_raw(Bytes::from(raw.clone()));
        let code_hash = if raw.is_empty() {
            revm::primitives::KECCAK_EMPTY
        } else {
            keccak256(&raw)
        };
        cache.insert_account_info(
            *a,
            revm::state::AccountInfo::new(balance, nonce, code_hash, code),
        );
    }
    let base = 3 * accounts.len();
    for (j, (a, k)) in slots.iter().enumerate() {
        cache
            .insert_account_storage(*a, *k, hex_u256(&res[base + j]))
            .map_err(|e| SimError::Evm(e.to_string()))?;
    }
    Ok((accounts.len(), slots.len()))
}

/// Fork `rpc_url` at `block` (or its latest block) and simulate `req`.
pub fn simulate_on_fork(
    rpc_url: &str,
    block: Option<u64>,
    req: &SimRequest,
    known_safe: &[Address],
) -> Result<(SimOutcome, u64), SimError> {
    let rpc = RpcDb::new(rpc_url, block)?;
    let env = ForkEnv::from_rpc(&rpc)?;
    let mut cache = CacheDB::new(rpc);
    let outcome = simulate(&mut cache, env, req, known_safe)?;
    Ok((outcome, cache.db.rpc_calls()))
}

/// An empty in-memory chain, for tests and offline scenarios.
pub fn memory_db() -> CacheDB<EmptyDB> {
    CacheDB::new(EmptyDB::default())
}

/// Keep `DatabaseRef` in the public API so callers can wrap their own state sources.
pub trait StateSource: DatabaseRef {}
impl<T: DatabaseRef> StateSource for T {}
