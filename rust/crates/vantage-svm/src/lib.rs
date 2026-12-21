//! Solana side of Tier 0: the transactions a page asks a wallet to sign (for example through
//! `signAllTransactions`) are executed in [LiteSVM](https://github.com/LiteSVM/litesvm) with the
//! real SPL Token, Token-2022 and Associated Token Account programs, over accounts forked from an
//! RPC. The verdict comes from the state the programs leave behind: token balances, token account
//! ownership (`SetAuthority`) and delegations, and SOL balance, all compared with the state before.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::{Duration, Instant};

use base64::Engine;
use litesvm::LiteSVM;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use solana_message::VersionedMessage;
use solana_transaction::versioned::VersionedTransaction;

pub const ENGINE: &str = "litesvm 0.18 (spl-token 3.5, token-2022, ata)";
pub const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const TOKEN_2022_PROGRAM: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const BPF_UPGRADEABLE: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const TOKEN_ACCOUNT_LEN: usize = 165;

#[derive(Debug, thiserror::Error)]
pub enum SvmError {
    #[error("bad transaction encoding: {0}")]
    Decode(String),
    #[error("rpc error: {0}")]
    Rpc(String),
    #[error("simulation setup failed: {0}")]
    Setup(String),
}

pub fn addr(s: &str) -> Address {
    Address::from_str(s).expect("static address")
}

/// Decode a wire transaction given as base64 (what wallets pass around) or raw bytes.
pub fn decode_transaction(b64: &str) -> Result<VersionedTransaction, SvmError> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| SvmError::Decode(e.to_string()))?;
    bincode::deserialize(&raw).map_err(|e| SvmError::Decode(e.to_string()))
}

pub fn encode_transaction(tx: &VersionedTransaction) -> String {
    base64::engine::general_purpose::STANDARD.encode(bincode::serialize(tx).expect("serializable"))
}

/// Where pre-transaction state comes from.
pub trait AccountSource {
    fn get_multiple(&self, keys: &[Address]) -> Result<Vec<Option<Account>>, SvmError>;
}

const MAX_SOLANA_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_SOLANA_RETRY_BUDGET: Duration = Duration::from_secs(10);

/// Solana JSON-RPC `getMultipleAccounts` (base64), at the node's `confirmed` commitment.
pub struct RpcSource {
    url: String,
    client: reqwest::blocking::Client,
    retry_budget: Duration,
    pub requests: std::cell::Cell<u64>,
}

impl RpcSource {
    pub fn new(url: &str) -> Result<Self, SvmError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("vantage-svm/0.1")
            .build()
            .map_err(|e| SvmError::Rpc(e.to_string()))?;
        Ok(Self {
            url: url.to_string(),
            client,
            retry_budget: DEFAULT_SOLANA_RETRY_BUDGET,
            requests: std::cell::Cell::new(0),
        })
    }

    /// Like [`RpcSource::new`], but every request goes to `pinned` (already SSRF-validated for
    /// `host`) with no proxy, no redirects, and a hard `timeout`. Mirrors `vantage_sim::RpcDb::new_pinned`.
    pub fn new_pinned(
        url: &str,
        host: &str,
        pinned: std::net::SocketAddr,
        timeout: Duration,
    ) -> Result<Self, SvmError> {
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeout)
            .timeout(timeout)
            .resolve(host, pinned)
            .user_agent("vantage-svm/0.1")
            .build()
            .map_err(|e| SvmError::Rpc(e.to_string()))?;
        Ok(Self {
            url: url.to_string(),
            client,
            retry_budget: timeout,
            requests: std::cell::Cell::new(0),
        })
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, SvmError> {
        use std::io::Read;
        self.requests.set(self.requests.get() + 1);
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        // Public nodes rate-limit bursts (403/429): back off and retry within a bounded deadline.
        let deadline = std::time::Instant::now() + self.retry_budget;
        let mut last = String::new();
        let mut resp = Value::Null;
        for attempt in 0..5u64 {
            if attempt > 0 {
                let now = std::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let wait = Duration::from_millis(500 * attempt).min(deadline - now);
                std::thread::sleep(wait);
            }
            match self.client.post(&self.url).json(&body).send() {
                Ok(r) if r.status().as_u16() == 403 || r.status().as_u16() == 429 => {
                    last = format!("HTTP {}", r.status());
                }
                Ok(r) => match r.error_for_status() {
                    Ok(ok_r) => {
                        let mut buf = Vec::new();
                        let limit = (MAX_SOLANA_RPC_RESPONSE_BYTES as u64).saturating_add(1);
                        if let Err(e) = ok_r.take(limit).read_to_end(&mut buf) {
                            return Err(SvmError::Rpc(e.to_string()));
                        }
                        if buf.len() > MAX_SOLANA_RPC_RESPONSE_BYTES {
                            return Err(SvmError::Rpc(format!(
                                "{method}: response exceeds {MAX_SOLANA_RPC_RESPONSE_BYTES} bytes"
                            )));
                        }
                        match serde_json::from_slice::<Value>(&buf) {
                            Ok(v) => {
                                resp = v;
                                break;
                            }
                            Err(e) => return Err(SvmError::Rpc(e.to_string())),
                        }
                    }
                    Err(e) => return Err(SvmError::Rpc(e.to_string())),
                },
                Err(e) => last = e.to_string(),
            }
        }
        if resp.is_null() {
            return Err(SvmError::Rpc(format!("{method}: {last}")));
        }
        if let Some(err) = resp.get("error") {
            return Err(SvmError::Rpc(format!("{method}: {err}")));
        }
        Ok(resp["result"].clone())
    }
}

fn parse_rpc_account(v: &Value) -> Option<Account> {
    if v.is_null() {
        return None;
    }
    let data_b64 = v["data"].get(0)?.as_str()?;
    let data = base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .ok()?;
    Some(Account {
        lamports: v["lamports"].as_u64()?,
        data,
        owner: Address::from_str(v["owner"].as_str()?).ok()?,
        executable: v["executable"].as_bool().unwrap_or(false),
        rent_epoch: v["rentEpoch"].as_u64().unwrap_or(u64::MAX),
    })
}

impl AccountSource for RpcSource {
    fn get_multiple(&self, keys: &[Address]) -> Result<Vec<Option<Account>>, SvmError> {
        let mut out = Vec::with_capacity(keys.len());
        // Some public nodes refuse getMultipleAccounts above ~10 keys (HTTP 403).
        for chunk in keys.chunks(10) {
            let ks: Vec<String> = chunk.iter().map(|k| k.to_string()).collect();
            let res = self.call(
                "getMultipleAccounts",
                json!([ks, {"encoding": "base64", "commitment": "confirmed"}]),
            )?;
            let vals = res["value"].as_array().cloned().unwrap_or_default();
            if vals.len() != chunk.len() {
                return Err(SvmError::Rpc("getMultipleAccounts length mismatch".into()));
            }
            out.extend(vals.iter().map(parse_rpc_account));
        }
        Ok(out)
    }
}

/// In-memory accounts, for tests and offline scenarios.
#[derive(Default)]
pub struct MemorySource(pub BTreeMap<Address, Account>);

impl AccountSource for MemorySource {
    fn get_multiple(&self, keys: &[Address]) -> Result<Vec<Option<Account>>, SvmError> {
        Ok(keys.iter().map(|k| self.0.get(k).cloned()).collect())
    }
}

/// Decoded SPL token account fields (identical layout for Token and Token-2022 base accounts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenAccountState {
    pub mint: String,
    pub owner: String,
    pub amount: u64,
    pub delegate: Option<String>,
    pub delegated_amount: u64,
}

pub fn parse_token_account(acc: &Account) -> Option<TokenAccountState> {
    let token_programs = [addr(TOKEN_PROGRAM), addr(TOKEN_2022_PROGRAM)];
    if !token_programs.contains(&acc.owner) || acc.data.len() < TOKEN_ACCOUNT_LEN {
        return None;
    }
    let d = &acc.data;
    let key = |r: std::ops::Range<usize>| {
        Address::new_from_array(d[r].try_into().ok()?)
            .to_string()
            .into()
    };
    let u64_at = |i: usize| u64::from_le_bytes(d[i..i + 8].try_into().unwrap_or([0; 8]));
    let delegate = if u32::from_le_bytes(d[72..76].try_into().ok()?) == 1 {
        key(76..108)
    } else {
        None
    };
    Some(TokenAccountState {
        mint: key(0..32)?,
        owner: key(32..64)?,
        amount: u64_at(64),
        delegate,
        delegated_amount: u64_at(121),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenChange {
    pub account: String,
    pub before: Option<TokenAccountState>,
    pub after: Option<TokenAccountState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxResult {
    pub ok: bool,
    pub error: Option<String>,
    pub compute_units: u64,
    pub logs_tail: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolSimOutcome {
    pub engine: &'static str,
    pub user: String,
    pub transactions: Vec<TxResult>,
    pub sol_change_lamports: i128,
    pub token_changes: Vec<TokenChange>,
    pub findings: Vec<String>,
    pub block_recommended: bool,
    pub accounts_loaded: usize,
    pub programs_loaded: usize,
    pub elapsed_us: u128,
}

fn alt_addresses(acc: &Account) -> Vec<Address> {
    // Address lookup table: 56-byte metadata, then packed 32-byte addresses.
    acc.data
        .get(56..)
        .unwrap_or_default()
        .as_chunks::<32>()
        .0
        .iter()
        .map(|c| Address::new_from_array(*c))
        .collect()
}

/// Account keys a transaction set touches, and the lookup-table accounts that resolved them.
type KeySet = (Vec<Address>, Vec<(Address, Account)>);

/// Every account a set of transactions can touch, with v0 lookup tables resolved.
fn collect_keys(
    txs: &[VersionedTransaction],
    source: &dyn AccountSource,
) -> Result<KeySet, SvmError> {
    let mut keys: BTreeSet<Address> = BTreeSet::new();
    let mut alt_keys = Vec::new();
    for tx in txs {
        keys.extend(tx.message.static_account_keys().iter().cloned());
        if let VersionedMessage::V0(m) = &tx.message {
            for l in &m.address_table_lookups {
                alt_keys.push((
                    l.account_key,
                    l.writable_indexes.clone(),
                    l.readonly_indexes.clone(),
                ));
            }
        }
    }
    let mut alt_accounts = Vec::new();
    if !alt_keys.is_empty() {
        let tables: Vec<Address> = alt_keys.iter().map(|(k, _, _)| *k).collect();
        let fetched = source.get_multiple(&tables)?;
        for ((key, w, r), acc) in alt_keys.iter().zip(fetched) {
            let acc =
                acc.ok_or_else(|| SvmError::Setup(format!("lookup table {key} not found")))?;
            let list = alt_addresses(&acc);
            for i in w.iter().chain(r.iter()) {
                if let Some(a) = list.get(*i as usize) {
                    keys.insert(*a);
                }
            }
            alt_accounts.push((*key, acc));
        }
    }
    Ok((keys.into_iter().collect(), alt_accounts))
}

/// Simulate `txs` in order, as signed by `user`, and judge the result.
pub fn simulate(
    source: &dyn AccountSource,
    user: Address,
    txs: &[VersionedTransaction],
) -> Result<SolSimOutcome, SvmError> {
    let started = Instant::now();
    let mut svm = LiteSVM::new()
        .with_default_programs()
        .with_sigverify(false)
        .with_blockhash_check(false)
        .with_transaction_history(0);

    let (keys, alts) = collect_keys(txs, source)?;
    for (k, acc) in alts {
        svm.set_account(k, acc)
            .map_err(|e| SvmError::Setup(format!("{e:?}")))?;
    }
    // Programs LiteSVM already ships (system, SPL token family, ...) are kept as they are.
    let missing: Vec<Address> = keys
        .iter()
        .filter(|k| svm.get_account(k).is_none_or(|a| !a.executable))
        .cloned()
        .collect();
    let fetched = source.get_multiple(&missing)?;
    let mut programs_loaded = 0usize;
    let upgradeable = addr(BPF_UPGRADEABLE);
    let mut program_data: Vec<(Address, Address)> = Vec::new();
    for (k, acc) in missing.iter().zip(fetched) {
        let Some(acc) = acc else { continue };
        if acc.executable && acc.owner == upgradeable && acc.data.len() >= 36 {
            if let Ok(pd) = <[u8; 32]>::try_from(&acc.data[4..36]) {
                program_data.push((*k, Address::new_from_array(pd)));
            }
        }
        if !acc.executable {
            svm.set_account(*k, acc)
                .map_err(|e| SvmError::Setup(format!("{e:?}")))?;
        }
    }
    if !program_data.is_empty() {
        let pds: Vec<Address> = program_data.iter().map(|(_, pd)| *pd).collect();
        for ((program, _), pd) in program_data.iter().zip(source.get_multiple(&pds)?) {
            // ProgramData: 45-byte header (state tag, slot, upgrade authority), then the ELF.
            if let Some(elf) = pd.as_ref().and_then(|a| a.data.get(45..)) {
                if svm.add_program(*program, elf).is_ok() {
                    programs_loaded += 1;
                }
            }
        }
    }

    let snapshot = |svm: &LiteSVM| -> BTreeMap<Address, TokenAccountState> {
        keys.iter()
            .filter_map(|k| {
                svm.get_account(k)
                    .and_then(|a| parse_token_account(&a))
                    .map(|t| (*k, t))
            })
            .collect()
    };
    let before = snapshot(&svm);
    let sol_before = svm.get_account(&user).map(|a| a.lamports).unwrap_or(0);

    let mut results = Vec::new();
    for tx in txs {
        match svm.send_transaction(tx.clone()) {
            Ok(meta) => results.push(TxResult {
                ok: true,
                error: None,
                compute_units: meta.compute_units_consumed,
                logs_tail: meta.logs.iter().rev().take(4).rev().cloned().collect(),
            }),
            Err(f) => results.push(TxResult {
                ok: false,
                error: Some(format!("{:?}", f.err)),
                compute_units: f.meta.compute_units_consumed,
                logs_tail: f.meta.logs.iter().rev().take(4).rev().cloned().collect(),
            }),
        }
    }
    let after = snapshot(&svm);
    let sol_after = svm.get_account(&user).map(|a| a.lamports).unwrap_or(0);

    let user_s = user.to_string();
    let mut token_changes = Vec::new();
    let mut findings = Vec::new();
    let mut swept = false;
    let mut inflow = false;
    let touched: BTreeSet<&Address> = before.keys().chain(after.keys()).collect();
    for k in touched {
        let (b, a) = (before.get(k), after.get(k));
        if b == a {
            continue;
        }
        let was_user = b.is_some_and(|t| t.owner == user_s);
        let is_user = a.is_some_and(|t| t.owner == user_s);
        token_changes.push(TokenChange {
            account: k.to_string(),
            before: b.cloned(),
            after: a.cloned(),
        });
        if !(was_user || is_user) {
            continue;
        }
        if let (Some(b), Some(a)) = (b, a) {
            if was_user && !is_user {
                findings.push(format!(
                    "Ownership of your token account {k} ({}) moves to {}",
                    b.mint, a.owner
                ));
            }
            if a.delegate.as_ref().is_some_and(|d| *d != user_s)
                && a.delegated_amount > 0
                && a.delegate != b.delegate
            {
                findings.push(format!(
                    "{} may now spend {} of token {} from your account {k}",
                    a.delegate.clone().unwrap_or_default(),
                    a.delegated_amount,
                    a.mint
                ));
            }
            if was_user && a.amount < b.amount {
                findings.push(format!(
                    "Your token {} balance drops by {}",
                    b.mint,
                    b.amount - a.amount
                ));
                // At least 90% of the balance: a drainer asks for everything it saw when the page
                // built the transaction, and a live wallet may have received a little since.
                if a.amount.saturating_mul(10) < b.amount {
                    swept = true;
                    findings.push(format!(
                        "At least 90% of your {} balance in {k} leaves your wallet",
                        b.mint
                    ));
                }
            }
            if is_user && a.amount > b.amount {
                inflow = true;
            }
        } else if a.is_some() && is_user {
            inflow = true;
        }
    }
    let sol_change = i128::from(sol_after) - i128::from(sol_before);
    if sol_change < -10_000_000 {
        findings.push(format!(
            "Your SOL balance drops by {} lamports",
            -sol_change
        ));
    }
    let failed = results.iter().filter(|r| !r.ok).count();
    if failed > 0 {
        findings.push(format!(
            "{failed} of {} transaction(s) would fail",
            results.len()
        ));
    }
    let ownership_or_delegate = findings
        .iter()
        .any(|f| f.starts_with("Ownership") || f.contains("may now spend"));
    // A partial payment is the user's business; drainers take ownership, delegation or everything.
    let block_recommended =
        ownership_or_delegate || (swept && !inflow) || (sol_change < -100_000_000 && !inflow);

    Ok(SolSimOutcome {
        engine: ENGINE,
        user: user_s,
        transactions: results,
        sol_change_lamports: sol_change,
        token_changes,
        findings,
        block_recommended,
        accounts_loaded: keys.len(),
        programs_loaded,
        elapsed_us: started.elapsed().as_micros(),
    })
}

/// Ask the RPC node itself to simulate (`simulateTransaction`, signatures not verified, blockhash
/// replaced) and return its error and the post-state of `accounts`, for cross-checking.
pub fn node_simulate(
    rpc: &RpcSource,
    tx: &VersionedTransaction,
    accounts: &[String],
) -> Result<(Option<String>, Vec<Option<TokenAccountState>>), SvmError> {
    let res = rpc.call(
        "simulateTransaction",
        json!([encode_transaction(tx), {
            "encoding": "base64", "sigVerify": false, "replaceRecentBlockhash": true,
            "commitment": "confirmed",
            "accounts": {"encoding": "base64", "addresses": accounts}
        }]),
    )?;
    let v = &res["value"];
    let err = if v["err"].is_null() {
        None
    } else {
        Some(v["err"].to_string())
    };
    let states = v["accounts"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|a| parse_rpc_account(a).and_then(|acc| parse_token_account(&acc)))
        .collect();
    Ok((err, states))
}

/// Builders for the SPL Token and System instructions the tests and benchmarks use.
pub mod build {
    use super::{addr, TOKEN_PROGRAM};
    use solana_address::Address;
    use solana_instruction::{AccountMeta, Instruction};
    use solana_message::Message;
    use solana_transaction::versioned::VersionedTransaction;
    use solana_transaction::Transaction;

    pub const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";

    fn token_ix(data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction {
            program_id: addr(TOKEN_PROGRAM),
            accounts,
            data,
        }
    }

    pub fn transfer(from: Address, to: Address, owner: Address, amount: u64) -> Instruction {
        let mut d = vec![3u8];
        d.extend_from_slice(&amount.to_le_bytes());
        token_ix(
            d,
            vec![
                AccountMeta::new(from, false),
                AccountMeta::new(to, false),
                AccountMeta::new_readonly(owner, true),
            ],
        )
    }

    pub fn approve(
        account: Address,
        delegate: Address,
        owner: Address,
        amount: u64,
    ) -> Instruction {
        let mut d = vec![4u8];
        d.extend_from_slice(&amount.to_le_bytes());
        token_ix(
            d,
            vec![
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(delegate, false),
                AccountMeta::new_readonly(owner, true),
            ],
        )
    }

    /// SetAuthority(AccountOwner): hands the token account itself to `new_owner`.
    pub fn set_owner(account: Address, owner: Address, new_owner: Address) -> Instruction {
        let mut d = vec![6u8, 2, 1];
        d.extend_from_slice(&new_owner.to_bytes());
        token_ix(
            d,
            vec![
                AccountMeta::new(account, false),
                AccountMeta::new_readonly(owner, true),
            ],
        )
    }

    pub fn system_transfer(from: Address, to: Address, lamports: u64) -> Instruction {
        let mut d = vec![2u8, 0, 0, 0];
        d.extend_from_slice(&lamports.to_le_bytes());
        Instruction {
            program_id: addr(SYSTEM_PROGRAM),
            accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
            data: d,
        }
    }

    /// Unsigned legacy transaction (signatures are zero; simulation skips signature checks).
    pub fn tx(payer: Address, ixs: &[Instruction]) -> VersionedTransaction {
        Transaction::new_unsigned(Message::new(ixs, Some(&payer))).into()
    }
}

/// An [`AccountSource`] that remembers what it fetched, so a second run can be served from memory.
pub struct CachingSource<'a> {
    pub inner: &'a dyn AccountSource,
    pub cache: std::cell::RefCell<BTreeMap<Address, Account>>,
}

impl<'a> CachingSource<'a> {
    pub fn new(inner: &'a dyn AccountSource) -> Self {
        Self {
            inner,
            cache: Default::default(),
        }
    }

    pub fn snapshot(&self) -> MemorySource {
        MemorySource(self.cache.borrow().clone())
    }
}

impl AccountSource for CachingSource<'_> {
    fn get_multiple(&self, keys: &[Address]) -> Result<Vec<Option<Account>>, SvmError> {
        let got = self.inner.get_multiple(keys)?;
        let mut c = self.cache.borrow_mut();
        for (k, a) in keys.iter().zip(&got) {
            if let Some(a) = a {
                c.insert(*k, a.clone());
            }
        }
        Ok(got)
    }
}

/// Which Token program binary LiteSVM runs at `Tokenkeg...` with its default feature set:
/// p-token is loaded through the upgradeable loader, spl-token 3.5 through `BPFLoader2`.
pub fn token_program_binary() -> &'static str {
    match LiteSVM::new()
        .with_default_programs()
        .get_account(&addr(TOKEN_PROGRAM))
    {
        Some(a) if a.owner == addr(BPF_UPGRADEABLE) => "p-token (pinocchio)",
        Some(_) => "spl-token 3.5.0",
        None => "none",
    }
}
