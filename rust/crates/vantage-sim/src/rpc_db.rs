//! Lazily forked chain state for revm: every account, code and storage slot the transaction
//! touches is read once over JSON-RPC (`eth_getBalance`, `eth_getTransactionCount`,
//! `eth_getCode`, `eth_getStorageAt`) at a pinned block, then served from `CacheDB`.

use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

const MAX_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn read_json_bounded(
    resp: reqwest::blocking::Response,
    max_bytes: usize,
) -> Result<Value, RpcDbError> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    resp.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| RpcDbError::Transport(e.to_string()))?;
    if buf.len() > max_bytes {
        return Err(RpcDbError::Transport(format!(
            "rpc response exceeds {max_bytes} bytes"
        )));
    }
    serde_json::from_slice(&buf).map_err(|e| RpcDbError::Transport(e.to_string()))
}

use revm::bytecode::Bytecode;
use revm::database_interface::{DBErrorMarker, DatabaseRef};
use revm::primitives::{keccak256, Address, Bytes, StorageKey, StorageValue, B256, U256};
use revm::state::AccountInfo;
use serde_json::{json, Value};

#[derive(Debug, thiserror::Error)]
pub enum RpcDbError {
    #[error("rpc transport error: {0}")]
    Transport(String),
    #[error("rpc returned an error for {method}: {message}")]
    Rpc { method: String, message: String },
    #[error("rpc returned malformed data for {method}: {detail}")]
    Malformed { method: String, detail: String },
}

impl DBErrorMarker for RpcDbError {}

/// Read-only view of a chain at one block, fetched on demand.
#[derive(Debug)]
pub struct RpcDb {
    url: String,
    block_tag: String,
    client: reqwest::blocking::Client,
    calls: AtomicU64,
    codes: Mutex<HashMap<B256, Bytecode>>,
}

impl RpcDb {
    /// `block` is a block number to pin; `None` pins the RPC's `latest` at first use.
    pub fn new(url: &str, block: Option<u64>) -> Result<Self, RpcDbError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| RpcDbError::Transport(e.to_string()))?;
        Self::with_client(url, block, client)
    }

    /// Like [`RpcDb::new`], but every request goes to `pinned` (an address the caller already
    /// validated for `host`), with no proxy, no redirects and a hard `timeout`. This keeps a
    /// gateway's SSRF guarantees: DNS cannot be re-resolved to an internal address mid-run.
    pub fn new_pinned(
        url: &str,
        block: Option<u64>,
        host: &str,
        pinned: std::net::SocketAddr,
        timeout: Duration,
    ) -> Result<Self, RpcDbError> {
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeout)
            .timeout(timeout)
            .resolve(host, pinned)
            .build()
            .map_err(|e| RpcDbError::Transport(e.to_string()))?;
        Self::with_client(url, block, client)
    }

    fn with_client(
        url: &str,
        block: Option<u64>,
        client: reqwest::blocking::Client,
    ) -> Result<Self, RpcDbError> {
        let mut db = Self {
            url: url.to_string(),
            block_tag: String::from("latest"),
            client,
            calls: AtomicU64::new(0),
            codes: Mutex::new(HashMap::new()),
        };
        let number = match block {
            Some(n) => n,
            None => db.block_number()?,
        };
        // Pin the block so every read in one simulation sees the same state.
        db.block_tag = format!("0x{number:x}");
        Ok(db)
    }

    /// Number of JSON-RPC requests sent so far.
    pub fn rpc_calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    pub fn block_tag(&self) -> &str {
        &self.block_tag
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcDbError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let raw_resp = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(|e| RpcDbError::Transport(e.to_string()))?;
        let resp: Value = read_json_bounded(raw_resp, MAX_RPC_RESPONSE_BYTES)?;
        if let Some(err) = resp.get("error") {
            return Err(RpcDbError::Rpc {
                method: method.to_string(),
                message: err.to_string(),
            });
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| RpcDbError::Malformed {
                method: method.to_string(),
                detail: "missing result".to_string(),
            })
    }

    /// Send several calls in one JSON-RPC batch; results come back in request order.
    pub fn call_batch(&self, calls: &[(&str, Value)]) -> Result<Vec<Value>, RpcDbError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let body: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(i, (m, p))| json!({"jsonrpc": "2.0", "id": i, "method": m, "params": p}))
            .collect();
        let raw_resp = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .and_then(|r| r.error_for_status())
            .map_err(|e| RpcDbError::Transport(e.to_string()))?;
        let resp: Value = read_json_bounded(raw_resp, MAX_RPC_RESPONSE_BYTES)?;
        let items = resp.as_array().ok_or_else(|| RpcDbError::Malformed {
            method: "batch".to_string(),
            detail: format!("expected array, got {resp}"),
        })?;
        let mut out = vec![Value::Null; calls.len()];
        for item in items {
            let id = item["id"].as_u64().unwrap_or(u64::MAX) as usize;
            let method = calls.get(id).map(|c| c.0).unwrap_or("batch");
            if let Some(err) = item.get("error") {
                return Err(RpcDbError::Rpc {
                    method: method.to_string(),
                    message: err.to_string(),
                });
            }
            if let Some(slot) = out.get_mut(id) {
                *slot = item["result"].clone();
            }
        }
        if out.iter().any(Value::is_null) {
            return Err(RpcDbError::Malformed {
                method: "batch".to_string(),
                detail: "missing results".to_string(),
            });
        }
        Ok(out)
    }

    pub fn block_number(&self) -> Result<u64, RpcDbError> {
        let v = self.call("eth_blockNumber", json!([]))?;
        parse_u64(&v, "eth_blockNumber")
    }

    pub fn chain_id(&self) -> Result<u64, RpcDbError> {
        let v = self.call("eth_chainId", json!([]))?;
        parse_u64(&v, "eth_chainId")
    }

    /// `(number, timestamp, gas_limit, base_fee, coinbase)` of the pinned block.
    pub fn block_header(&self) -> Result<(u64, u64, u64, u64, Address), RpcDbError> {
        let b = self.call("eth_getBlockByNumber", json!([self.block_tag, false]))?;
        let num = parse_u64(&b["number"], "number")?;
        let ts = parse_u64(&b["timestamp"], "timestamp")?;
        let gl = parse_u64(&b["gasLimit"], "gasLimit")?;
        let bf = b
            .get("baseFeePerGas")
            .filter(|v| !v.is_null())
            .map(|v| parse_u64(v, "baseFeePerGas"))
            .transpose()?
            .unwrap_or(0);
        let miner = b["miner"]
            .as_str()
            .and_then(|s| s.parse::<Address>().ok())
            .unwrap_or_default();
        Ok((num, ts, gl, bf, miner))
    }
}

fn parse_u64(v: &Value, method: &str) -> Result<u64, RpcDbError> {
    let s = v.as_str().ok_or_else(|| RpcDbError::Malformed {
        method: method.to_string(),
        detail: format!("expected hex string, got {v}"),
    })?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| RpcDbError::Malformed {
        method: method.to_string(),
        detail: e.to_string(),
    })
}

fn parse_u256(v: &Value, method: &str) -> Result<U256, RpcDbError> {
    let s = v.as_str().ok_or_else(|| RpcDbError::Malformed {
        method: method.to_string(),
        detail: format!("expected hex string, got {v}"),
    })?;
    U256::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| RpcDbError::Malformed {
        method: method.to_string(),
        detail: e.to_string(),
    })
}

impl DatabaseRef for RpcDb {
    type Error = RpcDbError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let addr = format!("{address:#x}");
        // One HTTP round trip for the three account reads (JSON-RPC batch).
        let results = self.call_batch(&[
            ("eth_getBalance", json!([addr, self.block_tag])),
            ("eth_getTransactionCount", json!([addr, self.block_tag])),
            ("eth_getCode", json!([addr, self.block_tag])),
        ])?;
        let balance = parse_u256(&results[0], "eth_getBalance")?;
        let nonce = parse_u64(&results[1], "eth_getTransactionCount")?;
        let code_str = results[2].as_str().unwrap_or("0x");
        let raw =
            hex::decode(code_str.trim_start_matches("0x")).map_err(|e| RpcDbError::Malformed {
                method: "eth_getCode".to_string(),
                detail: e.to_string(),
            })?;
        let code = Bytecode::new_raw(Bytes::from(raw.clone()));
        let code_hash = if raw.is_empty() {
            revm::primitives::KECCAK_EMPTY
        } else {
            keccak256(&raw)
        };
        self.codes
            .lock()
            .expect("code cache lock")
            .insert(code_hash, code.clone());
        Ok(Some(AccountInfo::new(balance, nonce, code_hash, code)))
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        Ok(self
            .codes
            .lock()
            .expect("code cache lock")
            .get(&code_hash)
            .cloned()
            .unwrap_or_default())
    }

    fn storage_ref(
        &self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        let v = self.call(
            "eth_getStorageAt",
            json!([
                format!("{address:#x}"),
                format!("{index:#x}"),
                self.block_tag
            ]),
        )?;
        parse_u256(&v, "eth_getStorageAt")
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        let b = self.call(
            "eth_getBlockByNumber",
            json!([format!("0x{number:x}"), false]),
        )?;
        b["hash"]
            .as_str()
            .and_then(|s| s.parse::<B256>().ok())
            .ok_or_else(|| RpcDbError::Malformed {
                method: "eth_getBlockByNumber".to_string(),
                detail: "missing hash".to_string(),
            })
    }
}
