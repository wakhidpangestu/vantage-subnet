//! v3 threat Merkle explorer: `GET /v1/merkle/latest` and `POST /v1/merkle/proof`.
//!
//! Same contract as the Python gateway (`api/server.py`): leaves come from verified,
//! non-simulated scans, and every root and proof matches `VantageThreatRegistry.verifyThreat`.

use std::collections::HashSet;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use vantage_core::registry::{coerce_bytes32, compute_domain_hash, keccak256, keccak256_hex};
use vantage_core::threat_merkle::{
    compute_threat_leaf, encode_verify_threat_call, region_code, verify_threat_proof, ThreatTree,
    VERDICT_BENIGN, VERDICT_MALICIOUS, VERDICT_SUSPICIOUS,
};

use super::auth::{check_sliding_bucket, client_ip_str};
use super::db::open_read_conn;
use super::{api_err, db_err, join_err, ApiErr, GatewayState};

const TREE_LAYOUT: &str = "openzeppelin_standard_merkle_tree_v1";
const REGISTRY_VERSION: &str = "VantageThreatRegistry.v3";
const MAX_DB_RECORDS: i64 = 128;
const MAX_CALLER_RECORDS: usize = 512;

/// One leaf's fields plus its display metadata.
#[derive(Debug, Clone)]
struct ThreatRecord {
    domain: Option<String>,
    domain_hash: [u8; 32],
    presentation_commitment: [u8; 32],
    region: String,
    verdict: u8,
}

impl ThreatRecord {
    fn leaf(&self, epoch: u64) -> Result<[u8; 32], String> {
        let code = region_code(&self.region).map_err(|e| e.to_string())?;
        Ok(compute_threat_leaf(
            &self.domain_hash,
            &self.presentation_commitment,
            &code,
            self.verdict,
            epoch,
        ))
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(d) = &self.domain {
            m.insert("domain".into(), json!(d));
        }
        m.insert("domain_hash".into(), json!(hex32(&self.domain_hash)));
        m.insert(
            "presentation_commitment".into(),
            json!(hex32(&self.presentation_commitment)),
        );
        m.insert("region".into(), json!(self.region));
        m.insert("verdict".into(), json!(self.verdict));
        Value::Object(m)
    }
}

fn hex32(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

fn unprocessable(detail: impl Into<String>) -> ApiErr {
    api_err(StatusCode::UNPROCESSABLE_ENTITY, detail)
}

fn enforce_read_limit(
    state: &GatewayState,
    headers: &HeaderMap,
    peer: SocketAddr,
) -> Result<(), ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!("read:{}", client_ip_str(&state.cfg, headers, Some(peer))),
        state.cfg.read_rate_limit_per_min,
    )
}

fn check_epoch(epoch: u64) -> Result<u64, ApiErr> {
    if epoch == 0 {
        return Err(unprocessable("epoch must be >= 1"));
    }
    Ok(epoch)
}

/// Verified (non-simulated) scans as threat records, newest first, one per distinct leaf.
fn db_records(db_path: &std::path::Path, epoch: u64) -> Result<Vec<ThreatRecord>, ApiErr> {
    let conn = open_read_conn(db_path).map_err(|e| db_err("merkle_open", e))?;
    let mut stmt = conn
        .prepare(
            "SELECT domain, target_region, is_cloaked, risk_score, evidence_hash
             FROM scans
             WHERE is_simulated = 0
             ORDER BY last_seen_at DESC, id DESC
             LIMIT ?1",
        )
        .map_err(|e| db_err("merkle_prepare", e))?;
    let rows = stmt
        .query_map([MAX_DB_RECORDS], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)? != 0,
                r.get::<_, f64>(3)?,
                r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            ))
        })
        .map_err(|e| db_err("merkle_query", e))?;

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for row in rows {
        let (domain, region, cloaked, risk, ev_hash) = row.map_err(|e| db_err("merkle_row", e))?;
        let region = region.to_uppercase();
        let verdict = if cloaked {
            VERDICT_MALICIOUS
        } else if risk >= 0.35 {
            VERDICT_SUSPICIOUS
        } else {
            VERDICT_BENIGN
        };
        let Ok(domain_hash) = compute_domain_hash(&domain) else {
            continue;
        };
        let commitment =
            keccak256(format!("vantage.tlsn.scan.v1|{domain}|{ev_hash}|{region}").as_bytes());
        let rec = ThreatRecord {
            domain: Some(domain),
            domain_hash,
            presentation_commitment: commitment,
            region,
            verdict,
        };
        let Ok(leaf) = rec.leaf(epoch) else {
            continue;
        };
        if seen.insert(leaf) {
            out.push(rec);
        }
    }
    Ok(out)
}

struct Batch {
    tree: ThreatTree,
    leaves: Vec<[u8; 32]>,
}

fn build_batch(records: &[ThreatRecord], epoch: u64) -> Result<Batch, ApiErr> {
    let leaves = records
        .iter()
        .map(|r| r.leaf(epoch))
        .collect::<Result<Vec<_>, _>>()
        .map_err(unprocessable)?;
    let tree = ThreatTree::build(&leaves).map_err(|e| unprocessable(e.to_string()))?;
    Ok(Batch { tree, leaves })
}

fn proof_hex(proof: &[[u8; 32]]) -> Vec<String> {
    proof.iter().map(hex32).collect()
}

#[derive(Debug, Deserialize)]
pub(crate) struct LatestQuery {
    #[serde(default = "default_epoch")]
    epoch: u64,
}

fn default_epoch() -> u64 {
    1
}

pub(crate) async fn merkle_latest(
    State(state): State<GatewayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<LatestQuery>,
) -> Result<Json<Value>, ApiErr> {
    enforce_read_limit(&state, &headers, peer)?;
    let epoch = check_epoch(q.epoch)?;
    let db_path = state.cfg.db_path.clone();
    let records = tokio::task::spawn_blocking(move || db_records(&db_path, epoch))
        .await
        .map_err(|e| join_err("merkle_latest", e))??;
    if records.is_empty() {
        return Ok(Json(json!({
            "epoch": epoch,
            "root": Value::Null,
            "leaf_count": 0,
            "records": [],
            "tree_layout": TREE_LAYOUT,
            "registry_version": REGISTRY_VERSION,
        })));
    }
    let batch = build_batch(&records, epoch)?;
    let mut items = Vec::with_capacity(records.len());
    for (rec, leaf) in records.iter().zip(&batch.leaves) {
        let depth = batch
            .tree
            .proof(leaf)
            .map_err(|e| unprocessable(e.to_string()))?
            .len();
        let mut obj = rec.to_json();
        if let Value::Object(ref mut m) = obj {
            m.insert("leaf".into(), json!(hex32(leaf)));
            m.insert("proof_depth".into(), json!(depth));
        }
        items.push(obj);
    }
    Ok(Json(json!({
        "epoch": epoch,
        "root": hex32(&batch.tree.root),
        "leaf_count": records.len(),
        "records": items,
        "tree_layout": TREE_LAYOUT,
        "registry_version": REGISTRY_VERSION,
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct MerkleProofRequest {
    #[serde(default = "default_epoch")]
    epoch: u64,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    domain_hash: Option<String>,
    #[serde(default)]
    presentation_commitment: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    verdict: Option<u8>,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    proof: Option<Vec<String>>,
    #[serde(default)]
    records: Option<Vec<Value>>,
}

fn target_domain_hash(
    domain_hash: &Option<String>,
    domain: &Option<String>,
) -> Result<Option<[u8; 32]>, ApiErr> {
    if let Some(dh) = domain_hash {
        return coerce_bytes32(dh, "domain_hash")
            .map(Some)
            .map_err(|e| unprocessable(e.to_string()));
    }
    if let Some(d) = domain {
        if d.len() > 255 {
            return Err(unprocessable("domain must be at most 255 characters"));
        }
        return compute_domain_hash(d)
            .map(Some)
            .map_err(|e| unprocessable(e.to_string()));
    }
    Ok(None)
}

fn check_verdict(v: u8) -> Result<u8, ApiErr> {
    if !(1..=3).contains(&v) {
        return Err(unprocessable("verdict must be 1, 2 or 3"));
    }
    Ok(v)
}

fn caller_record(item: &Value) -> Result<ThreatRecord, ApiErr> {
    let s = |k: &str| item.get(k).and_then(Value::as_str).map(str::to_string);
    let domain = s("domain");
    let domain_hash = target_domain_hash(&s("domain_hash"), &domain)?
        .ok_or_else(|| unprocessable("each record needs domain or domain_hash"))?;
    let commitment = s("presentation_commitment")
        .ok_or_else(|| unprocessable("each record needs presentation_commitment"))?;
    let presentation_commitment = coerce_bytes32(&commitment, "presentation_commitment")
        .map_err(|e| unprocessable(e.to_string()))?;
    let region = s("region").ok_or_else(|| unprocessable("each record needs region"))?;
    let verdict = match item.get("verdict") {
        None | Some(Value::Null) => VERDICT_MALICIOUS,
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| unprocessable("verdict must be an integer"))?;
            check_verdict(u8::try_from(n).map_err(|_| unprocessable("verdict out of range"))?)?
        }
    };
    Ok(ThreatRecord {
        domain,
        domain_hash,
        presentation_commitment,
        region,
        verdict,
    })
}

pub(crate) async fn merkle_proof(
    State(state): State<GatewayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<MerkleProofRequest>,
) -> Result<Json<Value>, ApiErr> {
    enforce_read_limit(&state, &headers, peer)?;
    let epoch = check_epoch(req.epoch)?;

    // Mode 1: verify a caller-supplied proof against a caller-supplied root.
    if let (Some(root_hex), Some(proof_in)) = (&req.root, &req.proof) {
        let dh = target_domain_hash(&req.domain_hash, &req.domain)?;
        let (Some(dh), Some(pc), Some(region), Some(verdict)) = (
            dh,
            req.presentation_commitment.as_ref(),
            req.region.as_ref(),
            req.verdict,
        ) else {
            return Err(unprocessable(
                "domain/domain_hash, presentation_commitment, region, and verdict required with root+proof",
            ));
        };
        let verdict = check_verdict(verdict)?;
        let root = coerce_bytes32(root_hex, "root").map_err(|e| unprocessable(e.to_string()))?;
        let pc = coerce_bytes32(pc, "presentation_commitment")
            .map_err(|e| unprocessable(e.to_string()))?;
        let code = region_code(region).map_err(|e| unprocessable(e.to_string()))?;
        let proof = proof_in
            .iter()
            .map(|n| coerce_bytes32(n, "proof_node"))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| unprocessable(e.to_string()))?;
        let leaf = compute_threat_leaf(&dh, &pc, &code, verdict, epoch);
        let verified = verify_threat_proof(&root, &leaf, &proof);
        let calldata = encode_verify_threat_call(epoch, &dh, &pc, &code, verdict, &proof);
        return Ok(Json(json!({
            "verified": verified,
            "epoch": epoch,
            "root": root_hex,
            "leaf": hex32(&leaf),
            "proof": proof_in,
            "verify_threat_calldata": format!("0x{}", hex::encode(calldata)),
        })));
    }

    // Mode 2: build the epoch batch from caller records or from verified scans.
    let records = if let Some(items) = &req.records {
        if items.len() > MAX_CALLER_RECORDS {
            return Err(unprocessable(format!(
                "at most {MAX_CALLER_RECORDS} records per request"
            )));
        }
        items
            .iter()
            .map(caller_record)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let db_path = state.cfg.db_path.clone();
        tokio::task::spawn_blocking(move || db_records(&db_path, epoch))
            .await
            .map_err(|e| join_err("merkle_proof", e))??
    };
    if records.is_empty() {
        return Err(api_err(
            StatusCode::NOT_FOUND,
            "No threat records available for epoch Merkle tree",
        ));
    }
    let batch = build_batch(&records, epoch)?;
    let idx = match target_domain_hash(&req.domain_hash, &req.domain)? {
        Some(dh) => records
            .iter()
            .position(|r| r.domain_hash == dh)
            .ok_or_else(|| {
                api_err(
                    StatusCode::NOT_FOUND,
                    "Requested domain not found in epoch batch",
                )
            })?,
        None => 0,
    };
    let rec = &records[idx];
    let leaf = batch.leaves[idx];
    let proof = batch
        .tree
        .proof(&leaf)
        .map_err(|e| unprocessable(e.to_string()))?;
    let verified = verify_threat_proof(&batch.tree.root, &leaf, &proof);
    let code = region_code(&rec.region).map_err(|e| unprocessable(e.to_string()))?;
    let calldata = encode_verify_threat_call(
        epoch,
        &rec.domain_hash,
        &rec.presentation_commitment,
        &code,
        rec.verdict,
        &proof,
    );
    Ok(Json(json!({
        "verified": verified,
        "epoch": epoch,
        "root": hex32(&batch.tree.root),
        "leaf_count": records.len(),
        "leaf": hex32(&leaf),
        "proof": proof_hex(&proof),
        "record": rec.to_json(),
        "verify_threat_calldata": format!("0x{}", hex::encode(calldata)),
    })))
}

/// Exposed for tests: the presentation commitment the gateway derives for a verified scan.
#[allow(dead_code)]
pub(crate) fn scan_commitment_hex(domain: &str, ev_hash: &str, region: &str) -> String {
    format!(
        "0x{}",
        keccak256_hex(format!("vantage.tlsn.scan.v1|{domain}|{ev_hash}|{region}").as_bytes())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_commitment_matches_python() {
        assert_eq!(
            scan_commitment_hex("evil.xyz", "abcd", "APAC-ID"),
            "0x64425a492fe62555c03a6208042a605998055f5fb9f7560a1133c3ae6a2cb613"
        );
    }

    #[test]
    fn caller_record_defaults_and_validation() {
        let rec = caller_record(&json!({
            "domain": "b-drain.xyz",
            "presentation_commitment": hex32(&keccak256(b"b-drain.xyz")),
            "region": "LATAM-BR"
        }))
        .unwrap();
        assert_eq!(rec.verdict, VERDICT_MALICIOUS);
        assert!(caller_record(&json!({"domain": "x.xyz", "region": "EU-DE"})).is_err());
        assert!(caller_record(&json!({
            "domain": "x.xyz",
            "presentation_commitment": hex32(&[1u8; 32]),
            "region": "EU-DE",
            "verdict": 9
        }))
        .is_err());
    }
}
