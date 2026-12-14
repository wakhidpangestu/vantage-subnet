//! SQLite WAL initialization, credit metering, and scan cache queries/upserts.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};

use vantage_core::pricing::DEFAULT_DEMO_CREDITS;

use super::scan::format_scan_response;
use super::{api_err, db_err, ApiErr};

pub(crate) fn open_conn(db_path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_millis(5000))?;
    Ok(conn)
}

pub(crate) fn open_read_conn(db_path: &Path) -> rusqlite::Result<Connection> {
    let conn = open_conn(db_path)?;
    conn.execute_batch("PRAGMA query_only=ON;")?;
    Ok(conn)
}

/// Initialize the SQLite WAL schema with the exact 18-column `scans` table and indexes.
pub fn init_db(db_path: &Path) -> rusqlite::Result<()> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = open_conn(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            sanitized_url TEXT NOT NULL,
            target_region TEXT NOT NULL,
            is_cloaked INTEGER NOT NULL,
            status_class TEXT NOT NULL,
            cloaking_delta REAL NOT NULL,
            risk_score REAL NOT NULL,
            drainer_signals TEXT NOT NULL,
            us_dc_json TEXT NOT NULL,
            regional_json TEXT NOT NULL,
            evidence_hash TEXT NOT NULL,
            probe_source TEXT NOT NULL,
            is_simulated INTEGER NOT NULL DEFAULT 1,
            execution_mode TEXT NOT NULL DEFAULT 'synthetic_simulation',
            scan_count INTEGER NOT NULL DEFAULT 1,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            UNIQUE(sanitized_url, target_region, execution_mode)
         );
         CREATE INDEX IF NOT EXISTS idx_scans_feed
            ON scans(is_simulated, is_cloaked, last_seen_at DESC, id DESC);
         CREATE INDEX IF NOT EXISTS idx_scans_lookup
            ON scans(sanitized_url, target_region, is_simulated, last_seen_at DESC);
         CREATE INDEX IF NOT EXISTS idx_scans_domain
            ON scans(domain, is_simulated, is_cloaked, last_seen_at DESC);
         CREATE TABLE IF NOT EXISTS api_metering (
            api_key_hash TEXT PRIMARY KEY,
            key_label TEXT NOT NULL,
            credits_limit INTEGER NOT NULL,
            credits_used INTEGER NOT NULL DEFAULT 0,
            last_used_at TEXT NOT NULL,
            is_issued INTEGER NOT NULL DEFAULT 0
         );",
    )?;
    let mut stmt = conn.prepare("PRAGMA table_info(api_metering)")?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !cols.iter().any(|c| c == "is_issued") {
        conn.execute(
            "ALTER TABLE api_metering ADD COLUMN is_issued INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

pub(crate) fn has_issued_keys(db_path: &Path) -> Result<bool, ApiErr> {
    let conn = open_read_conn(db_path).map_err(|e| db_err("has_issued_keys_open", e))?;
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM api_metering WHERE is_issued = 1 LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| db_err("has_issued_keys_query", e))?;
    Ok(found.is_some())
}

pub(crate) fn lookup_issued_key(
    db_path: &Path,
    key_hash: &str,
) -> Result<Option<(String, i64, i64, String)>, ApiErr> {
    let conn = open_read_conn(db_path).map_err(|e| db_err("lookup_issued_key_open", e))?;
    conn.query_row(
        "SELECT key_label, credits_limit, credits_used, last_used_at
         FROM api_metering
         WHERE api_key_hash = ?1 AND is_issued = 1",
        params![key_hash],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .optional()
    .map_err(|e| db_err("lookup_issued_key_query", e))
}

/// `(key_label, credits_limit, credits_used, last_used_at, is_issued)` for one metering row.
pub(crate) type MeteringRow = (String, i64, i64, String, i64);

pub(crate) fn lookup_metering_row(
    db_path: &Path,
    key_hash: &str,
) -> Result<Option<MeteringRow>, ApiErr> {
    let conn = open_read_conn(db_path).map_err(|e| db_err("lookup_metering_open", e))?;
    conn.query_row(
        "SELECT key_label, credits_limit, credits_used, last_used_at, is_issued
         FROM api_metering
         WHERE api_key_hash = ?1",
        params![key_hash],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )
    .optional()
    .map_err(|e| db_err("lookup_metering_query", e))
}

pub(crate) fn insert_issued_key(
    db_path: &Path,
    write_lock: &Mutex<()>,
    key_hash: &str,
    key_label: &str,
    now_iso: &str,
) -> Result<(), ApiErr> {
    let _guard = write_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut conn = open_conn(db_path).map_err(|e| db_err("insert_issued_key_open", e))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| db_err("insert_issued_key_tx", e))?;
    tx.execute(
        "INSERT INTO api_metering (api_key_hash, key_label, credits_limit, credits_used, last_used_at, is_issued)
         VALUES (?1, ?2, ?3, 0, ?4, 1)",
        params![key_hash, key_label, DEFAULT_DEMO_CREDITS, now_iso],
    )
    .map_err(|e| db_err("insert_issued_key_exec", e))?;
    tx.commit()
        .map_err(|e| db_err("insert_issued_key_commit", e))?;
    Ok(())
}

pub(crate) fn cache_age_millis(last_seen_at: &str) -> Option<i64> {
    let parsed = DateTime::parse_from_rfc3339(last_seen_at.trim()).ok()?;
    Some((Utc::now() - parsed.with_timezone(&Utc)).num_milliseconds())
}

pub(crate) fn charge_credit_tx(
    tx: &rusqlite::Transaction<'_>,
    key_hash: &str,
    key_label: &str,
    now_iso: &str,
    auth_mode: &str,
) -> Result<Value, ApiErr> {
    let updated = tx
        .execute(
            "INSERT INTO api_metering (api_key_hash, key_label, credits_limit, credits_used, last_used_at)
             VALUES (?1, ?2, ?3, 1, ?4)
             ON CONFLICT(api_key_hash) DO UPDATE SET
                 credits_used = api_metering.credits_used + 1,
                 last_used_at = excluded.last_used_at
             WHERE api_metering.credits_used < api_metering.credits_limit",
            params![key_hash, key_label, DEFAULT_DEMO_CREDITS, now_iso],
        )
        .map_err(|e| db_err("charge_credit_tx_upsert", e))?;

    if updated == 0 {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "API credit limit exceeded",
        ));
    }

    let (limit, used): (i64, i64) = tx
        .query_row(
            "SELECT credits_limit, credits_used FROM api_metering WHERE api_key_hash = ?1",
            params![key_hash],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| db_err("charge_credit_tx_select", e))?;

    Ok(json!({
        "key_label": key_label,
        "auth_mode": auth_mode,
        "billing_status": "demo_metering_not_billing",
        "credits_charged": 1,
        "credits_used": used,
        "credits_remaining": (limit - used).max(0),
    }))
}

pub(crate) fn refund_credit_sync(db_path: &Path, write_lock: &Mutex<()>, key_hash: &str) {
    let _guard = write_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok(mut conn) = open_conn(db_path) else {
        return;
    };
    let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
        return;
    };
    let _ = tx.execute(
        "UPDATE api_metering SET credits_used = MAX(0, credits_used - 1) WHERE api_key_hash = ?1",
        params![key_hash],
    );
    let _ = tx.commit();
}

pub(crate) enum ReserveOutcome {
    Cached(Value),
    Reserved(Value),
}

type CachedScanRow = (
    i64,
    String,
    String,
    String,
    i64,
    String,
    f64,
    f64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);

fn query_fresh_cache_row(
    conn: &Connection,
    sql: &str,
    sanitized_url: &str,
    target_region: &str,
    live_probe: bool,
    eff_live_ttl_s: i64,
    eff_clean_ttl_s: i64,
) -> Result<Option<(CachedScanRow, i64, i64, bool)>, ApiErr> {
    let row_opt: Option<CachedScanRow> = conn
        .query_row(sql, params![sanitized_url, target_region], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, f64>(6)?,
                r.get::<_, f64>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, String>(14)?,
            ))
        })
        .optional()
        .map_err(|e| db_err("scan_cache_lookup", e))?;

    let Some(row) = row_opt else {
        return Ok(None);
    };
    let row_is_cloaked = row.4 != 0;
    let row_is_flagged = row_is_cloaked || row.5 == "phishing_risk";
    let ttl_s = if row_is_flagged {
        eff_live_ttl_s
    } else {
        eff_clean_ttl_s
    };
    let age_ms_opt = cache_age_millis(&row.14);
    let is_fresh =
        !live_probe || age_ms_opt.is_some_and(|age_ms| age_ms <= ttl_s.saturating_mul(1000));
    if !is_fresh {
        return Ok(None);
    }
    let cache_age_s = age_ms_opt.map(|ms| (ms / 1000).max(0)).unwrap_or(0);
    Ok(Some((row, cache_age_s, ttl_s, row_is_cloaked)))
}

fn build_cached_scan_response(
    row: CachedScanRow,
    cache_age_s: i64,
    ttl_s: i64,
    row_is_cloaked: bool,
    stripped_params: &[String],
    metering: &Value,
) -> Value {
    let (
        _row_id,
        r_domain,
        r_san,
        r_reg,
        _r_cloaked,
        r_status_class,
        r_delta,
        r_risk,
        r_sigs,
        r_us_dc,
        r_regional,
        r_ev_hash,
        r_probe_src,
        r_exec_mode,
        _r_last_seen,
    ) = row;
    let sigs: Vec<String> = serde_json::from_str(&r_sigs).unwrap_or_default();
    let us_dc: Value = serde_json::from_str(&r_us_dc).unwrap_or(json!({}));
    let mut reg_v: Value = serde_json::from_str(&r_regional).unwrap_or(json!({}));
    let consensus_meta = reg_v
        .as_object_mut()
        .and_then(|o| o.remove("_consensus"))
        .unwrap_or(Value::Null);

    let multi_region_independent = consensus_meta
        .get("multi_region_independent")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let geo_verified = consensus_meta
        .get("geo_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let challenge_nonce = consensus_meta
        .get("challenge_nonce")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let slash24 = consensus_meta
        .get("consensus_slash24_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let obs_cnt = consensus_meta
        .get("miner_observations_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize);

    format_scan_response(
        &r_domain,
        &r_san,
        stripped_params,
        &r_reg,
        row_is_cloaked,
        &r_status_class,
        r_delta,
        r_risk,
        &sigs,
        &us_dc,
        &reg_v,
        &r_ev_hash,
        &r_probe_src,
        true,
        cache_age_s,
        ttl_s,
        metering,
        &r_exec_mode,
        multi_region_independent,
        geo_verified,
        challenge_nonce.as_deref(),
        slash24,
        obs_cnt,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reserve_scan_or_cache_sync(
    db_path: &Path,
    write_lock: &Mutex<()>,
    metering_key_hash: &str,
    key_label: &str,
    auth_mode: &str,
    sanitized_url: &str,
    target_region: &str,
    now_iso: &str,
    force_refresh: bool,
    live_probe: bool,
    stripped_params: &[String],
    live_ttl_s: i64,
    clean_ttl_s: i64,
) -> Result<ReserveOutcome, ApiErr> {
    let eff_live_ttl_s = live_ttl_s.clamp(1, 86_400);
    let eff_clean_ttl_s = clean_ttl_s.clamp(1, 3_600);
    let cache_sql = if live_probe {
        "SELECT id, domain, sanitized_url, target_region, is_cloaked, status_class,
                cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                evidence_hash, probe_source, execution_mode, last_seen_at
         FROM scans
         WHERE sanitized_url = ?1 AND target_region = ?2
           AND is_simulated = 0 AND execution_mode != 'synthetic_simulation'
         ORDER BY last_seen_at DESC, id DESC LIMIT 1"
    } else {
        "SELECT id, domain, sanitized_url, target_region, is_cloaked, status_class,
                cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                evidence_hash, probe_source, execution_mode, last_seen_at
         FROM scans
         WHERE sanitized_url = ?1 AND target_region = ?2
           AND is_simulated = 1
         ORDER BY last_seen_at DESC, id DESC LIMIT 1"
    };

    // Lock-free read check FIRST so cache hits never serialize behind the global write mutex.
    if !force_refresh {
        let read_conn = open_read_conn(db_path).map_err(|e| db_err("scan_open_read_cache", e))?;
        let metering_row: Option<(i64, i64)> = read_conn
            .query_row(
                "SELECT credits_limit, credits_used FROM api_metering WHERE api_key_hash = ?1",
                params![metering_key_hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| db_err("scan_read_metering", e))?;
        if let Some((limit, used)) = metering_row {
            if used >= limit {
                return Err(api_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "API credit limit exceeded",
                ));
            }
        }
        if let Some((row, cache_age_s, ttl_s, row_is_cloaked)) = query_fresh_cache_row(
            &read_conn,
            cache_sql,
            sanitized_url,
            target_region,
            live_probe,
            eff_live_ttl_s,
            eff_clean_ttl_s,
        )? {
            let row_id = row.0;
            drop(read_conn);
            let metering = {
                let _guard = write_lock
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let mut fast_conn = open_conn(db_path).map_err(|e| db_err("scan_fast_open", e))?;
                let tx = fast_conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| db_err("scan_fast_begin", e))?;
                let m = charge_credit_tx(&tx, metering_key_hash, key_label, now_iso, auth_mode)?;
                tx.execute(
                    "UPDATE scans SET scan_count = scan_count + 1 WHERE id = ?1",
                    params![row_id],
                )
                .map_err(|e| db_err("scan_fast_count_bump", e))?;
                tx.commit().map_err(|e| db_err("scan_fast_commit", e))?;
                m
            };
            return Ok(ReserveOutcome::Cached(build_cached_scan_response(
                row,
                cache_age_s,
                ttl_s,
                row_is_cloaked,
                stripped_params,
                &metering,
            )));
        }
    }

    let _guard = write_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut conn = open_conn(db_path).map_err(|e| db_err("scan_open_reserve", e))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| db_err("scan_begin_reserve", e))?;

    if !force_refresh {
        if let Some((row, cache_age_s, ttl_s, row_is_cloaked)) = query_fresh_cache_row(
            &tx,
            cache_sql,
            sanitized_url,
            target_region,
            live_probe,
            eff_live_ttl_s,
            eff_clean_ttl_s,
        )? {
            let row_id = row.0;
            let metering = charge_credit_tx(&tx, metering_key_hash, key_label, now_iso, auth_mode)?;
            tx.execute(
                "UPDATE scans SET scan_count = scan_count + 1 WHERE id = ?1",
                params![row_id],
            )
            .map_err(|e| db_err("scan_count_bump", e))?;
            tx.commit().map_err(|e| db_err("scan_cache_commit", e))?;
            return Ok(ReserveOutcome::Cached(build_cached_scan_response(
                row,
                cache_age_s,
                ttl_s,
                row_is_cloaked,
                stripped_params,
                &metering,
            )));
        }
    }

    let metering = charge_credit_tx(&tx, metering_key_hash, key_label, now_iso, auth_mode)?;
    tx.commit().map_err(|e| db_err("scan_reserve_commit", e))?;
    Ok(ReserveOutcome::Reserved(metering))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn upsert_scan_row_sync(
    db_path: &Path,
    write_lock: &Mutex<()>,
    domain: &str,
    sanitized_url: &str,
    target_region: &str,
    is_cloaked: bool,
    status_class: &str,
    cloaking_delta: f64,
    risk_score: f64,
    sigs_json: &str,
    base_json: &str,
    reg_db_json: &str,
    evidence_hash: &str,
    probe_source: &str,
    is_simulated_int: i64,
    execution_mode: &str,
    now_iso: &str,
) -> Result<(), ApiErr> {
    let _guard = write_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut conn = open_conn(db_path).map_err(|e| db_err("scan_open_write", e))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| db_err("scan_begin_write", e))?;
    tx.execute(
        "INSERT INTO scans (
            domain, sanitized_url, target_region, is_cloaked, status_class,
            cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
            evidence_hash, probe_source, is_simulated, execution_mode,
            scan_count, first_seen_at, last_seen_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 1, ?15, ?15)
        ON CONFLICT(sanitized_url, target_region, execution_mode) DO UPDATE SET
            is_cloaked = excluded.is_cloaked,
            status_class = excluded.status_class,
            cloaking_delta = excluded.cloaking_delta,
            risk_score = excluded.risk_score,
            drainer_signals = excluded.drainer_signals,
            us_dc_json = excluded.us_dc_json,
            regional_json = excluded.regional_json,
            evidence_hash = excluded.evidence_hash,
            probe_source = excluded.probe_source,
            is_simulated = excluded.is_simulated,
            scan_count = scans.scan_count + 1,
            last_seen_at = excluded.last_seen_at",
        params![
            domain,
            sanitized_url,
            target_region,
            i64::from(is_cloaked),
            status_class,
            cloaking_delta,
            risk_score,
            sigs_json,
            base_json,
            reg_db_json,
            evidence_hash,
            probe_source,
            is_simulated_int,
            execution_mode,
            now_iso,
        ],
    )
    .map_err(|e| db_err("scan_upsert", e))?;
    tx.commit().map_err(|e| db_err("scan_commit_write", e))?;
    Ok(())
}
