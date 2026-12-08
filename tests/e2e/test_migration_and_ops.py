"""Regression tests for the remaining MEDIUM findings.

* `--create-subnet` / `start_call` failures must fail loudly, not `pass` silently.
* The `scans` migration must be atomic, backed up, idempotent and self-repairing.
"""
from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from api.server import _init_db, _migrate_scans_table  # noqa: E402

LEGACY_DDL = """
CREATE TABLE scans (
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
    scan_count INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(sanitized_url, target_region)
)
"""

INSERT_COLS = (
    "INSERT INTO scans (domain, sanitized_url, target_region, is_cloaked, status_class,"
    " cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json, evidence_hash,"
    " probe_source, scan_count, first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)


def _db(name: str) -> Path:
    return Path(tempfile.mkdtemp(prefix="vantage_mig_")) / name


def _make_legacy(path: Path, rows: int = 5) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute(LEGACY_DDL)
        for i in range(rows):
            conn.execute(INSERT_COLS, (
                f"d{i}.example", f"https://d{i}.example", "APAC-ID", 0, "clean",
                0.0, 0.0, "[]", "{}", "{}", f"hash{i}",
                "http_prober_v1" if i % 2 == 0 else "synthetic", 1,
                "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))
        conn.commit()
    finally:
        conn.close()


def test_migration_preserves_rows_and_adds_columns() -> None:
    db = _db("legacy.db")
    _make_legacy(db, rows=7)
    _init_db(db)

    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
        assert "is_simulated" in cols and "execution_mode" in cols
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 7
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert any(t.startswith("scans_backup_") for t in tables), "backup table must exist"
        # probe_source -> execution_mode mapping
        running = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE execution_mode='single_host_canary'"
        ).fetchone()[0]
        assert running == 4  # every other row used http_prober_v1
    finally:
        conn.close()


def test_migration_is_idempotent() -> None:
    db = _db("idem.db")
    _make_legacy(db, rows=3)
    _init_db(db)
    _init_db(db)
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 3
    finally:
        conn.close()


def test_migration_rolls_back_on_failure() -> None:
    """An interruption must not destroy the table."""
    db = _db("rollback.db")
    _make_legacy(db, rows=4)

    class FailingConnection(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):  # type: ignore[override]
            if "DROP TABLE scans_legacy" in str(sql):
                raise RuntimeError("injected failure")
            return super().execute(sql, *args, **kwargs)

    conn = sqlite3.connect(db, factory=FailingConnection)
    conn.row_factory = sqlite3.Row
    conn.isolation_level = None
    try:
        with pytest.raises(RuntimeError):
            _migrate_scans_table(conn)
        # Original data must survive the rollback.
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 4
        cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
        assert cols, "scans table must still exist after rollback"
        leftover = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='scans_legacy'").fetchone()[0]
        assert leftover == 0, "no temporary table may be left behind"
    finally:
        conn.close()


def test_migration_repairs_half_migrated_database() -> None:
    """A database left mid-migration by an older build must be repairable."""
    db = _db("half.db")
    _make_legacy(db, rows=2)

    conn = sqlite3.connect(db)
    try:
        conn.execute("ALTER TABLE scans RENAME TO scans_legacy")
        conn.execute(LEGACY_DDL)
        conn.execute(
            "INSERT INTO scans (domain, sanitized_url, target_region, is_cloaked, status_class,"
            " cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,"
            " evidence_hash, probe_source, scan_count, first_seen_at, last_seen_at)"
            " SELECT domain, sanitized_url, target_region, is_cloaked, status_class, cloaking_delta,"
            " risk_score, drainer_signals, us_dc_json, regional_json, evidence_hash, probe_source,"
            " scan_count, first_seen_at, last_seen_at FROM scans_legacy")
        conn.commit()
    finally:
        conn.close()

    _init_db(db)

    conn2 = sqlite3.connect(db)
    try:
        assert conn2.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
        leftover = conn2.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='scans_legacy'").fetchone()[0]
        assert leftover == 0
    finally:
        conn2.close()


def test_browser_trigger_does_not_mask_start_failure() -> None:
    """`start_call` failure must surface in the blocked report, not be swallowed."""
    src = (ROOT / "scripts" / "ops" / "run_subtensor_localnet_proof.py").read_text(encoding="utf-8")
    # The old code did `pass` after detecting a non-"already" start error.
    assert "SUBNET_START_FAILED" in src, "start failure must produce an explicit blocker"
    assert "METAGRAPH_EMPTY_AFTER_CREATE" in src, (
        "creating a subnet must be verified, not assumed")


def test_migration_rechecks_schema_after_begin_immediate() -> None:
    """If another connection finishes migrating before BEGIN IMMEDIATE, do not duplicate backups."""
    db = _db("recheck.db")
    _make_legacy(db, rows=3)

    class RacingConnection(sqlite3.Connection):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._raced = False

        def execute(self, sql, *args, **kwargs):  # type: ignore[override]
            if not self._raced and "BEGIN IMMEDIATE" in str(sql):
                self._raced = True
                # Simulate another connection migrating before we acquire the write lock.
                _init_db(db)
            return super().execute(sql, *args, **kwargs)

    conn = sqlite3.connect(db, factory=RacingConnection)
    conn.row_factory = sqlite3.Row
    conn.isolation_level = None
    try:
        _migrate_scans_table(conn)
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 3
        backups = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'scans_backup_%'"
            )
        ]
        assert len(backups) == 1, "second migrator should exit cleanly after re-checking PRAGMA table_info"
    finally:
        conn.close()
