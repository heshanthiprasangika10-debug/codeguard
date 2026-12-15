"""SQLite persistence for scans and findings (no external DB server needed)."""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from codeguard.models import ScanResult

DB_PATH = Path(os.getenv("CODEGUARD_DB", Path(__file__).resolve().parent.parent / "data" / "codeguard.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    source        TEXT NOT NULL,              -- github | upload
    branch        TEXT,
    status        TEXT NOT NULL DEFAULT 'completed',
    score         INTEGER,
    grade         TEXT,
    files_scanned INTEGER DEFAULT 0,
    lines_scanned INTEGER DEFAULT 0,
    duration_ms   INTEGER DEFAULT 0,
    critical      INTEGER DEFAULT 0,
    high          INTEGER DEFAULT 0,
    medium        INTEGER DEFAULT 0,
    low           INTEGER DEFAULT 0,
    error         TEXT,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    rule_id   TEXT NOT NULL,
    title     TEXT NOT NULL,
    severity  TEXT NOT NULL,
    file      TEXT NOT NULL,
    line      INTEGER NOT NULL,
    col       INTEGER,
    snippet   TEXT,
    message   TEXT,
    fix       TEXT,
    cwe       TEXT,
    owasp     TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


@contextmanager
def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save_scan(result: ScanResult, source: str, branch: str | None = None) -> int:
    c = result.counts()
    with connect() as conn:
        cur = conn.execute(
            """INSERT INTO scans (target, source, branch, score, grade, files_scanned, lines_scanned, duration_ms,
                                  critical, high, medium, low, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (result.target, source, branch, result.score(), result.grade(), result.files_scanned,
             result.lines_scanned, result.duration_ms, c["critical"], c["high"], c["medium"], c["low"], _now()),
        )
        scan_id = cur.lastrowid
        conn.executemany(
            """INSERT INTO findings (scan_id, rule_id, title, severity, file, line, col, snippet, message, fix, cwe, owasp)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            [(scan_id, f.rule_id, f.title, str(f.severity), f.file, f.line, f.column, f.snippet, f.message, f.fix,
              f.cwe, f.owasp) for f in result.findings],
        )
        return scan_id


def save_failed_scan(target: str, source: str, error: str, branch: str | None = None) -> int:
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO scans (target, source, branch, status, error, created_at) VALUES (?,?,?,?,?,?)",
            (target, source, branch, "failed", error, _now()),
        )
        return cur.lastrowid


def list_scans(limit: int = 50) -> list[dict]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_scan(scan_id: int) -> dict | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        scan = dict(row)
        scan["findings"] = [dict(r) for r in conn.execute(
            """SELECT * FROM findings WHERE scan_id = ?
               ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                                      WHEN 'low' THEN 3 ELSE 4 END, file, line""", (scan_id,)).fetchall()]
        return scan


def delete_scan(scan_id: int) -> bool:
    with connect() as conn:
        return conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0


def stats() -> dict:
    with connect() as conn:
        totals = dict(conn.execute(
            """SELECT COUNT(*) AS scans, COALESCE(SUM(critical),0) AS critical, COALESCE(SUM(high),0) AS high,
                      COALESCE(SUM(medium),0) AS medium, COALESCE(SUM(low),0) AS low,
                      COALESCE(ROUND(AVG(score)),0) AS avg_score, COALESCE(SUM(lines_scanned),0) AS lines
               FROM scans WHERE status = 'completed'""").fetchone())
        top_rules = [dict(r) for r in conn.execute(
            """SELECT title, COUNT(*) AS count FROM findings GROUP BY title ORDER BY count DESC LIMIT 8""").fetchall()]
        trend = [dict(r) for r in conn.execute(
            """SELECT id, target, score, created_at FROM scans WHERE status = 'completed'
               ORDER BY id DESC LIMIT 15""").fetchall()][::-1]
        return {"totals": totals, "top_rules": top_rules, "trend": trend}
