"""SQLite store for the finding lifecycle.

    fail    → open (a resolved finding that fails again is reopened)
    pass    → resolved, if it was open
    unknown → no change; an open finding stays open, and the gap is recorded as coverage
    absent  → resolved, if the check could see the whole scope and the resource is gone

Every transition is written to `events`, so the history of a finding is auditable.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from findings.checks import BY_ID
from findings.model import FAIL, PASS, UNKNOWN, Result

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    collected_at TEXT NOT NULL,
    results INTEGER NOT NULL,
    unknown INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    key TEXT PRIMARY KEY,
    check_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    severity TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'resolved')),
    detail TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved_at TEXT,
    reopen_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    key TEXT NOT NULL,
    change TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS coverage (
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    check_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_log (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    user TEXT NOT NULL,
    role TEXT NOT NULL,
    path TEXT NOT NULL,
    allowed INTEGER NOT NULL
);
"""


@dataclass
class ScanSummary:
    scan_id: int
    opened: list[str]
    reopened: list[str]
    resolved: list[str]
    unknown: int


def connect(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def _event(conn: sqlite3.Connection, scan_id: int, key: str, change: str, at: str) -> None:
    conn.execute("INSERT INTO events (scan_id, key, change, at) VALUES (?, ?, ?, ?)", (scan_id, key, change, at))


def record_scan(conn: sqlite3.Connection, results: list[Result], collected_at: str) -> ScanSummary:
    with conn:
        unknowns = [r for r in results if r.status == UNKNOWN]
        scan_id = conn.execute("INSERT INTO scans (collected_at, results, unknown) VALUES (?, ?, ?)", (collected_at, len(results), len(unknowns))).lastrowid
        summary = ScanSummary(scan_id, [], [], [], len(unknowns))

        for r in unknowns:
            conn.execute("INSERT INTO coverage VALUES (?, ?, ?, ?)", (scan_id, r.check_id, r.resource, r.detail))

        seen = {r.key for r in results if r.status in (PASS, FAIL)}
        for r in results:
            if r.status == UNKNOWN:
                continue
            row = conn.execute("SELECT state FROM findings WHERE key = ?", (r.key,)).fetchone()
            if r.status == FAIL:
                if row is None:
                    conn.execute(
                        "INSERT INTO findings (key, check_id, resource, severity, state, detail, first_seen, last_seen) VALUES (?, ?, ?, ?, 'open', ?, ?, ?)",
                        (r.key, r.check_id, r.resource, BY_ID[r.check_id].severity, r.detail, collected_at, collected_at),
                    )
                    _event(conn, scan_id, r.key, "opened", collected_at)
                    summary.opened.append(r.key)
                elif row["state"] == "resolved":
                    conn.execute(
                        "UPDATE findings SET state='open', detail=?, last_seen=?, resolved_at=NULL, reopen_count=reopen_count+1 WHERE key=?",
                        (r.detail, collected_at, r.key),
                    )
                    _event(conn, scan_id, r.key, "reopened", collected_at)
                    summary.reopened.append(r.key)
                else:
                    conn.execute("UPDATE findings SET detail=?, last_seen=? WHERE key=?", (r.detail, collected_at, r.key))
            elif row is not None and row["state"] == "open":
                conn.execute("UPDATE findings SET state='resolved', resolved_at=? WHERE key=?", (collected_at, r.key))
                _event(conn, scan_id, r.key, "resolved", collected_at)
                summary.resolved.append(r.key)

        # Resources that disappeared: only resolve when the check had full visibility of the scope.
        blind_checks = {r.check_id for r in unknowns}
        for row in conn.execute("SELECT key, check_id FROM findings WHERE state='open'").fetchall():
            if row["key"] not in seen and row["check_id"] not in blind_checks:
                conn.execute("UPDATE findings SET state='resolved', resolved_at=? WHERE key=?", (collected_at, row["key"]))
                _event(conn, scan_id, row["key"], "resolved (resource gone)", collected_at)
                summary.resolved.append(row["key"])
    return summary


def open_findings(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM findings WHERE state='open' ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, first_seen"
    ).fetchall()


def coverage_gaps(conn: sqlite3.Connection, scan_id: int | None = None) -> list[sqlite3.Row]:
    if scan_id is None:
        scan_id = conn.execute("SELECT max(id) FROM scans").fetchone()[0]
    return conn.execute("SELECT * FROM coverage WHERE scan_id = ? ORDER BY check_id, resource", (scan_id,)).fetchall()


def history(conn: sqlite3.Connection, key: str) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM events WHERE key = ? ORDER BY id", (key,)).fetchall()


def log_access(conn: sqlite3.Connection, user: str, role: str, path: str, allowed: bool) -> None:
    with conn:
        conn.execute("INSERT INTO access_log (user, role, path, allowed) VALUES (?, ?, ?, ?)", (user, role, path, int(allowed)))
