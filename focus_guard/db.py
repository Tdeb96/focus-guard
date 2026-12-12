"""SQLite storage. All timestamps are UTC epoch seconds."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    day TEXT NOT NULL,          -- local date, YYYY-MM-DD
    pool TEXT NOT NULL,         -- 'free' | 'earned'
    delta INTEGER NOT NULL,     -- +n earned, -1 spent
    kind TEXT NOT NULL,         -- 'spend' | 'quest' | 'adhoc' | 'git' | 'manual' | 'refund'
    ref TEXT,                   -- quest id, session id, ...
    note TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    device TEXT NOT NULL,
    start_ts INTEGER NOT NULL,
    end_ts INTEGER NOT NULL,
    reason TEXT,
    via TEXT,                   -- 'claude' | 'web' | 'cli'
    warned INTEGER NOT NULL DEFAULT 0,
    closed INTEGER NOT NULL DEFAULT 0
);
-- One row per (device, minute, service): seen in DNS during that minute.
CREATE TABLE IF NOT EXISTS dns_minutes (
    device TEXT NOT NULL,
    minute INTEGER NOT NULL,     -- epoch seconds, floored to the minute
    service TEXT NOT NULL,
    blocked INTEGER NOT NULL,    -- 1 = the query was blocked (an attempt)
    PRIMARY KEY (device, minute, service, blocked)
);
CREATE TABLE IF NOT EXISTS browser_visits (
    device TEXT NOT NULL,
    browser TEXT NOT NULL,
    ts INTEGER NOT NULL,
    domain TEXT NOT NULL,
    duration INTEGER,            -- seconds, when the browser records it (Chrome)
    PRIMARY KEY (device, browser, ts, domain)
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
"""


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    # 2026-12-12: an unlock opens only the sites picked for it (JSON list; NULL = everything, older sessions)
    if "sites" not in [r[1] for r in con.execute("PRAGMA table_info(sessions)")]:
        con.execute("ALTER TABLE sessions ADD COLUMN sites TEXT")
    return con


def kv_get(con: sqlite3.Connection, k: str, default: str | None = None) -> str | None:
    row = con.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    return row["v"] if row else default


def kv_set(con: sqlite3.Connection, k: str, v: str) -> None:
    con.execute("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
