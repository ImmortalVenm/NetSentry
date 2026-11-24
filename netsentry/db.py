"""SQLite persistence: devices, alerts, per-minute traffic history, settings, known apps."""
from __future__ import annotations

import json
import sqlite3
import threading
import time

from .util import data_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT, hostname TEXT, vendor TEXT, dtype TEXT,
    custom_name TEXT, trusted INTEGER DEFAULT 0, notes TEXT,
    first_seen REAL, last_seen REAL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, kind TEXT, severity TEXT, title TEXT, detail TEXT,
    read INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS history (
    minute INTEGER, app TEXT, down INTEGER, up INTEGER,
    PRIMARY KEY (minute, app)
);
CREATE TABLE IF NOT EXISTS known_apps (
    exe TEXT PRIMARY KEY, name TEXT, first_seen REAL, sha256 TEXT
);
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS snapshots (k TEXT PRIMARY KEY, v TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS favorites (kind TEXT, value TEXT, PRIMARY KEY(kind, value));
"""


class DB:
    def __init__(self, path=None):
        self.path = path or str(data_dir() / "netsentry.db")
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(SCHEMA)
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.commit()

    def q(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def x(self, sql, args=()):
        with self._lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    # ---- settings -------------------------------------------------------
    def get_setting(self, k, default=None):
        r = self.q("SELECT v FROM settings WHERE k=?", (k,))
        if not r:
            return default
        try:
            return json.loads(r[0]["v"])
        except Exception:
            return default

    def set_setting(self, k, v):
        self.x("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, json.dumps(v)))

    def all_settings(self) -> dict:
        out = {}
        for r in self.q("SELECT k, v FROM settings"):
            try:
                out[r["k"]] = json.loads(r["v"])
            except Exception:
                pass
        return out

    # ---- snapshots (hosts file hash, DNS servers, proxy ...) -------------
    def get_snapshot(self, k):
        r = self.q("SELECT v FROM snapshots WHERE k=?", (k,))
        return r[0]["v"] if r else None

    def set_snapshot(self, k, v):
        self.x("INSERT OR REPLACE INTO snapshots(k,v,ts) VALUES(?,?,?)", (k, v, time.time()))

    # ---- history --------------------------------------------------------
    def add_history(self, rows):
        """rows: iterable of (minute, app, down, up)"""
        with self._lock:
            self.conn.executemany(
                """INSERT INTO history(minute, app, down, up) VALUES(?,?,?,?)
                   ON CONFLICT(minute, app) DO UPDATE SET
                   down = down + excluded.down, up = up + excluded.up""",
                rows,
            )
            self.conn.commit()

    def prune(self, days=30):
        cutoff = int(time.time() // 60) - days * 1440
        self.x("DELETE FROM history WHERE minute < ?", (cutoff,))
        self.x("DELETE FROM alerts WHERE ts < ?", (time.time() - days * 86400,))
