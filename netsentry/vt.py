"""Optional VirusTotal lookups by SHA-256 (never uploads files).

Uses the free public API v3 (4 requests/minute, 500/day). Set your key in
Settings. Only the hash of an executable that used the network is sent.
"""
from __future__ import annotations

import json
import logging
import queue
import threading
import time
import urllib.error
import urllib.request

log = logging.getLogger("netsentry.vt")
API = "https://www.virustotal.com/api/v3/files/"
SCHEMA = """CREATE TABLE IF NOT EXISTS vt (sha256 TEXT PRIMARY KEY, ts REAL, found INTEGER,
            malicious INTEGER, suspicious INTEGER, harmless INTEGER, undetected INTEGER, label TEXT)"""


class VirusTotal:
    def __init__(self, db, alerts):
        self.db, self.alerts = db, alerts
        db.x(SCHEMA)
        self.q: "queue.PriorityQueue" = queue.PriorityQueue()
        self.queued: set[str] = set()
        self.names: dict[str, str] = {}
        self.last_error: str | None = None
        self._day, self._count = time.strftime("%Y%m%d"), 0
        threading.Thread(target=self._worker, daemon=True, name="virustotal").start()

    @property
    def key(self):
        return self.db.get_setting("vt_api_key", "") or ""

    def get(self, sha: str | None):
        if not sha:
            return None
        r = self.db.q("SELECT * FROM vt WHERE sha256=?", (sha,))
        return r[0] if r else None

    def request(self, sha: str, name: str = "", priority=5):
        if not sha or not self.key or sha in self.queued:
            return
        cur = self.get(sha)
        if cur and priority > 0 and time.time() - cur["ts"] < 7 * 86400:
            return
        self.queued.add(sha)
        self.names[sha] = name
        self.q.put((priority, time.time(), sha))

    def _worker(self):
        while True:
            _p, _t, sha = self.q.get()
            if not self.key:
                self.queued.discard(sha)
                continue
            today = time.strftime("%Y%m%d")
            if today != self._day:
                self._day, self._count = today, 0
            if self._count >= 480:
                self.last_error = "Daily VirusTotal quota reached; will resume tomorrow"
                time.sleep(600)
                self.q.put((_p, _t, sha))
                continue
            try:
                req = urllib.request.Request(API + sha, headers={"x-apikey": self.key, "User-Agent": "NetSentry/1.0"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    data = json.loads(r.read())
                attrs = data.get("data", {}).get("attributes", {})
                st = attrs.get("last_analysis_stats", {})
                label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
                self._save(sha, 1, st, label)
                self.last_error = None
                mal = st.get("malicious", 0)
                if mal:
                    name = self.names.get(sha, sha[:12])
                    self.alerts.add("virustotal", "critical" if mal >= 3 else "warning",
                                    f"VirusTotal: {name} flagged by {mal} engines",
                                    f"{label or 'no family label'}\nhttps://www.virustotal.com/gui/file/{sha}", dedupe_s=86400)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    self._save(sha, 0, {}, None)
                elif e.code == 429:
                    self.last_error = "Rate limited by VirusTotal; backing off"
                    time.sleep(60)
                    self.q.put((_p, _t, sha))
                    continue
                elif e.code in (401, 403):
                    self.last_error = "VirusTotal rejected the API key"
                else:
                    self.last_error = f"VirusTotal HTTP {e.code}"
            except Exception as e:
                self.last_error = f"VirusTotal error: {e}"
            finally:
                self._count += 1
            self.queued.discard(sha)
            time.sleep(16)  # free tier: 4 requests / minute

    def _save(self, sha, found, st, label):
        self.db.x("INSERT OR REPLACE INTO vt VALUES(?,?,?,?,?,?,?,?)",
                  (sha, time.time(), found, st.get("malicious", 0), st.get("suspicious", 0),
                   st.get("harmless", 0), st.get("undetected", 0), label))
