"""Speed and ping measured from your own traffic - no test site contacted, no extra data used.

* Fastest speed seen: the highest internet throughput sustained for 10 seconds during normal use
  (downloads, streaming, updates), kept per day. It is a floor ("your line is at least this fast"),
  not your plan's maximum - ordinary browsing only uses full speed in short bursts.
* Ping to the sites you use: every outgoing TCP connection starts with SYN -> SYN-ACK; the time between
  the two is one network round trip to that server. SYNs that were re-sent are ignored (their timing is
  ambiguous - Karn's rule). Needs packet capture.
NetSentry's own speed tests are excluded so they don't count as "your traffic"."""
from __future__ import annotations

import datetime as dt
import statistics
import threading
import time
from collections import deque

WINDOW = 10                 # seconds of sustained throughput
MAX_PENDING = 4096


class PassiveMeter:
    def __init__(self, db, mon, speedtest=None):
        self.db, self.mon, self.speed = db, mon, speedtest
        db.x("CREATE TABLE IF NOT EXISTS passive_daily (day TEXT PRIMARY KEY, best_down REAL, best_down_ts REAL, "
             "best_up REAL, best_up_ts REAL, ping_med REAL, ping_n INTEGER)")
        self._lock = threading.Lock()
        self._last = None
        self.win_down: deque = deque(maxlen=WINDOW)
        self.win_up: deque = deque(maxlen=WINDOW)
        self.now_down = self.now_up = 0.0           # Mbps, 10-s average
        self.pending: dict[tuple, float | None] = {}  # (lport, remote, rport) -> SYN time (None = retransmitted)
        self.rtts: deque = deque(maxlen=5000)       # (ts, ms, remote)
        self.day = dt.date.today().isoformat()
        row = db.q("SELECT * FROM passive_daily WHERE day=?", (self.day,))
        self.today = dict(row[0]) if row else {"day": self.day, "best_down": 0.0, "best_down_ts": None,
                                               "best_up": 0.0, "best_up_ts": None, "ping_med": None, "ping_n": 0}
        self._dirty = False
        self._saved = 0.0

    # ---------------------------------------------------------------- throughput (called every second)
    def _testing(self) -> bool:
        st = getattr(self.speed, "state", None) or {}
        return bool(st.get("running")) or bool(st.get("finished_at") and time.time() - st["finished_at"] < WINDOW + 2)

    def tick(self, now=None):
        now = now or time.time()
        m = self.mon
        capture = bool(m.sniffing)
        cur = (m.wan_down, m.wan_up) if capture else (m.total_down, m.total_up)
        if self._last is None:
            self._last = (now, cur)
            return
        t0, prev = self._last
        self._last = (now, cur)
        dt_s = now - t0
        if dt_s <= 0 or dt_s > 5:                 # paused / slept: start a fresh window
            self.win_down.clear(); self.win_up.clear()
            return
        if self._testing():
            self.win_down.clear(); self.win_up.clear()
            self.now_down = self.now_up = 0.0
            return
        self.win_down.append(max(0, cur[0] - prev[0]) * 8 / dt_s / 1e6)
        self.win_up.append(max(0, cur[1] - prev[1]) * 8 / dt_s / 1e6)
        self.now_down = sum(self.win_down) / len(self.win_down)
        self.now_up = sum(self.win_up) / len(self.win_up)
        self._rollover()
        if len(self.win_down) == WINDOW:
            if self.now_down > (self.today["best_down"] or 0):
                self.today.update(best_down=round(self.now_down, 1), best_down_ts=now); self._dirty = True
            if self.now_up > (self.today["best_up"] or 0):
                self.today.update(best_up=round(self.now_up, 1), best_up_ts=now); self._dirty = True
        if now - self._saved > 60:
            self.save()

    def _rollover(self):
        today = dt.date.today().isoformat()
        if today != self.day:
            self.save(force=True)
            self.day = today
            self.today = {"day": today, "best_down": 0.0, "best_down_ts": None, "best_up": 0.0, "best_up_ts": None,
                          "ping_med": None, "ping_n": 0}

    def save(self, force=False):
        self._saved = time.time()
        p = self.ping_stats(since=time.mktime(dt.date.fromisoformat(self.day).timetuple()))
        if p["n"] != self.today.get("ping_n"):
            self.today.update(ping_med=p["median"], ping_n=p["n"]); self._dirty = True
        if not (self._dirty or force):
            return
        t = self.today
        self.db.x("INSERT OR REPLACE INTO passive_daily(day, best_down, best_down_ts, best_up, best_up_ts, ping_med, ping_n) "
                  "VALUES(?,?,?,?,?,?,?)", (t["day"], t["best_down"], t["best_down_ts"], t["best_up"], t["best_up_ts"],
                                            t["ping_med"], t["ping_n"]))
        self.db.x("DELETE FROM passive_daily WHERE day < ?", ((dt.date.today() - dt.timedelta(days=90)).isoformat(),))
        self._dirty = False

    # ---------------------------------------------------------------- handshake RTT (called from the packet engine)
    def syn(self, lport, remote, rport, ts):
        k = (lport, remote, rport)
        with self._lock:
            if k in self.pending:
                self.pending[k] = None            # retransmitted SYN: timing ambiguous, skip this connection
                return
            if len(self.pending) >= MAX_PENDING:
                for old in list(self.pending)[:MAX_PENDING // 4]:
                    self.pending.pop(old, None)
            self.pending[k] = ts

    def synack(self, lport, remote, rport, ts):
        with self._lock:
            t0 = self.pending.pop((lport, remote, rport), None)
        if t0 is None:
            return
        ms = (ts - t0) * 1000
        if 0.05 <= ms <= 3000:
            self.rtts.append((ts, ms, remote))

    def ping_stats(self, since):
        vals = sorted(ms for ts, ms, _ in list(self.rtts) if ts >= since)
        if not vals:
            return {"median": None, "p10": None, "p90": None, "n": 0}
        q = lambda f: vals[min(len(vals) - 1, int(f * (len(vals) - 1) + 0.5))]
        return {"median": round(statistics.median(vals), 1), "p10": round(q(0.1), 1), "p90": round(q(0.9), 1), "n": len(vals)}

    # ---------------------------------------------------------------- view
    def view(self, days=30):
        now = time.time()
        self._rollover()
        self.save()
        rows = {r["day"]: r for r in self.db.q("SELECT * FROM passive_daily WHERE day >= ? ORDER BY day",
                                                ((dt.date.today() - dt.timedelta(days=days - 1)).isoformat(),))}
        rows[self.day] = dict(self.today)
        last = (self.db.q("SELECT ts, down, up, ping FROM speedtests WHERE down IS NOT NULL ORDER BY ts DESC LIMIT 1") or [None])[0]
        hour = self.ping_stats(now - 3600)
        recent = [{"t": ts, "ms": round(ms, 1)} for ts, ms, _ in list(self.rtts) if ts >= now - 3600][-600:]
        return {"capture": bool(self.mon.sniffing), "now": {"down": round(self.now_down, 2), "up": round(self.now_up, 2)},
                "today": rows[self.day], "ping_hour": hour, "ping_recent": recent,
                "days": [rows[d] for d in sorted(rows)], "last_test": dict(last) if last else None, "testing": self._testing()}
