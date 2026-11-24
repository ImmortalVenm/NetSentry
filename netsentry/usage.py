"""Monthly data usage and an optional cap (GlassWire-style), for internet plans with a data limit.

Counts internet (WAN) traffic when packet capture is on; without capture only the adapter total is known,
so everything is counted. Usage is stored per day, so it survives restarts and history pruning."""
from __future__ import annotations

import calendar
import datetime as dt
import time


def cycle_bounds(today: dt.date, reset_day: int) -> tuple[dt.date, dt.date]:
    """[start, next_start) of the billing month that contains `today`."""
    reset_day = max(1, min(int(reset_day or 1), 28))
    start = today.replace(day=reset_day) if today.day >= reset_day else \
        (today.replace(day=1) - dt.timedelta(days=1)).replace(day=reset_day)
    y, m = (start.year + start.month // 12, start.month % 12 + 1)
    return start, dt.date(y, m, reset_day)


class DataUsage:
    def __init__(self, db, mon, alerts):
        self.db, self.mon, self.alerts = db, mon, alerts
        db.x("CREATE TABLE IF NOT EXISTS usage (day TEXT PRIMARY KEY, wan INTEGER DEFAULT 0, total INTEGER DEFAULT 0)")
        self._last = None

    def tick(self):
        """Every minute: add the traffic since the last tick to today's row."""
        cur = (self.mon.wan_bytes, self.mon.total_down + self.mon.total_up, bool(self.mon.sniffing))
        if self._last is None:
            self._last = cur
            return
        d_wan, d_tot = max(0, cur[0] - self._last[0]), max(0, cur[1] - self._last[1])
        if not cur[2]:
            d_wan = d_tot                   # no capture: can't split internet from LAN, count it all
        self._last = cur
        if d_wan or d_tot:
            day = dt.date.today().isoformat()
            self.db.x("INSERT INTO usage(day, wan, total) VALUES(?,?,?) ON CONFLICT(day) DO UPDATE SET "
                      "wan = wan + excluded.wan, total = total + excluded.total", (day, d_wan, d_tot))
        self.check()

    def status(self, today: dt.date | None = None) -> dict:
        today = today or dt.date.today()
        g = self.db.get_setting
        cap_gb, reset, count = float(g("cap_gb", 0) or 0), int(g("cap_reset_day", 1) or 1), g("cap_count", "wan")
        start, nxt = cycle_bounds(today, reset)
        rows = {r["day"]: r for r in self.db.q("SELECT day, wan, total FROM usage WHERE day>=? AND day<?",
                                                 (start.isoformat(), nxt.isoformat()))}
        col = "wan" if count == "wan" else "total"
        days, d = [], start
        while d < nxt:
            r = rows.get(d.isoformat())
            days.append({"day": d.isoformat(), "bytes": (r[col] if r else 0) if d <= today else None})
            d += dt.timedelta(days=1)
        used = sum(x["bytes"] or 0 for x in days)
        total_days = (nxt - start).days
        elapsed = (today - start).days + (time.localtime().tm_hour * 60 + time.localtime().tm_min) / 1440
        elapsed = max(elapsed, 0.25)
        cap = cap_gb * 1_000_000_000            # plans are sold in decimal GB
        projected = used / elapsed * total_days
        return {"cap": cap, "cap_gb": cap_gb, "used": used, "count": count, "start": start.isoformat(), "next": nxt.isoformat(),
                "days_left": (nxt - today).days, "total_days": total_days, "projected": projected,
                "pct": used / cap * 100 if cap else None, "days": days, "capture": bool(self.mon.sniffing)}

    def check(self):
        st = self.status()
        if not st["cap"]:
            return
        state = self.db.get_setting("cap_alerted", {}) or {}
        if state.get("cycle") != st["start"]:
            state = {"cycle": st["start"], "levels": []}
        gb = lambda b: f"{b / 1e9:.1f} GB"
        for level, sev in ((100, "critical"), (80, "warning")):
            if st["pct"] >= level and level not in state["levels"]:
                state["levels"].append(level)
                self.alerts.add("data_cap", sev, f"You've used {level}% of your monthly data" if level < 100 else "Monthly data limit reached",
                                f"{gb(st['used'])} of {gb(st['cap'])} used; the month resets in {st['days_left']} day(s). "
                                f"At this rate you'd use {gb(st['projected'])} this month.", dedupe_s=0)
                break
        self.db.set_setting("cap_alerted", state)
