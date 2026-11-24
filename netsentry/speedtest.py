"""Internet speed test (Ookla-style dial in the UI).

Engines:
  * Cloudflare (built in, default): speed.cloudflare.com - the same public
    endpoints Cloudflare's own speed test and open-source CLIs use:
      GET /__down?bytes=N, POST /__up, GET /cdn-cgi/trace.
    Method: 20 idle latency probes on a warm connection (server time
    subtracted), then 4 parallel streams for 10 s download + 10 s upload, with
    latency probes every 0.5 s during load ("bufferbloat"). The first second
    of each phase is discarded as TCP ramp-up.
  * Ookla (optional): if you install Ookla's official Speedtest CLI and accept
    its license in Settings, NetSentry runs it and stores its result too.
    (Ookla's servers may only be used through their own clients.)
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import re
import shutil
import statistics
import threading
import time

from .util import data_dir, run

log = logging.getLogger("netsentry.speedtest")
HOST = "speed.cloudflare.com"
SCHEMA = """CREATE TABLE IF NOT EXISTS speedtests (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, engine TEXT,
            down REAL, up REAL, ping REAL, jitter REAL, loaded_down REAL, loaded_up REAL, grade TEXT,
            server TEXT, isp TEXT, ip TEXT, raw TEXT)"""
_CHUNK = os.urandom(64 * 1024)
# Cloudflare answers 403 (1-byte body) for /__down requests of 100 MB or more, so we request
# 90 MB pieces back to back (fewer requests per test = gentler on their rate limit); uploads use 25 MB POSTs.
# Since late 2026 Cloudflare also rate-limits large downloads from non-browser clients: about 10 tests
# an hour can earn an HTTP 429 with Retry-After of roughly an hour. We honour that: stop at once, remember
# the time, skip the download phase (or switch to Ookla) until it passes, and say so in the UI.
DOWN_BYTES = 90_000_000
UP_BYTES = 25_000_000
LIMIT_KEY = "cf_down_limited_until"


def _conn():
    return http.client.HTTPSConnection(HOST, timeout=15)


def bloat_grade(idle: float, loaded: float) -> str:
    d = max(0.0, loaded - idle)
    return "A+" if d < 5 else "A" if d < 30 else "B" if d < 60 else "C" if d < 200 else "D" if d < 400 else "F"


class SpeedTest:
    def __init__(self, db, alerts, enricher=None):
        self.db, self.alerts, self.enr = db, alerts, enricher
        db.x(SCHEMA)
        # older versions saved 0 Mbps when the download phase was refused - mark those "not measured"
        db.x("UPDATE speedtests SET down=NULL WHERE engine='cloudflare' AND down=0")
        self.state = {"running": False, "phase": "idle", "live_mbps": 0.0, "progress": 0.0, "error": None, "result": None}
        self._lock = threading.Lock()
        threading.Thread(target=self._scheduler, daemon=True, name="speedtest-sched").start()

    # ------------------------------------------------------------------ public
    def start(self, engine="cloudflare") -> bool:
        with self._lock:
            if self.state["running"]:
                return False
            self.state = {"running": True, "phase": "starting", "live_mbps": 0.0, "progress": 0.0, "error": None,
                          "result": None, "engine": engine, "samples": [], "warnings": [],
                          "started_at": time.time(), "finished_at": None, "down_result": None, "up_result": None}
        threading.Thread(target=self._run, args=(engine,), daemon=True, name="speedtest").start()
        return True

    def history(self, limit=200):
        return self.db.q("SELECT id, ts, engine, down, up, ping, jitter, loaded_down, loaded_up, grade, server, isp, ip "
                         "FROM speedtests ORDER BY ts DESC LIMIT ?", (limit,))

    def limited_until(self) -> float:
        t = float(self.db.get_setting(LIMIT_KEY, 0) or 0)
        return t if t > time.time() else 0.0

    def ookla_ready(self) -> bool:
        return bool(self.ookla_path()) and bool(self.db.get_setting("ookla_license_accepted", False))

    def ookla_path(self) -> str | None:
        p = shutil.which("speedtest") or shutil.which("speedtest.exe")
        local = data_dir() / "ookla" / "speedtest.exe"
        return p or (str(local) if local.exists() else None)

    # ------------------------------------------------------------------ runner
    def _run(self, engine):
        try:
            if engine == "cloudflare" and self.limited_until() and self.ookla_ready():
                engine = "ookla"      # Cloudflare would refuse the download right now: use Ookla instead
                self.state["engine"] = engine
                self.state.setdefault("warnings", []).append(
                    f"Used Ookla because Cloudflare is limiting downloads until {time.strftime('%H:%M', time.localtime(self.limited_until()))}")
            res = self._ookla() if engine == "ookla" else self._cloudflare()
            res["ts"] = time.time()
            res["engine"] = engine
            self.db.x("INSERT INTO speedtests(ts, engine, down, up, ping, jitter, loaded_down, loaded_up, grade, server, isp, ip, raw)"
                      " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (res["ts"], engine, res["down"], res["up"], res["ping"], res["jitter"], res.get("loaded_down"),
                       res.get("loaded_up"), res.get("grade"), res.get("server"), res.get("isp"), res.get("ip"),
                       json.dumps(res.get("raw"))[:20000] if res.get("raw") else None))
            self.state.update(result=res, phase="done", progress=1.0)
            self._compare(res)
        except Exception as e:
            log.warning("speed test failed: %s", e)
            self.state.update(error=str(e), phase="error")
        finally:
            self.state["finished_at"] = time.time()
            self.state["live_mbps"] = 0.0
            self.state["running"] = False

    def _compare(self, res):
        prev = [r["down"] for r in self.db.q("SELECT down FROM speedtests WHERE engine=? ORDER BY ts DESC LIMIT 11 OFFSET 1",
                                              (res["engine"],)) if r["down"]]
        if len(prev) >= 3 and res.get("down"):
            med = statistics.median(prev)
            if med and res["down"] < 0.5 * med:
                self.alerts.add("speedtest", "warning", "Internet slower than usual",
                                f"Download {res['down']:.0f} Mbps vs your usual {med:.0f} Mbps "
                                f"(upload {res['up']:.0f} Mbps, ping {res['ping']:.0f} ms).", dedupe_s=3 * 3600)

    def _scheduler(self):
        while True:
            time.sleep(300)
            try:
                hours = float(self.db.get_setting("speedtest_hours", 0) or 0)
                if hours <= 0 or self.state["running"]:
                    continue
                eng = self.db.get_setting("speedtest_engine", "cloudflare")
                if eng == "cloudflare" and self.limited_until() and not self.ookla_ready():
                    continue          # don't spend the schedule on a test that can't measure download
                last = self.db.q("SELECT MAX(ts) t FROM speedtests")[0]["t"] or 0
                if time.time() - last >= hours * 3600:
                    self.start(self.db.get_setting("speedtest_engine", "cloudflare"))
            except Exception:
                log.exception("speed test scheduler")

    # ------------------------------------------------------------------ Cloudflare
    def _latency_once(self, c) -> float | None:
        t0 = time.perf_counter()
        c.request("GET", "/__down?bytes=0", headers={"User-Agent": "NetSentry/1.0"})
        r = c.getresponse()
        r.read()
        dt = (time.perf_counter() - t0) * 1000
        m = re.search(r"dur=([\d.]+)", r.getheader("Server-Timing", "") or "")
        return max(0.1, dt - (float(m.group(1)) if m else 0.0))

    def _trace(self):
        c = _conn()
        c.request("GET", "/cdn-cgi/trace", headers={"User-Agent": "NetSentry/1.0"})
        txt = c.getresponse().read().decode("utf-8", "replace")
        c.close()
        return dict(line.split("=", 1) for line in txt.splitlines() if "=" in line)

    def _cloudflare(self, streams=4, seconds=10.0):
        st = self.state
        st["phase"] = "locating server"
        trace = self._trace()
        isp = None
        if self.enr and trace.get("ip"):
            isp = self.enr.geo(trace["ip"]).get("org")
        st["server"] = f"Cloudflare {trace.get('colo', '?')}"
        # idle latency
        st["phase"] = "latency"
        c = _conn()
        self._latency_once(c)  # warm up TLS
        lat = []
        for i in range(20):
            try:
                lat.append(self._latency_once(c))
            except Exception:
                c.close()
                c = _conn()
            st["progress"] = 0.05 * (i + 1) / 20
        c.close()
        if not lat:
            raise RuntimeError("Could not reach speed.cloudflare.com")
        ping = statistics.median(lat)
        jitter = statistics.mean(abs(a - b) for a, b in zip(lat, lat[1:])) if len(lat) > 1 else 0.0
        st["ping"], st["jitter"] = ping, jitter
        lim = self.limited_until()
        if lim:
            note = f"Cloudflare is limiting downloads from your internet address until {time.strftime('%H:%M', time.localtime(lim))}"
            st.setdefault("warnings", []).append(f"Download skipped: {note}")
            st["down_note"] = note
            down, loaded_down = None, []
        else:
            down, loaded_down = self._transfer("download", streams, seconds, 0.05, 0.50)
        st["down_result"] = down          # lets the UI fill in Download as soon as that phase ends
        up, loaded_up = self._transfer("upload", streams, seconds, 0.55, 0.45)
        st["up_result"] = up
        if down is None and up is None:
            raise RuntimeError("; ".join(st.get("warnings", [])) or "speed test failed")
        ld = statistics.median(loaded_down) if loaded_down else ping
        lu = statistics.median(loaded_up) if loaded_up else ping
        return {"down": down, "up": up, "ping": round(ping, 1), "jitter": round(jitter, 1),
                "loaded_down": round(ld, 1), "loaded_up": round(lu, 1), "grade": bloat_grade(ping, max(ld, lu)),
                "server": f"Cloudflare {trace.get('colo', '?')} ({trace.get('loc', '')})", "isp": isp, "ip": trace.get("ip")}

    def _transfer(self, kind, streams, seconds, p0, pspan):
        st = self.state
        st["phase"] = kind
        st["live_mbps"] = 0.0
        counter = [0] * streams
        stop = threading.Event()
        start = time.perf_counter()

        errors: list[str] = []
        refused: dict = {}            # first 403/429: stop every stream instead of hammering the server

        def dl(i):
            c = None
            while not stop.is_set():
                try:
                    if c is None:
                        c = _conn()
                    c.request("GET", f"/__down?bytes={DOWN_BYTES}", headers={"User-Agent": "NetSentry/1.0"})
                    r = c.getresponse()
                    if r.status != 200:
                        r.read()
                        errors.append(f"server answered HTTP {r.status}")
                        if r.status in (403, 429):
                            refused.setdefault("status", r.status)
                            refused.setdefault("retry_after", r.getheader("Retry-After"))
                            break
                        time.sleep(0.5)
                        continue
                    while not stop.is_set():
                        b = r.read(65536)
                        if not b:
                            break
                        counter[i] += len(b)
                    if stop.is_set():
                        break
                except Exception as e:
                    errors.append(f"{type(e).__name__}: {e}")
                    if c is not None:
                        c.close()
                    c = None
                    time.sleep(0.3)
            if c is not None:
                c.close()

        def ul(i):
            while not stop.is_set():
                c = _conn()
                try:
                    size = UP_BYTES
                    c.putrequest("POST", "/__up")
                    c.putheader("Content-Type", "application/octet-stream")
                    c.putheader("Content-Length", str(size))
                    c.putheader("User-Agent", "NetSentry/1.0")
                    c.endheaders()
                    sent = 0
                    while sent < size and not stop.is_set():
                        c.send(_CHUNK)
                        sent += len(_CHUNK)
                        counter[i] += len(_CHUNK)
                    if sent >= size:
                        r = c.getresponse()
                        r.read()
                        if r.status >= 400:
                            errors.append(f"server answered HTTP {r.status}")
                            time.sleep(0.5)
                except Exception as e:
                    if not stop.is_set():
                        errors.append(f"{type(e).__name__}: {e}")
                    time.sleep(0.2)
                finally:
                    c.close()

        workers = [threading.Thread(target=dl if kind == "download" else ul, args=(i,), daemon=True) for i in range(streams)]
        for w in workers:
            w.start()
        loaded, samples = [], []
        probe = _conn()
        last_t, last_b = start, 0
        warm_b = warm_t = None
        while True:
            time.sleep(0.5)
            now = time.perf_counter()
            total = sum(counter)
            el = now - start
            if warm_b is None and el >= 1.0:
                warm_b, warm_t = total, now
            inst = (total - last_b) * 8 / (now - last_t) / 1e6
            last_t, last_b = now, total
            st["live_mbps"] = round(inst, 1)
            samples.append(inst)
            st["progress"] = p0 + pspan * min(1.0, el / seconds)
            try:
                loaded.append(self._latency_once(probe))
            except Exception:
                probe.close()
                probe = _conn()
            if el >= seconds or (refused and total == 0 and el >= 1.0):
                break
        stop.set()
        probe.close()
        total = sum(counter)
        if warm_b is None or now - warm_t <= 0:
            mbps = total * 8 / max(now - start, 0.001) / 1e6
        else:
            mbps = (total - warm_b) * 8 / (now - warm_t) / 1e6
        st[f"{kind}_samples"] = samples
        if refused.get("status") == 429 and kind == "download":
            try:
                wait = max(60.0, min(float(refused.get("retry_after") or 3600), 6 * 3600))
            except ValueError:
                wait = 3600.0
            until = time.time() + wait
            self.db.set_setting(LIMIT_KEY, until)
            note = f"Cloudflare is limiting downloads from your internet address until {time.strftime('%H:%M', time.localtime(until))}"
            st["down_note"] = note
            log.warning("%s (HTTP 429, Retry-After %s)", note, refused.get("retry_after"))
            if total == 0 or mbps <= 0.01:
                st.setdefault("warnings", []).append(f"Download not measured: {note}")
                return None, loaded
        if total == 0 or mbps <= 0.01:
            reason = errors[0] if errors else "no data received"
            if kind == "download":
                st["down_note"] = reason
            log.warning("%s phase measured nothing: %s", kind, reason)
            st.setdefault("warnings", []).append(f"{kind.capitalize()} not measured ({reason})")
            return None, loaded
        return round(mbps, 1), loaded

    # ------------------------------------------------------------------ Ookla
    def _ookla(self):
        exe = self.ookla_path()
        if not exe:
            raise RuntimeError("Ookla Speedtest CLI not found. Install it from speedtest.net/apps/cli "
                               f"(put speedtest.exe on PATH or in {data_dir() / 'ookla'}).")
        if not self.db.get_setting("ookla_license_accepted", False):
            raise RuntimeError("Accept Ookla's license in Settings first (personal, non-commercial use).")
        self.state["phase"] = "running Ookla Speedtest (about 30 s)"
        self.state["progress"] = 0.3
        out = run([exe, "--format=json", "--progress=no", "--accept-license", "--accept-gdpr"], timeout=180)
        line = next((l for l in out.splitlines() if l.strip().startswith("{") and '"type":"result"' in l.replace(" ", "")), None)
        if not line:
            raise RuntimeError("Ookla CLI returned no result: " + out.strip()[:200])
        d = json.loads(line)
        ping = (d.get("ping") or {}).get("latency") or 0.0
        dn, upd = d.get("download") or {}, d.get("upload") or {}
        ld = ((dn.get("latency") or {}).get("iqm")) or ping
        lu = ((upd.get("latency") or {}).get("iqm")) or ping
        srv = d.get("server") or {}
        return {"down": round((dn.get("bandwidth") or 0) * 8 / 1e6, 1), "up": round((upd.get("bandwidth") or 0) * 8 / 1e6, 1),
                "ping": round(ping, 1), "jitter": round((d.get("ping") or {}).get("jitter") or 0.0, 1),
                "loaded_down": round(ld, 1), "loaded_up": round(lu, 1), "grade": bloat_grade(ping, max(ld, lu)),
                "server": f"{srv.get('name', '')} ({srv.get('location', '')})", "isp": d.get("isp"),
                "ip": (d.get("interface") or {}).get("externalIp"), "raw": {"url": (d.get("result") or {}).get("url"),
                                                                            "packetLoss": d.get("packetLoss")}}
