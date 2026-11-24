"""Network-wide DNS: read the query log of Pi-hole (v6, or v5 legacy) or AdGuard Home running on your network,
so NetSentry can show which sites EVERY device (TV, speakers, phones) looks up - not just this PC - and alert
when one of them looks up a known-bad domain.

Read-only: NetSentry never changes your Pi-hole / AdGuard settings. Credentials stay on this PC."""
from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, deque

from .detection import domain_flags

log = logging.getLogger("netsentry.netdns")
POLL_S = 30
# Pi-hole v6 status strings that mean "blocked"; v5 numeric codes for the same
PIHOLE6_BLOCKED = {"GRAVITY", "REGEX", "DENYLIST", "EXTERNAL_BLOCKED_IP", "EXTERNAL_BLOCKED_NULL", "EXTERNAL_BLOCKED_NXRA",
                   "GRAVITY_CNAME", "REGEX_CNAME", "DENYLIST_CNAME", "DBBUSY", "SPECIAL_DOMAIN", "EXTERNAL_BLOCKED_EDE15"}
PIHOLE5_BLOCKED = {1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16}


def _entry(t, ip, name, domain, qtype, blocked, status):
    return {"t": float(t), "ip": str(ip or ""), "client": str(name or ""), "domain": str(domain or "").lower().rstrip("."),
            "type": str(qtype or ""), "blocked": bool(blocked), "status": str(status or "")}


def parse_pihole6(d: dict) -> list[dict]:
    out = []
    for q in d.get("queries") or []:
        c = q.get("client")
        ip, name = (c.get("ip"), c.get("name")) if isinstance(c, dict) else (c, None)
        st = str(q.get("status") or "").upper()
        out.append(_entry(q.get("time", 0), ip, name, q.get("domain"), q.get("type"), st in PIHOLE6_BLOCKED, st))
    return out


def parse_pihole5(d: dict) -> list[dict]:
    out = []
    for row in d.get("data") or []:
        if len(row) < 5:
            continue
        try:
            code = int(row[4])
        except (TypeError, ValueError):
            code = -1
        out.append(_entry(row[0], row[3], None, row[2], row[1], code in PIHOLE5_BLOCKED, code))
    return out


def parse_adguard(d: dict) -> list[dict]:
    out = []
    for q in d.get("data") or []:
        try:
            t = dt.datetime.fromisoformat(str(q.get("time", "")).replace("Z", "+00:00")[:32]).timestamp()
        except ValueError:
            t = time.time()
        qq = q.get("question") or {}
        reason = str(q.get("reason") or "")
        name = (q.get("client_info") or {}).get("name")
        out.append(_entry(t, q.get("client"), name, qq.get("name") or qq.get("host"), qq.get("type"),
                          reason.startswith("Filtered") and reason != "FilteredSafeSearch", reason))
    return out


class NetworkDNS:
    def __init__(self, db, alerts, scanner, intel):
        self.db, self.alerts, self.scanner, self.intel = db, alerts, scanner, intel
        self.recent: deque = deque(maxlen=5000)
        self.clients: dict[str, dict] = {}
        self.last_t = 0.0
        self.sid = None
        self.flavor = None          # "pihole6" | "pihole5" | "adguard"
        self.error = None
        self.last_ok = 0.0
        self._lock = threading.Lock()
        self._alerted: dict[tuple, float] = {}
        threading.Thread(target=self._loop, daemon=True, name="netdns").start()

    # ---------------------------------------------------------------- config / http
    def cfg(self):
        g = self.db.get_setting
        src = g("dns_source", "none")
        return {"source": src, "url": (g("dns_url", "") or "").rstrip("/"), "user": g("dns_user", "") or "",
                "password": g("pihole_password" if src == "pihole" else "adguard_password", "") or ""}

    @staticmethod
    def _local_host(url) -> bool:
        import ipaddress
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        try:
            return ipaddress.ip_address(host).is_private
        except ValueError:
            return "." not in host or host.endswith((".local", ".lan", ".home", ".home.arpa", ".internal", ".hole"))

    @classmethod
    def _req(cls, url, data=None, headers=None, timeout=10):
        ctx = ssl.create_default_context()
        if cls._local_host(url):            # Pi-hole / AdGuard on your LAN usually use self-signed certificates
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, data=data, headers={"User-Agent": "NetSentry", **(headers or {})},
                                     method="POST" if data is not None else "GET")
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return json.loads(r.read().decode("utf-8", "replace") or "{}")

    def _pihole_auth(self, c):
        try:
            d = self._req(c["url"] + "/api/auth", json.dumps({"password": c["password"]}).encode(),
                          {"Content-Type": "application/json"})
        except urllib.error.HTTPError as e:
            if e.code == 404:
                self.flavor = "pihole5"
                return
            if e.code == 401:
                raise RuntimeError("Pi-hole rejected the password (use the web-interface password or an app password)")
            raise
        sess = d.get("session") or {}
        if not sess.get("valid"):
            raise RuntimeError(sess.get("message") or "Pi-hole login failed")
        self.flavor, self.sid = "pihole6", sess.get("sid")

    def fetch(self) -> list[dict]:
        c = self.cfg()
        if c["source"] == "none" or not c["url"]:
            return []
        if c["source"] == "adguard":
            self.flavor = "adguard"
            h = {}
            if c["user"]:
                h["Authorization"] = "Basic " + base64.b64encode(f"{c['user']}:{c['password']}".encode()).decode()
            return parse_adguard(self._req(c["url"] + "/control/querylog?limit=500", headers=h))
        if self.flavor not in ("pihole6", "pihole5"):
            self._pihole_auth(c)
        if self.flavor == "pihole5":
            q = urllib.parse.urlencode({"getAllQueries": 500, "auth": c["password"]})
            return parse_pihole5(self._req(c["url"] + "/admin/api.php?" + q))
        h = {"X-FTL-SID": self.sid} if self.sid else {}
        try:
            return parse_pihole6(self._req(c["url"] + "/api/queries?length=1000", headers=h))
        except urllib.error.HTTPError as e:
            if e.code == 401:              # session expired: log in again once
                self._pihole_auth(c)
                h = {"X-FTL-SID": self.sid} if self.sid else {}
                return parse_pihole6(self._req(c["url"] + "/api/queries?length=1000", headers=h))
            raise

    # ---------------------------------------------------------------- polling
    def _loop(self):
        while True:
            c = self.cfg()
            if c["source"] != "none" and c["url"]:
                try:
                    self.ingest(self.fetch())
                    self.error, self.last_ok = None, time.time()
                except Exception as e:
                    self.error = str(e)[:200]
                    self.flavor = self.flavor if self.flavor == "adguard" else None
                    log.debug("network DNS poll failed: %s", e)
            time.sleep(POLL_S)

    def reset(self):
        with self._lock:
            self.recent.clear()
            self.clients.clear()
            self.last_t, self.sid, self.flavor, self.error = 0.0, None, None, None

    def ingest(self, entries: list[dict]):
        new = sorted((e for e in entries if e["t"] > self.last_t and e["domain"]), key=lambda e: e["t"])
        if not new:
            return
        names = self._device_names()
        with self._lock:
            for e in new:
                e["device"] = names.get(e["ip"]) or e["client"] or e["ip"]
                self.recent.append(e)
                c = self.clients.setdefault(e["ip"], {"ip": e["ip"], "queries": 0, "blocked": 0, "last": 0, "domains": Counter()})
                c["queries"] += 1
                c["blocked"] += e["blocked"]
                c["last"] = max(c["last"], e["t"])
                c["name"] = e["device"]
                c["domains"][e["domain"]] += 1
                if len(c["domains"]) > 600:
                    c["domains"] = Counter(dict(c["domains"].most_common(400)))
            self.last_t = new[-1]["t"]
        for e in new:
            self._check(e)

    def _device_names(self):
        try:
            return {d["ip"]: d.get("display_name") or d.get("vendor") for d in self.scanner.devices() if d.get("ip")}
        except Exception:
            return {}

    def _check(self, e):
        threat = self.intel.match(None, e["domain"]) if self.intel else None
        if not threat:
            return
        key = (e["ip"], e["domain"])
        if time.time() - self._alerted.get(key, 0) < 6 * 3600:
            return
        self._alerted[key] = time.time()
        what = "and your DNS filter blocked it" if e["blocked"] else "and it was NOT blocked"
        self.alerts.add("lan_dns", "critical" if not e["blocked"] else "warning",
                        f"{e['device']} looked up a known-bad domain", f"{e['domain']} ({threat}) {what}. Device IP {e['ip']}.",
                        dedupe_s=3600)

    # ---------------------------------------------------------------- views
    def view(self, client=None, limit=500):
        c = self.cfg()
        with self._lock:
            rec = [e for e in self.recent if not client or e["ip"] == client][-limit:][::-1]
            clients = sorted(({k: v for k, v in x.items() if k != "domains"} | {"top": x["domains"].most_common(8)}
                              for x in self.clients.values()), key=lambda x: -x["queries"])
            doms = Counter()
            for x in self.clients.values():
                if not client or x["ip"] == client:
                    doms.update(x["domains"])
        top = []
        for name, n in doms.most_common(300):
            flags = domain_flags(name)
            threat = self.intel.match(None, name) if self.intel else None
            top.append({"name": name, "count": n, "flags": flags, "threat": threat})
        return {"source": c["source"], "flavor": self.flavor, "url": c["url"], "error": self.error, "last_ok": self.last_ok,
                "clients": clients, "recent": rec, "domains": top}

    def device_summary(self, ip):
        with self._lock:
            x = self.clients.get(ip)
            if not x:
                return None
            return {"queries": x["queries"], "blocked": x["blocked"], "last": x["last"], "top": x["domains"].most_common(15)}

    def test(self):
        self.reset()
        entries = self.fetch()
        self.ingest(entries)
        self.error, self.last_ok = None, time.time()
        return f"Connected to {'AdGuard Home' if self.flavor == 'adguard' else 'Pi-hole ' + ('v6' if self.flavor == 'pihole6' else 'v5')}: " \
               f"{len(entries)} recent queries from {len({e['ip'] for e in entries})} device(s)."

    def diag(self):
        c = self.cfg()
        if c["source"] == "none":
            return "info", "Off (Settings → Network-wide DNS)"
        if self.error:
            return "warn", f"{c['url']}: {self.error}"
        if not self.last_ok:
            return "info", "Connecting…"
        return "ok", f"{self.flavor} at {c['url']} · {len(self.clients)} device(s) · last read {int(time.time() - self.last_ok)} s ago"
