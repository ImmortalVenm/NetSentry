"""Threat-intelligence feeds + your own blacklist, behind one fast matcher.

Default feeds (free, no account needed):
  * abuse.ch Feodo Tracker - botnet C2 server IPs (CC0)
  * FireHOL Level 1 - IPs/ranges actively attacking or abusing (private and
    bogon ranges are stripped so your own LAN is never flagged)
  * Hagezi Threat Intelligence Feeds "mini" - ~230k malware/phishing/C2 domains (GPL-3.0)
Optional:
  * abuse.ch ThreatFox (IOCs from the last 7 days; needs a free Auth-Key from auth.abuse.ch)

Lookups are O(log n) for IPv4 (sorted ranges + bisect) and O(labels) for
domains (suffix walk), with a result cache, so ~250k entries cost nothing per packet.
"""
from __future__ import annotations

import bisect
import ipaddress
import json
import logging
import threading
import time
import urllib.request
from pathlib import Path

from .util import data_dir

log = logging.getLogger("netsentry.feeds")

FEEDS = [
    {"id": "feodo", "name": "abuse.ch Feodo Tracker (botnet C2 IPs)", "kind": "ip", "default": True,
     "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "license": "CC0"},
    {"id": "firehol1", "name": "FireHOL Level 1 (attacking / abusive IPs)", "kind": "ip", "default": True,
     "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "license": "see FireHOL"},
    {"id": "hagezi_tif", "name": "Hagezi Threat Intelligence - mini (malware/phishing domains)", "kind": "domain", "default": True,
     "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.mini-onlydomains.txt", "license": "GPL-3.0"},
    {"id": "threatfox", "name": "abuse.ch ThreatFox (last 7 days, free Auth-Key required)", "kind": "threatfox",
     "default": False, "needs_key": True, "url": "https://threatfox-api.abuse.ch/api/v1/", "license": "CC0"},
]
MAX_BYTES = 60 * 1024 * 1024
UPDATE_EVERY = 12 * 3600


def _feed_dir() -> Path:
    p = data_dir() / "feeds"
    p.mkdir(exist_ok=True)
    return p


def _skip_net(net) -> bool:
    return (net.is_private or net.is_reserved or net.is_multicast or net.is_loopback or net.is_link_local
            or net.is_unspecified or net.prefixlen < 8)


class Matcher:
    def __init__(self):
        self.domains: dict[str, str] = {}
        self.v4: list[tuple[int, int, str]] = []
        self._v4_starts: list[int] = []
        self.v6: list[tuple] = []
        self.cache: dict = {}

    def add_entries(self, lines, source: str):
        v4 = []
        for raw in lines:
            parts = raw.split("#")[0].strip().lower().split()
            if not parts or parts[0].startswith(("!", ";")):
                continue
            # hosts-file format "0.0.0.0 bad.example" -> take the domain
            e = parts[1] if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1") else parts[0]
            if ":" in e and e.count(":") == 1 and e.split(":")[1].isdigit():
                e = e.split(":")[0]  # ip:port
            try:
                net = ipaddress.ip_network(e, strict=False)
                if _skip_net(net):
                    continue
                if net.version == 4:
                    v4.append((int(net.network_address), int(net.broadcast_address), source))
                else:
                    self.v6.append((net, source))
                continue
            except ValueError:
                pass
            d = e.lstrip("*.").rstrip(".")
            if "." in d and len(d) <= 253:
                self.domains.setdefault(d, source)
        self.v4.extend(v4)

    def finalize(self):
        # merge overlapping ranges so a single bisect is exact
        merged: list[tuple[int, int, str]] = []
        for s, e, src in sorted(self.v4):
            if merged and s <= merged[-1][1] + 1:
                ps, pe, psrc = merged[-1]
                merged[-1] = (ps, max(pe, e), psrc)
            else:
                merged.append((s, e, src))
        self.v4 = merged
        self._v4_starts = [s for s, _, _ in self.v4]
        self.cache.clear()

    def match(self, ip: str | None, name: str | None) -> str | None:
        key = (ip, name)
        if key in self.cache:
            return self.cache[key]
        res = None
        if ip:
            try:
                a = ipaddress.ip_address(ip)
                if a.is_private or a.is_reserved or a.is_loopback or a.is_link_local or a.is_multicast:
                    pass  # never flag LAN / reserved addresses, even if a feed lists a range overlapping them
                elif a.version == 4 and self.v4:
                    n = int(a)
                    i = bisect.bisect_right(self._v4_starts, n) - 1
                    if i >= 0 and self.v4[i][0] <= n <= self.v4[i][1]:
                        res = self.v4[i][2]
                elif a.version == 6:
                    for net, src in self.v6:
                        if a in net:
                            res = src
                            break
            except ValueError:
                pass
        if not res and name:
            parts = name.lower().rstrip(".").split(".")
            for k in range(len(parts) - 1):
                src = self.domains.get(".".join(parts[k:]))
                if src:
                    res = src
                    break
        if len(self.cache) > 200000:
            self.cache.clear()
        self.cache[key] = res
        return res

    def __len__(self):
        return len(self.domains) + len(self.v4) + len(self.v6)


class ThreatIntel:
    """Owns feed downloads + the manual blacklist; `match()` returns the source label or None."""

    def __init__(self, db):
        self.db = db
        self.matcher = Matcher()
        self.status: dict = db.get_setting("feed_status", {}) or {}
        self._lock = threading.Lock()
        self.rebuild()

    # settings
    def enabled(self) -> dict:
        saved = self.db.get_setting("feeds_enabled", {}) or {}
        return {f["id"]: saved.get(f["id"], f["default"]) for f in FEEDS}

    def set_enabled(self, d: dict):
        cur = self.enabled()
        cur.update({k: bool(v) for k, v in d.items() if k in cur})
        self.db.set_setting("feeds_enabled", cur)
        threading.Thread(target=self.update, kwargs={"force": False}, daemon=True).start()

    def set_manual(self, entries: list[str]):
        self.db.set_setting("blacklist", entries)
        self.rebuild()

    def info(self):
        en = self.enabled()
        return [{**{k: v for k, v in f.items() if k != "url"}, "enabled": en[f["id"]], **self.status.get(f["id"], {})}
                for f in FEEDS] + [{"id": "manual", "name": "Your blacklist", "enabled": True,
                                     "entries": len(self.db.get_setting("blacklist", []) or [])}]

    # loading
    def rebuild(self):
        m = Matcher()
        m.add_entries(self.db.get_setting("blacklist", []) or [], "Your blacklist")
        en = self.enabled()
        for f in FEEDS:
            p = _feed_dir() / f"{f['id']}.txt"
            if en.get(f["id"]) and p.exists():
                try:
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        m.add_entries(fh, f["name"].split(" (")[0])
                except Exception as e:
                    log.warning("could not load feed %s: %s", f["id"], e)
        m.finalize()
        with self._lock:
            self.matcher = m
        log.info("Threat intel loaded: %d entries", len(m))

    def match(self, ip, name=None):
        return self.matcher.match(ip, name)

    def __len__(self):
        return len(self.matcher)

    # downloading
    def _download(self, f) -> int:
        if f["kind"] == "threatfox":
            key = self.db.get_setting("threatfox_key", "")
            if not key:
                raise RuntimeError("no Auth-Key set")
            req = urllib.request.Request(f["url"], data=json.dumps({"query": "get_iocs", "days": 7}).encode(),
                                         headers={"Auth-Key": key, "User-Agent": "NetSentry/1.0",
                                                  "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                payload = json.loads(r.read(MAX_BYTES))
            if payload.get("query_status") != "ok":
                raise RuntimeError(payload.get("query_status", "error"))
            lines = []
            for ioc in payload.get("data") or []:
                v, t = ioc.get("ioc", ""), ioc.get("ioc_type", "")
                if t == "domain":
                    lines.append(v)
                elif t == "ip:port":
                    lines.append(v.rsplit(":", 1)[0])
                elif t == "url":
                    host = urllib.request.urlparse(v).hostname
                    if host:
                        lines.append(host)
            text = "\n".join(lines)
        else:
            req = urllib.request.Request(f["url"], headers={"User-Agent": "NetSentry/1.0"})
            with urllib.request.urlopen(req, timeout=90) as r:
                text = r.read(MAX_BYTES).decode("utf-8", "replace")
        target = _feed_dir() / f"{f['id']}.txt"
        tmp = target.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(target)
        return sum(1 for l in text.splitlines() if l.strip() and not l.startswith("#"))

    def update(self, force=False):
        en = self.enabled()
        changed = False
        for f in FEEDS:
            if not en.get(f["id"]):
                continue
            st = self.status.get(f["id"], {})
            if not force and time.time() - st.get("updated", 0) < UPDATE_EVERY:
                continue
            try:
                n = self._download(f)
                self.status[f["id"]] = {"updated": time.time(), "entries": n, "error": None}
                changed = True
            except Exception as e:
                self.status[f["id"]] = {**st, "error": str(e)[:200], "tried": time.time()}
                log.warning("feed %s update failed: %s", f["id"], e)
        self.db.set_setting("feed_status", self.status)
        if changed:
            self.rebuild()
