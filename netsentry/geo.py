"""Host enrichment: domain names (from sniffed DNS + reverse DNS), country and ASN.

Geolocation uses the free DB-IP Lite databases (CC BY 4.0, attribution to
https://db-ip.com is shown in the UI). They are optional: run
`python -m netsentry --update-geoip` once to download them.
"""
from __future__ import annotations

import datetime as dt
import gzip
import ipaddress
import logging
import shutil
import socket
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .util import data_dir

log = logging.getLogger("netsentry.geo")

try:
    import maxminddb  # type: ignore
except Exception:  # optional
    maxminddb = None

DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"


def is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
    except ValueError:
        return True


def update_geoip():
    """Download this month's (or last month's) DB-IP Lite country + ASN DBs."""
    out = data_dir()
    today = dt.date.today()
    months = [today.strftime("%Y-%m"), (today.replace(day=1) - dt.timedelta(days=1)).strftime("%Y-%m")]
    for kind in ("country", "asn"):
        for ym in months:
            url = DBIP_URL.format(kind=kind, ym=ym)
            target = out / f"dbip-{kind}-lite.mmdb"
            try:
                print(f"Downloading {url} ...")
                req = urllib.request.Request(url, headers={"User-Agent": "NetSentry/1.0"})
                with urllib.request.urlopen(req, timeout=60) as r, gzip.GzipFile(fileobj=r) as gz, open(
                    str(target) + ".tmp", "wb"
                ) as f:
                    shutil.copyfileobj(gz, f)
                (out / f"dbip-{kind}-lite.mmdb.tmp").replace(target)
                print(f"  saved {target}")
                break
            except Exception as e:
                print(f"  failed ({e}); trying previous month")
    print("Done. IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0.")


class Enricher:
    def __init__(self):
        self.dns_names: dict[str, str] = {}  # ip -> name seen in DNS answers
        self.sni_names: dict[str, str] = {}  # ip -> name the app asked for in TLS/QUIC
        self.rdns: dict[str, str | None] = {}
        self._pending = set()
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="rdns")
        self.country_db = self.asn_db = None
        self.geo_cache: dict[str, dict] = {}
        if maxminddb:
            for kind in ("country", "asn"):
                p = data_dir() / f"dbip-{kind}-lite.mmdb"
                if p.exists():
                    try:
                        setattr(self, f"{kind}_db", maxminddb.open_database(str(p)))
                    except Exception as e:
                        log.warning("could not open %s: %s", p, e)

    @property
    def geo_available(self):
        return self.country_db is not None

    def learn_dns(self, name: str, ip: str):
        name = name.rstrip(".").lower()
        if name and ip:
            if len(self.dns_names) > 200000:
                self.dns_names.clear()
            self.dns_names[ip] = name

    def learn_sni(self, ip: str, name: str):
        if ip and name:
            if len(self.sni_names) > 100000:
                self.sni_names.clear()
            self.sni_names[ip] = name.lower()

    def ips_for(self, domain: str) -> set[str]:
        """All IPs we've seen this domain (or its subdomains) resolve to / be requested on."""
        d = domain.lower().rstrip(".")
        out = set()
        for src in (self.dns_names, self.sni_names):
            for ip, n in list(src.items()):
                if n == d or n.endswith("." + d):
                    out.add(ip)
        return out

    def _do_rdns(self, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
        except Exception:
            name = None
        with self._lock:
            self.rdns[ip] = name
            self._pending.discard(ip)

    def name(self, ip: str) -> str | None:
        if ip in self.sni_names:
            return self.sni_names[ip]
        if ip in self.dns_names:
            return self.dns_names[ip]
        if ip in self.rdns:
            return self.rdns[ip]
        with self._lock:
            if ip not in self._pending and len(self._pending) < 200:
                self._pending.add(ip)
                self._pool.submit(self._do_rdns, ip)
        return None

    def geo(self, ip: str) -> dict:
        if ip in self.geo_cache:
            return self.geo_cache[ip]
        info = {"country": None, "cc": None, "asn": None, "org": None}
        if is_private(ip):
            info.update(country="Local network", cc="LAN")
        else:
            try:
                if self.country_db:
                    r = self.country_db.get(ip) or {}
                    c = r.get("country") or {}
                    info["cc"] = c.get("iso_code")
                    info["country"] = (c.get("names") or {}).get("en")
                if self.asn_db:
                    r = self.asn_db.get(ip) or {}
                    info["asn"] = r.get("autonomous_system_number")
                    info["org"] = r.get("autonomous_system_organization")
            except Exception:
                pass
        if len(self.geo_cache) > 50000:
            self.geo_cache.clear()
        self.geo_cache[ip] = info
        return info
