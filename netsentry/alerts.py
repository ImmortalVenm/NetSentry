"""Alerting + system monitors (GlassWire "Log Analysis" equivalents, all free here).

Monitors:
  * first network activity of an app            * new device on the LAN
  * hosts / lmhosts file modified               * DNS server settings changed
  * proxy settings changed                      * new autostart (Run key) entry
  * inbound RDP connection                      * ARP spoofing (gateway MAC change / conflict)
  * evil-twin Wi-Fi (same SSID, weaker security) * suspicious app (risk heuristics)
  * traffic to a host on your IP/domain blacklist
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import threading
import time

from .feeds import ThreatIntel
from .util import IS_WINDOWS, file_sha256_text, run

log = logging.getLogger("netsentry.alerts")

try:
    from plyer import notification  # type: ignore
except Exception:
    notification = None

SEV_ORDER = {"info": 0, "warning": 1, "critical": 2}

DEFAULT_MONITORS = {
    "first_activity": True, "new_device": True, "system_file": True, "dns_settings": True,
    "proxy_settings": True, "autostart": True, "rdp": True, "arp_spoof": True,
    "evil_twin": True, "suspicious_app": True, "blacklist": True, "beaconing": True,
    "upload_heavy": True, "virustotal": True, "suspicious_port": True, "watched_app": True, "speedtest": True, "firewall": True, "report": True,
    "device_offline": True, "data_cap": True, "lan_dns": True,
}


def _auth_rank(a: str) -> int:
    a = a.lower()
    if "wpa3" in a:
        return 4
    if "wpa2" in a:
        return 3
    if "wpa" in a:
        return 2
    if "wep" in a:
        return 1
    return 0  # open


class AlertManager:
    def __init__(self, db):
        self.db = db
        self.monitors = {**DEFAULT_MONITORS, **(db.get_setting("monitors", {}) or {})}
        self.desktop_notify = db.get_setting("desktop_notify", True)
        self.blacklist = ThreatIntel(db)  # feeds + your own list; .match(ip, name) -> source or None
        self.notifier = None  # set by the tray icon when running
        self.remote = None    # RemoteNotifier (phone / email), set by __main__
        self._recent: dict[str, float] = {}
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- core
    def add(self, kind: str, severity: str, title: str, detail: str = "", dedupe_s: int = 600):
        if not self.monitors.get(kind, True):
            return
        key = hashlib.sha1(f"{kind}|{title}".encode()).hexdigest()
        with self._lock:
            now = time.time()
            if now - self._recent.get(key, 0) < dedupe_s:
                return
            self._recent[key] = now
        self.db.x("INSERT INTO alerts(ts, kind, severity, title, detail) VALUES(?,?,?,?,?)",
                  (time.time(), kind, severity, title, detail))
        log.info("[%s] %s - %s", severity.upper(), title, detail)
        if self.remote is not None:
            self.remote.enqueue(kind, severity, title, detail)
        if self.desktop_notify and SEV_ORDER.get(severity, 0) >= 1:
            try:
                if self.notifier:
                    self.notifier(f"NetSentry: {title}", detail[:250])
                elif notification:
                    notification.notify(title=f"NetSentry: {title}", message=detail[:250], app_name="NetSentry", timeout=8)
            except Exception:
                pass

    def all(self, limit=500, unread_only=False):
        sql = "SELECT * FROM alerts" + (" WHERE read=0" if unread_only else "") + " ORDER BY ts DESC LIMIT ?"
        return self.db.q(sql, (limit,))

    def unread_count(self):
        return self.db.q("SELECT COUNT(*) c FROM alerts WHERE read=0")[0]["c"]

    def mark_read(self, ids=None):
        if ids:
            self.db.x(f"UPDATE alerts SET read=1 WHERE id IN ({','.join('?' * len(ids))})", tuple(ids))
        else:
            self.db.x("UPDATE alerts SET read=1")

    def reload_settings(self):
        """After a settings import."""
        self.monitors = {**DEFAULT_MONITORS, **(self.db.get_setting("monitors", {}) or {})}
        self.desktop_notify = self.db.get_setting("desktop_notify", True)
        self.blacklist.rebuild()

    def set_monitors(self, m: dict):
        self.monitors.update({k: bool(v) for k, v in m.items() if k in DEFAULT_MONITORS})
        self.db.set_setting("monitors", self.monitors)

    def set_blacklist(self, entries: list[str]):
        self.blacklist.set_manual(entries)

    def since(self, ts: float):
        return self.db.q("SELECT * FROM alerts WHERE ts>=? ORDER BY ts DESC LIMIT 200", (ts,))

    # ---------------------------------------------------------------- snapshot helper
    def _changed(self, key: str, value: str) -> tuple[bool, str | None]:
        old = self.db.get_snapshot(key)
        if old != value:
            self.db.set_snapshot(key, value)
            return old is not None, old
        return False, old

    # ---------------------------------------------------------------- monitors
    def check_system_files(self):
        if not self.monitors["system_file"]:
            return
        root = os.environ.get("SystemRoot", r"C:\Windows") if IS_WINDOWS else "/"
        files = ([os.path.join(root, "System32", "drivers", "etc", n) for n in ("hosts", "lmhosts.sam", "lmhosts")]
                 if IS_WINDOWS else ["/etc/hosts"])
        for f in files:
            h = file_sha256_text(f) or "missing"
            changed, _ = self._changed(f"file:{f}", h)
            if changed:
                self.add("system_file", "critical", f"System file modified: {os.path.basename(f)}",
                         f"{f} changed. Malware edits the hosts file to redirect or block sites "
                         "(e.g. antivirus updates). Review it.", dedupe_s=0)

    def check_dns(self):
        if not self.monitors["dns_settings"]:
            return
        if IS_WINDOWS:
            out = run(["powershell", "-NoProfile", "-Command",
                       "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses} | "
                       "ForEach-Object { $_.InterfaceAlias + '=' + ($_.ServerAddresses -join ',') }"])
        else:
            try:
                out = "\n".join(l for l in open("/etc/resolv.conf") if l.startswith("nameserver"))
            except Exception:
                out = ""
        val = "\n".join(sorted(l.strip() for l in out.splitlines() if l.strip()))
        if not val:
            return
        changed, old = self._changed("dns_servers", val)
        if changed:
            self.add("dns_settings", "warning", "DNS server settings changed",
                     f"Before:\n{old}\nNow:\n{val}\nRogue DNS is a common hijack technique.", dedupe_s=0)

    def check_proxy(self):
        if not self.monitors["proxy_settings"] or not IS_WINDOWS:
            return
        try:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
            vals = {}
            for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL"):
                try:
                    vals[name] = winreg.QueryValueEx(k, name)[0]
                except OSError:
                    vals[name] = None
            val = json.dumps(vals, sort_keys=True)
        except Exception:
            return
        changed, old = self._changed("proxy", val)
        if changed:
            self.add("proxy_settings", "critical", "Proxy settings changed",
                     f"Before: {old}\nNow: {val}\nAn unexpected proxy can intercept your traffic.", dedupe_s=0)

    def check_autostart(self):
        if not self.monitors["autostart"] or not IS_WINDOWS:
            return
        try:
            import winreg
        except Exception:
            return
        keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ]
        entries = {}
        for hive, path in keys:
            try:
                k = winreg.OpenKey(hive, path)
                i = 0
                while True:
                    try:
                        n, v, _ = winreg.EnumValue(k, i)
                        entries[f"{'HKCU' if hive == winreg.HKEY_CURRENT_USER else 'HKLM'}\\{path}\\{n}"] = str(v)
                        i += 1
                    except OSError:
                        break
            except OSError:
                continue
        startup = os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")
        try:
            for n in os.listdir(startup):
                entries[f"Startup folder\\{n}"] = os.path.join(startup, n)
        except Exception:
            pass
        old_raw = self.db.get_snapshot("autostart")
        self.db.set_snapshot("autostart", json.dumps(entries, sort_keys=True))
        if old_raw is None:
            return
        old = json.loads(old_raw)
        for k, v in entries.items():
            if k not in old or old[k] != v:
                self.add("autostart", "critical", "New program set to run at startup",
                         f"{k}\n→ {v}\nMalware usually adds itself here to survive reboots.", dedupe_s=0)

    def autostart_entries(self):
        raw = self.db.get_snapshot("autostart")
        return json.loads(raw) if raw else {}

    def check_rdp(self, conns):
        if not self.monitors["rdp"]:
            return
        for c in conns:
            if c.get("lport") == 3389 and c.get("status") == "ESTABLISHED" and c.get("raddr"):
                self.add("rdp", "critical", f"Inbound Remote Desktop connection from {c['raddr']}",
                         "Someone is connected to this PC over RDP. If this isn't you, disconnect the network.")

    def check_gateway(self, gw_ip, gw_mac, found: dict):
        """ARP spoofing: gateway MAC changed, or another host claims the gateway's MAC."""
        if not self.monitors["arp_spoof"] or not gw_ip or not gw_mac:
            return
        changed, old = self._changed(f"gwmac:{gw_ip}", gw_mac)
        if changed:
            self.add("arp_spoof", "critical", "Router MAC address changed (possible ARP spoofing)",
                     f"Gateway {gw_ip} was {old}, now {gw_mac}. Expected only if you replaced the router.", dedupe_s=0)
        dup = [ip for ip, mac in found.items() if mac == gw_mac and ip != gw_ip]
        if dup:
            self.add("arp_spoof", "critical", "Another device is using the router's MAC address",
                     f"{', '.join(dup)} answered with gateway MAC {gw_mac}. Classic man-in-the-middle sign.")

    def on_arp_packet(self, ip: str, mac: str, gw_ip: str | None):
        """Called from the sniffer for every ARP reply."""
        if not self.monitors["arp_spoof"] or not gw_ip or ip != gw_ip:
            return
        known = self.db.get_snapshot(f"gwmac:{gw_ip}")
        if known and known != mac.upper():
            self.add("arp_spoof", "critical", "Conflicting ARP reply for your router",
                     f"{mac} claims to be the gateway {gw_ip} (known: {known}). Possible ARP poisoning.", dedupe_s=120)

    def check_evil_twin(self, current: dict, networks: list[dict]):
        if not self.monitors["evil_twin"] or not current.get("ssid"):
            return
        ssid = current["ssid"]
        auth = (current.get("auth") or "").lower()
        known_raw = self.db.get_snapshot(f"bssids:{ssid}")
        known = set(json.loads(known_raw)) if known_raw else set()
        if current.get("bssid"):
            known.add(current["bssid"])
        for n in networks:
            if n["ssid"] != ssid:
                continue
            nauth = (n.get("auth") or "").lower()
            if auth and nauth and _auth_rank(nauth) < _auth_rank(auth):
                self.add("evil_twin", "critical", f"Possible evil twin of '{ssid}'",
                         f"A network with your SSID uses '{n.get('auth')}' security instead of '{current.get('auth')}'. "
                         f"BSSIDs: {', '.join(b['bssid'] for b in n['bssids'])}. Don't connect to it.")
            for b in n["bssids"]:
                if known and b["bssid"] not in known:
                    self.add("evil_twin", "warning", f"New access point broadcasting '{ssid}'",
                             f"BSSID {b['bssid']} (signal {b.get('signal')}, channel {b.get('channel')}) hasn't been seen "
                             "before. Normal for a new mesh node or extender; suspicious otherwise.")
                known.add(b["bssid"])
        self.db.set_snapshot(f"bssids:{ssid}", json.dumps(sorted(known)))
