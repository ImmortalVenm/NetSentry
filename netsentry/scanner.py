"""Device discovery (Fing-style): who is on my Wi-Fi / LAN?

Primary method: ARP sweep with Scapy (needs Npcap on Windows + admin).
Fallback: concurrent ping sweep, then read the OS ARP table.
Vendor names come from Scapy's bundled IEEE OUI database, or from the IEEE
oui.csv downloaded with `python -m netsentry --update-oui`.
"""
from __future__ import annotations

import csv
import ipaddress
import logging
import re
import socket
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import psutil

from .util import IS_WINDOWS, data_dir, run

log = logging.getLogger("netsentry.scanner")

try:
    from scapy.all import ARP, Ether, conf, srp  # type: ignore
    HAVE_SCAPY = True
except Exception:
    HAVE_SCAPY = False

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
_oui: dict[str, str] | None = None

TYPE_HINTS = [
    (("raspberry",), "Raspberry Pi"),
    (("amazon",), "Amazon device (Echo/Fire/Ring)"),
    (("ring ",), "Ring camera/doorbell"),
    (("google", "nest"), "Google / Nest device"),
    (("apple",), "Apple device"),
    (("samsung", "lg electronics", "tcl", "vizio", "hisense", "roku", "sony", "tivo"), "TV / media"),
    (("onn", "walmart"), "Streaming box"),
    (("espressif", "tuya", "shelly", "sonoff", "itead", "wiz", "lifx", "philips lighting", "signify"), "Smart-home / IoT"),
    (("dell", "hewlett", "hp inc", "lenovo", "asus", "acer", "microsoft", "intel", "framework", "msi"), "Computer"),
    (("brother", "canon", "epson", "xerox", "lexmark"), "Printer"),
    (("netgear", "tp-link", "ubiquiti", "arris", "sagemcom", "eero", "linksys", "frontier", "askey", "commscope", "technicolor", "zyxel", "mikrotik", "cisco"), "Router / network gear"),
    (("nintendo",), "Nintendo console"),
    (("ge appliances", "whirlpool", "lg innotek", "midea", "bosch"), "Smart appliance"),
    (("sonos",), "Sonos speaker"),
]

COMMON_PORTS = {
    22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS", 445: "SMB",
    554: "RTSP (camera)", 631: "IPP printer", 1883: "MQTT", 3389: "RDP", 5000: "UPnP/Synology",
    5555: "Android ADB", 8008: "Chromecast", 8009: "Chromecast", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    9100: "Printer (RAW)", 62078: "Apple iDevice sync",
}


def update_oui():
    target = data_dir() / "oui.csv"
    print(f"Downloading {OUI_URL} ...")
    req = urllib.request.Request(OUI_URL, headers={"User-Agent": "NetSentry/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        target.write_bytes(r.read())
    print(f"  saved {target}")


def _load_oui():
    global _oui
    if _oui is not None:
        return _oui
    _oui = {}
    p = data_dir() / "oui.csv"
    if p.exists():
        try:
            with open(p, newline="", encoding="utf-8", errors="replace") as f:
                for row in csv.reader(f):
                    if len(row) >= 3 and len(row[1]) == 6:
                        _oui[row[1].upper()] = row[2].strip()
        except Exception as e:
            log.warning("could not read oui.csv: %s", e)
    return _oui


def vendor(mac: str) -> str | None:
    mac = mac.upper().replace("-", ":")
    if is_randomized(mac):
        return None
    key = mac.replace(":", "")[:6]
    v = _load_oui().get(key)
    if v:
        return v
    if HAVE_SCAPY:
        try:
            v = conf.manufdb._get_long_manuf(mac) or conf.manufdb._get_manuf(mac)
            if v and v.replace(":", "").upper() != mac.replace(":", "")[:6]:
                return v
        except Exception:
            pass
    return None


def is_randomized(mac: str) -> bool:
    """Locally-administered bit set -> phone/PC 'private Wi-Fi address'."""
    try:
        return bool(int(mac.replace("-", ":").split(":")[0], 16) & 0x02)
    except Exception:
        return False


def guess_type(vendor_name: str | None, hostname: str | None, randomized: bool) -> str:
    text = f"{vendor_name or ''} {hostname or ''}".lower()
    for keys, label in TYPE_HINTS:
        if any(k in text for k in keys):
            return label
    if any(k in text for k in ("iphone", "ipad", "android", "pixel", "galaxy")):
        return "Phone / tablet"
    if randomized:
        return "Phone / laptop (private MAC)"
    return "Unknown"


# ---------------------------------------------------------------- network info
def default_route():
    """Return dict(iface, local_ip, gateway, netmask, cidr, mac)."""
    gw = local_ip = iface = None
    if HAVE_SCAPY:
        try:
            iface_obj, local_ip, gw = conf.route.route("0.0.0.0")
            iface = getattr(iface_obj, "description", None) or getattr(iface_obj, "name", None) or str(iface_obj)
            if gw == "0.0.0.0":
                gw = None
        except Exception:
            pass
    if not gw:
        if IS_WINDOWS:
            out = run(["route", "print", "-4", "0.0.0.0"])
            best = None
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    try:
                        metric = int(parts[4])
                    except ValueError:
                        continue
                    if best is None or metric < best[2]:
                        best = (parts[2], parts[3], metric)
            if best:
                gw, local_ip = best[0], best[1]
        else:
            out = run(["ip", "-4", "route", "show", "default"])
            m = re.search(r"default via (\S+) dev (\S+)", out)
            if m:
                gw, iface = m.group(1), m.group(2)
    netmask = mac = None
    for name, addrs in psutil.net_if_addrs().items():
        ipv4 = [a for a in addrs if a.family == socket.AF_INET]
        for a in ipv4:
            match = (local_ip and a.address == local_ip) or (not local_ip and iface and name == iface)
            if match:
                local_ip, netmask, iface = a.address, a.netmask, name
                for b in addrs:
                    if b.family == psutil.AF_LINK:
                        mac = b.address.replace("-", ":").upper()
    cidr = None
    if local_ip and netmask:
        net = ipaddress.ip_network(f"{local_ip}/{netmask}", strict=False)
        if net.prefixlen < 22:  # never sweep more than 1024 hosts
            net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
        cidr = str(net)
    return {"iface": iface, "local_ip": local_ip, "gateway": gw, "netmask": netmask, "cidr": cidr, "mac": mac}


def wifi_info() -> dict:
    """Current Wi-Fi SSID/BSSID/auth (Windows: netsh)."""
    if not IS_WINDOWS:
        return {}
    out = run(["netsh", "wlan", "show", "interfaces"])
    info = {}
    for line in out.splitlines():
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        kl = k.lower()
        if kl == "ssid":
            info["ssid"] = v
        elif kl.startswith("ap bssid") or kl == "bssid":
            info["bssid"] = v.lower()
        elif kl == "authentication":
            info["auth"] = v
        elif kl == "cipher":
            info["cipher"] = v
        elif kl == "signal":
            info["signal"] = v
        elif kl == "channel":
            info["channel"] = v
    return info


def visible_networks() -> list[dict]:
    """All visible BSSIDs grouped per SSID (Windows: netsh wlan show networks mode=bssid)."""
    if not IS_WINDOWS:
        return []
    out = run(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=20)
    nets, cur = [], None
    for line in out.splitlines():
        s = line.strip()
        m = re.match(r"^SSID \d+ : ?(.*)$", s)
        if m:
            cur = {"ssid": m.group(1), "auth": None, "encryption": None, "bssids": []}
            nets.append(cur)
            continue
        if cur is None or ":" not in s:
            continue
        k, v = [x.strip() for x in s.split(":", 1)]
        kl = k.lower()
        if kl == "authentication":
            cur["auth"] = v
        elif kl == "encryption":
            cur["encryption"] = v
        elif kl.startswith("bssid"):
            cur["bssids"].append({"bssid": v.lower(), "signal": None, "channel": None})
        elif kl == "signal" and cur["bssids"]:
            cur["bssids"][-1]["signal"] = v
        elif kl == "channel" and cur["bssids"]:
            cur["bssids"][-1]["channel"] = v
    return nets


# ---------------------------------------------------------------- scanning
def _arp_table() -> dict[str, str]:
    table = {}
    if IS_WINDOWS:
        out = run(["arp", "-a"])
        for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+dynamic", out):
            table[ip] = mac.replace("-", ":").upper()
    else:
        out = run(["ip", "neigh"])
        for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+) .*lladdr ([0-9a-f:]{17}) (?:REACHABLE|STALE|DELAY|PERMANENT)", out):
            table[ip] = mac.upper()
    return table


def _ping(ip: str):
    if IS_WINDOWS:
        run(["ping", "-n", "1", "-w", "400", ip], timeout=3)
    else:
        run(["ping", "-c", "1", "-W", "1", ip], timeout=3)


def arp_scan(cidr: str, iface: str | None = None) -> dict[str, str]:
    """Return {ip: mac} for live hosts."""
    found: dict[str, str] = {}
    if HAVE_SCAPY:
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr), timeout=2, retry=1,
                         iface=iface, verbose=0)
            for _, r in ans:
                found[r.psrc] = r.hwsrc.upper()
        except Exception as e:
            log.info("Scapy ARP scan unavailable (%s); falling back to ping sweep", e)
    if not found:
        hosts = [str(h) for h in ipaddress.ip_network(cidr, strict=False).hosts()]
        with ThreadPoolExecutor(max_workers=64) as pool:
            list(pool.map(_ping, hosts))
    # Merge OS ARP cache (catches devices that ignore ping)
    net = ipaddress.ip_network(cidr, strict=False)
    for ip, mac in _arp_table().items():
        if ipaddress.ip_address(ip) in net and mac not in ("FF:FF:FF:FF:FF:FF",):
            found.setdefault(ip, mac)
    return found


def resolve_name(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def probe_ports(ip: str, ports=None, timeout=0.6) -> list[dict]:
    """Light TCP-connect check of a few common ports on ONE of your own devices."""
    ports = ports or list(COMMON_PORTS)

    def chk(p):
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                return p
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=16) as pool:
        open_ports = [p for p in pool.map(chk, ports) if p]
    return [{"port": p, "service": COMMON_PORTS.get(p, "")} for p in open_ports]


DEVICE_COLUMNS = {"important": "INTEGER DEFAULT 0", "friendly": "TEXT", "model": "TEXT", "services": "TEXT", "netbios": "TEXT",
                  "dhcp_hostname": "TEXT", "dhcp_vendor": "TEXT", "ssdp_server": "TEXT", "mdns_name": "TEXT"}


class Scanner:
    def __init__(self, db, alerts):
        self.db = db
        self.alerts = alerts
        self.last_scan = 0.0
        self.scanning = False
        self.net = {}
        self.online: set[str] = set()
        existing = {r["name"] for r in db.q("PRAGMA table_info(devices)")}
        for col, typ in DEVICE_COLUMNS.items():
            if col not in existing:
                db.x(f"ALTER TABLE devices ADD COLUMN {col} {typ}")
        self._passive_last: dict[str, float] = {}
        db.x("CREATE TABLE IF NOT EXISTS device_presence (mac TEXT, start REAL, end REAL)")
        db.x("CREATE INDEX IF NOT EXISTS idx_presence ON device_presence(mac, end)")

    def _store_names(self, mac: str, info: dict):
        """Merge discovered names into the device row (never overwrites a non-empty value with empty)."""
        if not mac:
            return
        sets, args = [], []
        for col in ("friendly", "model", "netbios", "dhcp_hostname", "dhcp_vendor", "ssdp_server", "mdns_name"):
            v = info.get(col)
            if v:
                sets.append(f"{col}=?")
                args.append(str(v)[:120])
        if info.get("services"):
            row = self.db.q("SELECT services FROM devices WHERE mac=?", (mac,))
            cur = set(filter(None, (row[0]["services"] or "").split(","))) if row else set()
            sets.append("services=?")
            args.append(",".join(sorted(cur | set(info["services"])))[:300])
        if sets:
            self.db.x(f"UPDATE devices SET {', '.join(sets)} WHERE mac=?", (*args, mac))

    def passive_update(self, ip: str | None, mac: str | None, info: dict):
        """Called from the packet engine (mDNS / SSDP / DHCP heard on the LAN)."""
        if not mac and ip:
            r = self.db.q("SELECT mac FROM devices WHERE ip=?", (ip,))
            mac = r[0]["mac"] if r else None
        if not mac:
            return
        key = f"{mac}|{sorted(info.items())}"
        if time.time() - self._passive_last.get(key, 0) < 300:  # throttle DB writes
            return
        self._passive_last[key] = time.time()
        if len(self._passive_last) > 5000:
            self._passive_last.clear()
        self._store_names(mac.upper(), info)

    def scan(self):
        if self.scanning:
            return
        self.scanning = True
        try:
            self.net = default_route()
            cidr = self.net.get("cidr")
            if not cidr:
                log.warning("No IPv4 default route; cannot scan")
                return
            found = arp_scan(cidr, self.net.get("iface") if HAVE_SCAPY else None)
            if self.net.get("local_ip") and self.net.get("mac"):
                found[self.net["local_ip"]] = self.net["mac"]
            first_scan = not self.db.q("SELECT 1 FROM devices LIMIT 1")
            now = time.time()
            with ThreadPoolExecutor(max_workers=16) as pool:
                names = dict(zip(found, pool.map(resolve_name, found)))
            self.online = set()
            for ip, mac in found.items():
                self.online.add(mac)
                rnd = is_randomized(mac)
                v = vendor(mac)
                host = names.get(ip)
                existing = self.db.q("SELECT * FROM devices WHERE mac=?", (mac,))
                dtype = guess_type(v, host, rnd)
                if ip == self.net.get("gateway"):
                    dtype = "Router / gateway"
                if ip == self.net.get("local_ip"):
                    dtype = "This computer"
                if existing:
                    self.db.x("UPDATE devices SET ip=?, hostname=COALESCE(?, hostname), vendor=COALESCE(?, vendor),"
                              " dtype=?, last_seen=? WHERE mac=?", (ip, host, v, dtype, now, mac))
                else:
                    self.db.x("INSERT INTO devices(mac, ip, hostname, vendor, dtype, first_seen, last_seen)"
                              " VALUES(?,?,?,?,?,?,?)", (mac, ip, host, v, dtype, now, now))
                    if not first_scan:
                        self.alerts.add("new_device", "warning", f"New device joined: {host or v or ip}",
                                        f"IP {ip}, MAC {mac}, vendor {v or ('randomized MAC' if rnd else 'unknown')}")
            self.alerts.check_gateway(self.net.get("gateway"), found.get(self.net.get("gateway") or ""), found)
            # names / models via mDNS, SSDP/UPnP and NetBIOS
            try:
                from .discovery import discover_names
                extra = discover_names(self.net["local_ip"], cidr, [ip for ip in found if ip != self.net.get("local_ip")])
                for ip, info in extra.items():
                    if ip in found:
                        self._store_names(found[ip], info)
                        better = guess_type(info.get("model") or info.get("ssdp_server"), info.get("friendly"), False)
                        if better != "Unknown":
                            self.db.x("UPDATE devices SET dtype=? WHERE mac=? AND dtype IN ('Unknown','Phone / laptop (private MAC)')",
                                      (better, found[ip]))
            except Exception as e:
                log.info("name discovery failed: %s", e)
            self.last_scan = now
            self.record_presence(now)
            self.check_important(now)
        finally:
            self.scanning = False

    # ---------------------------------------------------------------- presence (Fing-style)
    def _gap(self):
        mins = int(self.db.get_setting("autoscan_minutes", 5) or 5)
        return mins * 60 * 2.5 + 60          # one missed scan doesn't split an online period

    def record_presence(self, now=None):
        now = now or time.time()
        gap = self._gap()
        for mac in self.online:
            last = self.db.q("SELECT rowid, end FROM device_presence WHERE mac=? ORDER BY end DESC LIMIT 1", (mac,))
            if last and now - last[0]["end"] <= gap:
                self.db.x("UPDATE device_presence SET end=? WHERE rowid=?", (now, last[0]["rowid"]))
            else:
                self.db.x("INSERT INTO device_presence(mac, start, end) VALUES(?,?,?)", (mac, now, now))
        if int(now) % 3600 < 600:            # roughly hourly: keep 35 days
            self.db.x("DELETE FROM device_presence WHERE end < ?", (now - 35 * 86400,))

    def presence(self, mac, days=7):
        since = time.time() - days * 86400
        return [{"start": max(r["start"], since), "end": r["end"]} for r in
                self.db.q("SELECT start, end FROM device_presence WHERE mac=? AND end>=? ORDER BY start", (mac, since))]

    def check_important(self, now=None):
        """Alert when a device you marked Important has been offline for N minutes, and when it's back."""
        now = now or time.time()
        limit = int(self.db.get_setting("offline_minutes", 10) or 10) * 60
        down = set(self.db.get_setting("presence_alerted", []) or [])
        changed = False
        from .discovery import best_name
        for d in self.db.q("SELECT * FROM devices WHERE important=1"):
            name = d.get("custom_name") or best_name(d) or d.get("hostname") or d.get("ip")
            if d["mac"] in self.online:
                if d["mac"] in down:
                    down.discard(d["mac"]); changed = True
                    self.alerts.add("device_offline", "info", f"{name} is back online", f"IP {d['ip']}, MAC {d['mac']}.", dedupe_s=0)
            elif d["mac"] not in down and d.get("last_seen") and now - d["last_seen"] >= limit:
                down.add(d["mac"]); changed = True
                self.alerts.add("device_offline", "warning", f"{name} went offline",
                                f"Not seen for {int((now - d['last_seen']) / 60)} minutes (IP {d['ip']}, MAC {d['mac']}). "
                                "Check its power and Wi-Fi, or whether it was unplugged.", dedupe_s=0)
        if changed:
            self.db.set_setting("presence_alerted", sorted(down))

    def devices(self):
        from .discovery import best_name
        rows = self.db.q("SELECT * FROM devices ORDER BY last_seen DESC")
        for r in rows:
            r["online"] = r["mac"] in self.online
            r["randomized"] = is_randomized(r["mac"])
            r["display_name"] = r.get("custom_name") or best_name(r) or r.get("hostname")
        return rows
