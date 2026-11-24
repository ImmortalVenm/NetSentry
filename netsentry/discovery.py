"""Find real names and models for devices on your LAN (Fing-style).

Active (sent once per scan, only to your own subnet / link-local multicast):
  * mDNS / Bonjour (224.0.0.251:5353) - Chromecast "fn=Living Room TV", AirPlay,
    printers, HomeKit, Sonos, Spotify Connect, Echo (amzn-wplay) ...
  * SSDP / UPnP (239.255.255.250:1900) - TVs, Roku, routers; we fetch the
    device-description XML from the device itself for friendlyName/model.
  * NetBIOS node status (UDP 137) - Windows PCs and NAS boxes.
Passive (from packets the PC already sees, when capture is on):
  * mDNS announcements, SSDP NOTIFYs, DHCP requests (hostname + vendor class).

No third-party dependencies: a small DNS-message parser is included.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import select
import socket
import struct
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from xml.etree import ElementTree

log = logging.getLogger("netsentry.discovery")

MDNS_ADDR, MDNS_PORT = "224.0.0.251", 5353
SSDP_ADDR, SSDP_PORT = "239.255.255.250", 1900
MDNS_SERVICES = [
    "_services._dns-sd._udp.local", "_googlecast._tcp.local", "_airplay._tcp.local", "_raop._tcp.local",
    "_ipp._tcp.local", "_printer._tcp.local", "_hap._tcp.local", "_spotify-connect._tcp.local",
    "_amzn-wplay._tcp.local", "_sonos._tcp.local", "_device-info._tcp.local", "_smb._tcp.local",
    "_workstation._tcp.local", "_http._tcp.local", "_companion-link._tcp.local", "_matter._tcp.local",
    "_androidtvremote2._tcp.local", "_homekit._tcp.local", "_ssh._tcp.local",
]


# ------------------------------------------------------------------ tiny DNS parser
def _read_name(msg: bytes, p: int, depth=0):
    labels = []
    jumped, ret = False, p
    while True:
        if p >= len(msg) or depth > 20:
            raise ValueError("bad name")
        ln = msg[p]
        if ln == 0:
            p += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", msg[p:p + 2])[0] & 0x3FFF
            if not jumped:
                ret = p + 2
            jumped = True
            p = ptr
            depth += 1
            continue
        labels.append(msg[p + 1:p + 1 + ln].decode("utf-8", "replace"))
        p += 1 + ln
    return ".".join(labels), (ret if jumped else p)


def parse_dns(msg: bytes) -> dict:
    """Parse a DNS/mDNS message -> {'questions': [...], 'records': [{name,type,data}]}."""
    out = {"questions": [], "records": [], "response": False}
    if len(msg) < 12:
        return out
    _id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", msg[:12])
    out["response"] = bool(flags & 0x8000)
    p = 12
    try:
        for _ in range(qd):
            name, p = _read_name(msg, p)
            qtype = struct.unpack("!H", msg[p:p + 2])[0]
            p += 4
            out["questions"].append({"name": name, "type": qtype})
        for _ in range(an + ns + ar):
            name, p = _read_name(msg, p)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", msg[p:p + 10])
            p += 10
            rd = msg[p:p + rdlen]
            data = None
            if rtype == 1 and rdlen == 4:
                data = socket.inet_ntoa(rd)
            elif rtype == 28 and rdlen == 16:
                data = socket.inet_ntop(socket.AF_INET6, rd)
            elif rtype in (5, 12):  # CNAME, PTR
                data, _ = _read_name(msg, p)
            elif rtype == 33:  # SRV
                prio, weight, port = struct.unpack("!HHH", rd[:6])
                target, _ = _read_name(msg, p + 6)
                data = {"port": port, "target": target}
            elif rtype == 16:  # TXT
                kv, q = {}, 0
                while q < len(rd):
                    ln = rd[q]
                    s = rd[q + 1:q + 1 + ln].decode("utf-8", "replace")
                    q += 1 + ln
                    if "=" in s:
                        k, v = s.split("=", 1)
                        kv[k.lower()] = v
                data = kv
            out["records"].append({"name": name, "type": rtype, "data": data})
            p += rdlen
    except Exception:
        pass
    return out


def _build_query(names, qtype=12) -> bytes:
    msg = struct.pack("!HHHHHH", 0, 0, len(names), 0, 0, 0)
    for n in names:
        for label in n.split("."):
            msg += bytes([len(label)]) + label.encode()
        msg += b"\x00" + struct.pack("!HH", qtype, 0x8001 if qtype == 12 else 1)  # QU bit -> unicast reply
    return msg


# ------------------------------------------------------------------ interpretation
_INSTANCE_CLEAN = re.compile(r"\._[a-z0-9-]+\._(tcp|udp)\.local$", re.I)


def interpret_mdns(msg: dict, src_ip: str, into: dict):
    """Merge useful facts from one mDNS message into `into[ip]`."""
    recs = msg["records"]
    host_ips = {}
    for r in recs:
        if r["type"] in (1, 28) and r["data"]:
            host_ips[r["name"].lower()] = r["data"]
    for r in recs:
        d = into.setdefault(src_ip, {"services": set()})
        name = r["name"]
        if r["type"] == 12 and r["data"] and "._" in str(r["data"]):
            svc = name.replace(".local", "")
            if not svc.startswith("_services"):
                d["services"].add(svc.split(".")[0].lstrip("_"))
            inst = _INSTANCE_CLEAN.sub("", str(r["data"]))
            if inst and not inst.startswith("_") and len(inst) < 80:
                # Many instance names are UUID-ish; keep only human-looking ones
                if not re.fullmatch(r"[0-9a-f-]{20,}", inst, re.I):
                    d.setdefault("mdns_name", _unescape(inst))
        elif r["type"] == 16 and isinstance(r["data"], dict):
            txt = r["data"]
            if txt.get("fn"):
                d["friendly"] = txt["fn"]  # Chromecast / Google friendly name
            if txt.get("md"):
                d["model"] = txt["md"]
            if txt.get("model") and not d.get("model"):
                d["model"] = txt["model"]
            if txt.get("ty") and not d.get("model"):
                d["model"] = txt["ty"]  # printers
            if txt.get("n") and not d.get("friendly"):
                d["friendly"] = txt["n"]
        elif r["type"] in (1, 28) and r["name"].lower().endswith(".local"):
            hn = r["name"][:-6]
            if r["data"] == src_ip or not d.get("mdns_host"):
                d["mdns_host"] = hn


def _unescape(s: str) -> str:
    return re.sub(r"\\(\d{3})", lambda m: chr(int(m.group(1))), s).replace("\\", "")


def parse_ssdp(text: str) -> dict:
    h = {}
    for line in text.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            h[k.strip().lower()] = v.strip()
    return h


def fetch_upnp_description(url: str, allowed_net) -> dict:
    """Fetch device XML - only from a device inside your own subnet, small size cap."""
    try:
        host = urllib.request.urlparse(url).hostname
        if not host or ipaddress.ip_address(host) not in allowed_net:
            return {}
        req = urllib.request.Request(url, headers={"User-Agent": "NetSentry/1.0"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never via a proxy
        with opener.open(req, timeout=2) as r:
            data = r.read(65536)
        root = ElementTree.fromstring(data)
        out = {}
        for el in root.iter():
            tag = el.tag.split("}")[-1]
            if tag in ("friendlyName", "manufacturer", "modelName", "modelNumber") and el.text and tag not in out:
                out[tag] = el.text.strip()[:100]
        return out
    except Exception:
        return {}


# ------------------------------------------------------------------ active probes
def mdns_discover(local_ip: str, timeout=2.5) -> dict:
    found: dict = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
        except OSError:
            pass
        s.bind((local_ip, 0))
        for i in range(0, len(MDNS_SERVICES), 6):
            s.sendto(_build_query(MDNS_SERVICES[i:i + 6]), (MDNS_ADDR, MDNS_PORT))
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([s], [], [], max(0.05, end - time.time()))
            if not r:
                continue
            data, (ip, _port) = s.recvfrom(9000)
            interpret_mdns(parse_dns(data), ip, found)
        s.close()
    except Exception as e:
        log.debug("mDNS discovery failed: %s", e)
    return found


def ssdp_discover(local_ip: str, net, timeout=2.5) -> dict:
    found: dict = {}
    locations = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.bind((local_ip, 0))
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
               "ST: ssdp:all\r\nUSER-AGENT: NetSentry/1.0 UPnP/1.1\r\n\r\n").encode()
        s.sendto(msg, (SSDP_ADDR, SSDP_PORT))
        s.sendto(msg, (SSDP_ADDR, SSDP_PORT))
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([s], [], [], max(0.05, end - time.time()))
            if not r:
                continue
            data, (ip, _p) = s.recvfrom(4096)
            h = parse_ssdp(data.decode("utf-8", "replace"))
            d = found.setdefault(ip, {"services": set()})
            if h.get("server"):
                d.setdefault("ssdp_server", h["server"][:120])
            if h.get("location") and ip not in locations:
                locations[ip] = h["location"]
        s.close()
    except Exception as e:
        log.debug("SSDP discovery failed: %s", e)
    with ThreadPoolExecutor(max_workers=8) as pool:
        for ip, desc in zip(locations, pool.map(lambda u: fetch_upnp_description(u, net), locations.values())):
            if desc:
                d = found[ip]
                d["friendly"] = desc.get("friendlyName") or d.get("friendly")
                model = " ".join(x for x in (desc.get("manufacturer"), desc.get("modelName")) if x)
                if model:
                    d["model"] = model
    return found


def netbios_name(ip: str, timeout=0.8) -> str | None:
    """NBSTAT query -> the machine's NetBIOS name (Windows PCs, NAS, printers)."""
    q = struct.pack("!HHHHHH", 0x4E53, 0, 1, 0, 0, 0) + b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00" + struct.pack("!HH", 0x21, 1)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(q, (ip, 137))
        data, _ = s.recvfrom(2048)
        s.close()
        p = 12
        while p < len(data) and data[p] != 0:  # skip name
            p += data[p] + 1
        p += 1 + 4 + 4 + 2  # null, type/class, ttl, rdlength
        count = data[p]
        p += 1
        for _ in range(count):
            name = data[p:p + 15].decode("ascii", "replace").strip()
            suffix, flags = data[p + 15], struct.unpack("!H", data[p + 16:p + 18])[0]
            p += 18
            if suffix == 0x00 and not flags & 0x8000:  # unique workstation name
                return name
    except Exception:
        return None
    return None


def _netbios_all(ips):
    with ThreadPoolExecutor(max_workers=32) as pool:
        return dict(zip(ips, pool.map(netbios_name, ips)))


def discover_names(local_ip: str, cidr: str, ips: list[str]) -> dict:
    """Run all active probes in parallel; return {ip: info}."""
    net = ipaddress.ip_network(cidr, strict=False)
    with ThreadPoolExecutor(max_workers=3) as pool:
        f1 = pool.submit(mdns_discover, local_ip)
        f2 = pool.submit(ssdp_discover, local_ip, net)
        f3 = pool.submit(_netbios_all, ips)
        m, s, nb = f1.result(), f2.result(), f3.result()
    out: dict = {}
    for src in (m, s):
        for ip, d in src.items():
            if ip in ips or ipaddress.ip_address(ip) in net:
                o = out.setdefault(ip, {"services": set()})
                o["services"] |= d.get("services", set())
                for k, v in d.items():
                    if k != "services" and v:
                        o.setdefault(k, v)
    for ip, name in nb.items():
        if name:
            out.setdefault(ip, {"services": set()})["netbios"] = name
    return out


def best_name(d: dict) -> str | None:
    for k in ("friendly", "mdns_name", "netbios", "dhcp_hostname", "mdns_host"):
        if d.get(k):
            return d[k]
    return None
