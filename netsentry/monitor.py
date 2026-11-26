"""Core traffic engine.

With Scapy + Npcap every packet is captured and:
  * attributed to a process via its local port (psutil.net_connections),
  * classified LAN/WAN and by protocol (TCP, UDP, QUIC, ICMP, ICMPv6, IGMP, GRE, ESP ...),
  * named: TLS SNI and QUIC SNI first (what the app asked for), then DNS answers,
  * fed to the DNS log, beacon detector and passive device discovery (mDNS/SSDP/DHCP).

Without Scapy/Npcap (or admin): total bandwidth comes from psutil, per-app info
is limited to live connections, and domain names come from the Windows DNS cache.
"""
from __future__ import annotations

import functools
import re
import struct
import ipaddress
import logging
import socket
import threading
import time
from collections import Counter, defaultdict, deque

import psutil

from . import discovery
from .apps import ProcessRegistry, risk_assessment, risk_level
from .detection import (DOH_IPS, DOH_NAMES, QTYPES, RISKY_LISTEN, SYSTEM_OK_LISTEN, TOR_APPS,
                        UPLOAD_ALLOW_DEFAULT, BeaconDetector, DnsLog, domain_flags, parse_watch_ports, port_verdict,
                        upload_heavy)
from .geo import Enricher, is_private
from .pcapbuf import LINKTYPE_ETHERNET, LINKTYPE_RAW, PacketRing
from .tlsparse import QuicSniTracker, sni_from_tls_record
from .util import IS_WINDOWS, human_bytes, is_admin, run

log = logging.getLogger("netsentry.monitor")

try:
    from scapy.all import (ARP, BOOTP, DHCP, DNS, IP, TCP, UDP, AsyncSniffer, Ether, IPv6,  # type: ignore
                           PcapReader, rdpcap, wrpcap)
    HAVE_SCAPY = True
except Exception:
    HAVE_SCAPY = False

SERVICE_NAMES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE/VPN", 514: "Syslog", 587: "SMTP",
    853: "DNS-over-TLS", 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1900: "SSDP/UPnP",
    3389: "RDP", 3478: "STUN", 4500: "IPsec NAT-T", 5222: "XMPP", 5228: "Google Play", 5353: "mDNS",
    5355: "LLMNR", 51820: "WireGuard", 8008: "Chromecast", 8009: "Chromecast", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 9001: "Tor", 9050: "Tor",
    179: "BGP", 520: "RIP", 521: "RIPng", 646: "LDP", 1701: "L2TP", 1723: "PPTP", 1985: "HSRP", 3544: "Teredo",
    3784: "BFD", 4789: "VXLAN", 6081: "GENEVE", 5060: "SIP", 5061: "SIP-TLS", 3868: "Diameter",
}
IP_PROTOS = {1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 33: "DCCP", 41: "6in4", 47: "GRE",
             50: "ESP (IPsec)", 51: "AH (IPsec)", 58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP",
             115: "L2TPv3", 132: "SCTP", 136: "UDP-Lite"}
PORTED_PROTOS = {"SCTP", "DCCP", "UDP-Lite"}  # carry 16-bit src/dst ports in their first 4 header bytes
ICMP_TYPES = {0: "Echo reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect", 8: "Echo request (ping)",
              9: "Router advertisement", 10: "Router solicitation", 11: "Time exceeded (traceroute)", 12: "Parameter problem",
              13: "Timestamp", 14: "Timestamp reply"}
ICMP6_TYPES = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 4: "Parameter problem",
               128: "Echo request (ping)", 129: "Echo reply", 130: "MLD query", 131: "MLD report", 133: "Router solicitation",
               134: "Router advertisement", 135: "Neighbor solicitation", 136: "Neighbor advertisement", 137: "Redirect",
               143: "MLDv2 report"}
TUNNEL_PROTOS = {"GRE", "IPIP", "6in4", "ESP (IPsec)", "AH (IPsec)", "L2TPv3"}
TUNNEL_SERVICES = {"WireGuard", "OpenVPN", "IKE/VPN", "IPsec NAT-T", "L2TP", "PPTP", "VXLAN", "GENEVE", "Teredo", "Tor"}
ROUTING_PROTOS = {"OSPF", "EIGRP", "PIM", "VRRP"}
ROUTING_SERVICES = {"BGP", "RIP", "RIPng", "HSRP", "BFD", "LDP"}


def category(proto: str, svc: str) -> str:
    if proto in TUNNEL_PROTOS or svc in TUNNEL_SERVICES:
        return "Tunnel"
    if proto in ROUTING_PROTOS or svc in ROUTING_SERVICES:
        return "Routing"
    if proto in ("ICMP", "ICMPv6", "IGMP"):
        return "Control"
    if svc.startswith(("WebSocket", "QUIC")) or svc in ("HTTP", "HTTPS", "HTTP-alt", "HTTPS-alt"):
        return "Web"
    return "Transport"


@functools.lru_cache(maxsize=4096)
def _is_multicast_or_broadcast(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_multicast or ip == "255.255.255.255" or ip.endswith(".255")
    except ValueError:
        return True


def service_for(sport: int, dport: int, proto: str) -> str:
    if proto == "UDP" and 443 in (sport, dport):
        return "QUIC (HTTP/3)"
    for p in sorted((sport, dport)):
        if p in SERVICE_NAMES:
            return SERVICE_NAMES[p]
    p = min(sport, dport)
    try:
        return socket.getservbyport(p, "tcp" if proto == "TCP" else "udp").upper()
    except Exception:
        return f"{proto}/{p}" if p < 49152 else f"{proto} (ephemeral)"


class AppStat:
    __slots__ = ("key", "name", "exe", "pids", "down", "up", "hosts", "first_seen", "last_seen", "info", "doh")

    def __init__(self, info):
        self.key, self.name, self.exe = info["key"], info["name"], info.get("exe", "")
        self.pids = set()
        self.down = self.up = 0
        self.hosts: Counter = Counter()  # ip -> bytes
        self.first_seen = self.last_seen = time.time()
        self.info = info
        self.doh = False


class HostStat:
    __slots__ = ("ip", "down", "up", "apps", "services", "first_seen", "last_seen", "packets")

    def __init__(self, ip):
        self.ip = ip
        self.down = self.up = self.packets = 0
        self.apps: set = set()
        self.services: Counter = Counter()
        self.first_seen = self.last_seen = time.time()


VPN_WORDS = ("vpn", "proton", "wireguard", "wintun", "openvpn", "tap-windows", "tap adapter", "nordlynx", "nordvpn",
             "mullvad", "expressvpn", "surfshark", "tailscale", "zerotier", "cisco anyconnect", "globalprotect", "fortinet",
             "pangp", "tun0", "tun1", "wg0", "utun")


def is_vpn_adapter(name: str, desc: str = "") -> bool:
    s = f"{name} {desc}".lower()
    return any(w in s for w in VPN_WORDS)


_PORT = r"\d{1,5}"


def normalize_bpf(text: str) -> tuple[str, str | None]:
    """Turn common shorthand into a real BPF filter. Returns (filter, explanation or None)."""
    import ipaddress
    import re as _re
    t = (text or "").strip()
    if not t:
        return "", None
    if _re.fullmatch(rf"{_PORT}(\s*[,; ]\s*{_PORT})*", t):
        ports = [p for p in _re.split(r"[,; ]+", t) if p]
        if all(0 < int(p) < 65536 for p in ports):
            f = " or ".join(f"port {p}" for p in ports)
            return f, f"Using '{f}'"
    m = _re.fullmatch(rf"({_PORT})\s*-\s*({_PORT})", t)
    if m and 0 < int(m[1]) <= int(m[2]) < 65536:
        f = f"portrange {m[1]}-{m[2]}"
        return f, f"Using '{f}'"
    try:
        net = ipaddress.ip_network(t, strict=False)
        f = f"host {net.network_address}" if net.num_addresses == 1 else f"net {net}"
        return f, f"Using '{f}'"
    except ValueError:
        pass
    return t, None


MAX_ANALYZE_PACKETS = 2_000_000
MAX_ANALYZE_SECONDS = 120


class Monitor:
    def __init__(self, db, alerts, firewall, scanner, resources, vt=None, pcap_buffer=20000):
        self.db, self.alerts, self.fw, self.scanner, self.res, self.vt = db, alerts, firewall, scanner, resources, vt
        self.procs = ProcessRegistry()
        self.enr = Enricher()
        self.beacons = BeaconDetector()
        self.dnslog = DnsLog()
        self.quic = QuicSniTracker()
        self.lock = threading.RLock()
        self.timeline: deque = deque(maxlen=3600)   # one sample per second, last hour
        self.cur: dict = defaultdict(lambda: [0, 0])
        self.apps: dict[str, AppStat] = {}
        self.hosts: dict[str, HostStat] = {}
        self.services: Counter = Counter()
        self.protocols: Counter = Counter()
        self.usage = None   # DataUsage, set by __main__
        self.passive = None  # PassiveMeter, set by __main__
        self.wan_down = self.wan_up = 0
        self.lan_bytes = self.wan_bytes = 0
        self.total_down = self.total_up = 0
        self.port_map: dict[tuple, int] = {}
        self.listening: dict[int, set] = defaultdict(set)
        self.conns: list[dict] = []
        self._prev_conn_keys: set = set()
        self._pending_syn: deque = deque(maxlen=5000)
        # Per-flow stats from packet capture: (proto, lport, rip, rport) -> stats.
        # Windows' socket table never records the remote side of UDP sockets, so
        # UDP "connections" (DNS, QUIC/HTTP3, VPN tunnels, games, calls) come from here.
        self.flows: dict[tuple, dict] = {}
        self.bound: list[dict] = []  # listening TCP + bound UDP sockets
        self._flows_seen: dict[tuple, int] = {}
        self.local_ips: set[str] = set()
        self.packets = PacketRing(max_packets=pcap_buffer, max_bytes=16 * 1024 * 1024)   # raw bytes, ~16 MB cap
        self.sniffer = None
        self.sniff_error: str | None = None
        self.paused = False
        self.iface: str | None = db.get_setting("iface")
        self.bpf: str = db.get_setting("bpf", "") or ""
        self.started = time.time()
        self._minute_buf: dict = defaultdict(lambda: [0, 0])
        self._minute = int(time.time() // 60)
        self._last_io = None
        self._known_apps = {r["exe"] for r in db.q("SELECT exe FROM known_apps")}
        self._baseline = not self._known_apps  # first run: learn silently
        self._risk_cache: dict[str, int] = {}
        self._upload_flags: dict[str, str] = {}
        self._stop = threading.Event()

    @property
    def intel(self):
        return self.alerts.blacklist

    # ------------------------------------------------------------------ lifecycle
    def start(self):
        self._refresh_local_ips()
        self.start_capture(self.iface, self.bpf)
        threading.Thread(target=self._loop, daemon=True, name="monitor").start()
        threading.Thread(target=self._slow_loop, daemon=True, name="monitor-slow").start()

    def interfaces(self):
        """Adapters for the Capture tab: up ones first, VPN adapters marked, plus the adapter description
        Npcap knows (e.g. "WireGuard Tunnel", "Wintun Userspace Tunnel")."""
        stats = psutil.net_if_stats()
        desc = {}
        if HAVE_SCAPY:
            try:
                from scapy.all import conf as _conf
                for i in _conf.ifaces.values():
                    desc[i.name] = getattr(i, "description", "") or ""
            except Exception:
                pass
        out = []
        for name, addrs in psutil.net_if_addrs().items():
            ips = [a.address for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)]
            st = stats.get(name)
            d = desc.get(name, "")
            out.append({"name": name, "ips": ips, "up": bool(st and st.isup), "speed": st.speed if st else 0,
                        "desc": d, "vpn": is_vpn_adapter(name, d), "loopback": name.lower().startswith(("lo", "loopback"))})
        out.sort(key=lambda i: (not i["up"], i["loopback"], not i["ips"], i["name"].lower()))
        return out

    def _capture_watchdog(self):
        """Capture stops silently when its adapter disappears (VPN disconnected, Wi-Fi switched, USB adapter
        unplugged). Restart it; if the chosen adapter is gone, use the automatic one until it comes back."""
        if self.paused or not HAVE_SCAPY:
            return
        wanted = getattr(self, "_wanted_iface", None)
        if wanted and self.sniffer is not None and self.iface is None:
            names = {i["name"] for i in self.interfaces() if i["up"]}
            if wanted in names:                       # the adapter is back: switch to it again
                self._wanted_iface = None
                if self.start_capture(wanted, self.bpf, _fallback=False):
                    log.info("Adapter %s is back - capturing on it again", wanted)
                    return
        sn = self.sniffer
        if sn is None:
            return
        th = getattr(sn, "thread", None)
        dead = getattr(sn, "exception", None) is not None or (th is not None and not th.is_alive())
        if not dead:
            return
        lost = self.iface
        log.warning("Packet capture on %s stopped unexpectedly - restarting", lost or "the default adapter")
        self.sniffer = None
        if self._start_sniffer():
            return
        if lost:
            self.iface = None
            if self._start_sniffer():
                self._wanted_iface = lost
                self.sniff_error = (f"Adapter '{lost}' disappeared (VPN disconnected or adapter unplugged?). "
                                    f"Capturing on the automatic adapter until '{lost}' is back.")
                log.warning(self.sniff_error)
                return
            self.iface = lost

    def vpn_hint(self):
        """A VPN is connected but capture is on another adapter: NetSentry then sees only the encrypted tunnel."""
        if not self.sniffing:
            return None
        for i in self.interfaces():
            if i["vpn"] and i["up"] and i["ips"] and i["name"] != self.iface:
                return {"name": i["name"], "desc": i["desc"]}
        return None

    def start_capture(self, iface=None, bpf="", _fallback=True):
        """Start (or restart) capture. If the new adapter/filter doesn't work, go back to the settings that
        did, so one typo doesn't leave capture off - and don't save settings that failed."""
        prev = (self.iface, self.bpf, self.sniffing)
        self._wanted_iface = None
        self.stop_capture()
        self.paused = False
        self.iface, self.bpf = iface or None, bpf or ""
        self.sniff_error = None
        ok = self._start_sniffer()
        if ok:
            self.db.set_setting("iface", self.iface)
            self.db.set_setting("bpf", self.bpf)
            return True
        err = self.sniff_error
        if _fallback and prev[2] and (prev[0], prev[1]) != (self.iface, self.bpf):
            self.iface, self.bpf = prev[0], prev[1]
            if self._start_sniffer():
                where = self.iface or "the automatic adapter"
                self.sniff_error = f"{err} Capture is still running on {where}" + (f" with filter '{self.bpf}'." if self.bpf else ".")
                return False
        self.sniff_error = err
        return False

    def _start_sniffer(self):
        if not HAVE_SCAPY:
            self.sniff_error = "Scapy not installed - running in basic mode (pip install scapy, and install Npcap on Windows)."
            return False
        if not is_admin():
            self.sniff_error = "Not running as Administrator - packet capture disabled (basic mode)."
            return False
        try:
            self.sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf or None, prn=self._on_packet, store=False)
            self.sniffer.start()
            time.sleep(0.5)
            if getattr(self.sniffer, "exception", None):
                raise self.sniffer.exception
            log.info("Packet capture started on %s (filter: %s)", self.iface or "default interface", self.bpf or "none")
            return True
        except Exception as e:
            try:
                if self.sniffer:
                    self.sniffer.stop()
            except Exception:
                pass
            self.sniffer = None
            msg = str(e).strip().rstrip("!. ")
            low = msg.lower()
            if self.bpf and ("filter" in low or "syntax" in low or "bpf" in low):
                self.sniff_error = (f"The filter '{self.bpf}' isn't valid ({msg}). Examples: 'port 443', 'tcp port 80', "
                                    "'udp', 'host 192.168.1.10', 'not port 53'.")
            elif self.iface and ("not found" in low or "no such device" in low or "interface" in low):
                self.sniff_error = f"Adapter '{self.iface}' wasn't found ({msg})."
            else:
                self.sniff_error = f"Packet capture failed: {msg}. Is Npcap installed? Basic mode active."
            log.warning(self.sniff_error)
            return False

    def stop_capture(self):
        if self.sniffer:
            try:
                self.sniffer.stop()
            except Exception:
                pass
        self.sniffer = None

    def pause(self, on: bool):
        if on:
            self.stop_capture()
            self.paused = True
            self.sniff_error = "Capture paused."
        else:
            self.start_capture(self.iface, self.bpf)

    @property
    def sniffing(self):
        return self.sniffer is not None

    # ------------------------------------------------------------------ packets
    def _refresh_local_ips(self):
        ips = set()
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    ips.add(a.address.split("%")[0])
        self.local_ips = ips

    def _flow_first(self, key, limit=1) -> bool:
        """True for the first `limit` payload packets of a flow (cheap SNI gating)."""
        n = self._flows_seen.get(key, 0)
        if n >= limit:
            return False
        if len(self._flows_seen) > 60000:
            self._flows_seen.clear()
        self._flows_seen[key] = n + 1
        return True

    def _on_packet(self, pkt):
        try:
            n = len(pkt)
            try:
                self.packets.add(bytes(pkt), LINKTYPE_ETHERNET if Ether in pkt else LINKTYPE_RAW, float(getattr(pkt, "time", 0)) or None)
            except Exception:
                pass
            if ARP in pkt:
                a = pkt[ARP]
                if a.op == 2:
                    self.alerts.on_arp_packet(a.psrc, a.hwsrc, self.scanner.net.get("gateway"))
                with self.lock:
                    self.lan_bytes += n
                    self.protocols["ARP"] += n
                return
            if IP in pkt:
                ipl = pkt[IP]
                pnum = ipl.proto
            elif IPv6 in pkt:
                ipl = pkt[IPv6]
                pnum = ipl.nh
            else:
                with self.lock:
                    self.protocols["Other L2"] += n
                return
            src, dst = ipl.src, ipl.dst
            payload = None
            detail = None
            websocket = False
            if TCP in pkt:
                t = pkt[TCP]
                proto, sport, dport = "TCP", t.sport, t.dport
                payload = t.payload
            elif UDP in pkt:
                u = pkt[UDP]
                proto, sport, dport = "UDP", u.sport, u.dport
                payload = u.payload
            else:
                icmp6 = None
                if pnum == 58 or IPv6 in pkt:
                    icmp6 = next((l for l in (pkt.layers() if hasattr(pkt, "layers") else [])
                                  if l.__name__.startswith("ICMPv6")), None)
                if pnum == 58 or icmp6 is not None:
                    proto = "ICMPv6"
                else:
                    proto = IP_PROTOS.get(pnum, f"IP proto {pnum}")
                sport = dport = 0
                l4 = b""
                try:
                    l4 = bytes(ipl.payload)
                except Exception:
                    pass
                if proto in PORTED_PROTOS and len(l4) >= 4:
                    sport, dport = struct.unpack("!HH", l4[:4])
                elif proto == "ICMP" and l4:
                    detail = ICMP_TYPES.get(l4[0], f"type {l4[0]}")
                elif proto == "ICMPv6":
                    t6 = getattr(pkt.getlayer(icmp6), "type", None) if icmp6 is not None else (l4[0] if l4 else None)
                    if t6 is not None:
                        detail = ICMP6_TYPES.get(t6, f"type {t6}")
            if src in self.local_ips:
                direction, remote, lport, rport = "up", dst, sport, dport
            elif dst in self.local_ips:
                direction, remote, lport, rport = "down", src, dport, sport
            else:  # broadcast / multicast / other LAN chatter seen by the NIC
                direction, remote, lport, rport = "down", src, dport, sport

            # ---- naming & discovery
            if DNS in pkt:
                self._handle_dns(pkt[DNS], src)
            if proto == "UDP":
                if 5353 in (sport, dport) and is_private(src) and src not in self.local_ips:
                    self._passive_mdns(pkt, src, bytes(payload))
                elif dport == 1900 and is_private(src) and src not in self.local_ips:
                    self._passive_ssdp(pkt, src, bytes(payload))
                elif BOOTP in pkt and DHCP in pkt:
                    self._passive_dhcp(pkt)
                elif direction == "up" and rport == 443 and payload is not None \
                        and self._flow_first(("Q", lport, remote), limit=4):
                    raw = bytes(payload)
                    if raw and raw[0] & 0xC0 == 0xC0:
                        sni = self.quic.feed(raw)
                        if sni:
                            self.enr.learn_sni(remote, sni)
                            self.dnslog.record(sni, "SNI/QUIC", [remote], source="sni")
            elif proto == "TCP":
                flags = int(pkt[TCP].flags)
                if direction == "up" and flags & 0x12 == 0x02:  # SYN without ACK: new outbound connection
                    self._pending_syn.append((lport, remote, time.time()))
                    if self.passive is not None and not is_private(remote):
                        self.passive.syn(lport, remote, rport, float(getattr(pkt, "time", 0) or time.time()))
                elif direction == "down" and flags & 0x12 == 0x12 and self.passive is not None and not is_private(remote):
                    self.passive.synack(lport, remote, rport, float(getattr(pkt, "time", 0) or time.time()))
                if direction == "up" and payload is not None and flags & 0x08 and self._flow_first(("T", lport, remote)):
                    raw = bytes(payload)
                    if raw[:1] == b"\x16":
                        sni = sni_from_tls_record(raw)
                        if sni:
                            self.enr.learn_sni(remote, sni)
                            self.dnslog.record(sni, "SNI/TLS", [remote], source="sni")
                    elif raw[:4] == b"GET " and b"upgrade: websocket" in raw[:2048].lower():
                        websocket = True  # plain-text ws:// handshake (wss:// is encrypted and looks like HTTPS)
                        host = re.search(rb"\r\nhost:\s*([^\r\n:]+)", raw[:2048], re.I)
                        if host:
                            self.enr.learn_sni(remote, host.group(1).decode("ascii", "replace").lower())

            # ---- accounting
            pid = self.port_map.get((proto, lport))
            info = self.procs.info(pid) if pid is not None else {"key": "system", "name": "System / unattributed", "exe": ""}
            if websocket:
                svc = "WebSocket (ws://)"
            elif proto in ("TCP", "UDP") or (proto in PORTED_PROTOS and (sport or dport)):
                svc = service_for(sport, dport, proto)
            else:
                svc = proto
            lan = is_private(remote)
            ours = src in self.local_ips or dst in self.local_ips
            with self.lock:
                self.protocols["QUIC" if svc.startswith("QUIC") else proto] += n
                ported = proto in ("TCP", "UDP") or proto in PORTED_PROTOS
                # ported protocols: unicast conversations of this PC only. Port-less protocols (ICMP, GRE, ESP,
                # OSPF, VRRP ...): also multicast announcements from routers on the LAN.
                track = (ours and not _is_multicast_or_broadcast(remote)) if ported else \
                    (ours or _is_multicast_or_broadcast(dst))
                if track:
                    fk = (proto, lport, remote, rport)
                    f = self.flows.get(fk)
                    now = time.time()
                    if f is None:
                        if len(self.flows) >= 20000:
                            self._prune_flows(max_idle=30)
                        f = self.flows[fk] = {"first": now, "last": now, "up": 0, "down": 0, "pkts": 0, "pid": pid,
                                              "key": info["key"], "dir": direction, "svc": svc,
                                              "lip": src if direction == "up" else dst}
                    f["last"] = now
                    f["pkts"] += 1
                    f[direction] += n
                    if websocket:
                        f["svc"] = svc
                    if detail:
                        types = f.setdefault("types", [])
                        if detail not in types and len(types) < 6:
                            types.append(detail)
                    if pid and not f["pid"]:
                        f["pid"], f["key"] = pid, info["key"]
                self.services[svc] += n
                if lan:
                    self.lan_bytes += n
                else:
                    self.wan_bytes += n
                    if direction == "down":
                        self.wan_down += n
                    else:
                        self.wan_up += n
                idx = 0 if direction == "down" else 1
                self.cur[info["key"]][idx] += n
                if direction == "down":
                    self.total_down += n
                else:
                    self.total_up += n
                app = self.apps.get(info["key"])
                if app is None:
                    app = self.apps[info["key"]] = AppStat(info)
                if pid:
                    app.pids.add(pid)
                app.last_seen = time.time()
                if remote not in app.hosts:
                    self._new_host(app, remote)
                app.hosts[remote] += n
                if direction == "down":
                    app.down += n
                else:
                    app.up += n
                if rport in (443, 853) and remote in DOH_IPS:
                    app.doh = True
                h = self.hosts.get(remote)
                if h is None:
                    h = self.hosts[remote] = HostStat(remote)
                h.packets += 1
                h.last_seen = time.time()
                h.apps.add(info["key"])
                h.services[svc] += n
                if direction == "down":
                    h.down += n
                else:
                    h.up += n
        except Exception as e:  # never let one odd packet kill the sniffer
            log.debug("packet error: %s", e)

    def _handle_dns(self, d, src):
        try:
            qd = d.qd[0] if isinstance(d.qd, list) and d.qd else d.qd
            qname = qd.qname.decode() if qd is not None and hasattr(qd, "qname") else None
            qtype = QTYPES.get(getattr(qd, "qtype", 1), getattr(qd, "qtype", "?")) if qd is not None else "?"
            if not qname:
                return
            if d.qr == 0:
                if src in self.local_ips:
                    self.dnslog.record(qname, qtype, (), source="query", client="this PC")
                return
            rrs = d.an if isinstance(d.an, list) else [d.an[i] for i in range(d.ancount or 0)]
            answers = []
            for rr in rrs or []:
                if getattr(rr, "type", None) in (1, 28):
                    ip = str(rr.rdata)
                    self.enr.learn_dns(qname, ip)
                    answers.append(ip)
            self.dnslog.record(qname, qtype, answers, source="answer")
        except Exception:
            pass

    def _mac_of(self, pkt):
        return pkt[Ether].src.upper() if Ether in pkt else None

    def _passive_mdns(self, pkt, src, raw):
        info = {}
        discovery.interpret_mdns(discovery.parse_dns(raw), src, info)
        if info.get(src):
            self.scanner.passive_update(src, self._mac_of(pkt), info[src])

    def _passive_ssdp(self, pkt, src, raw):
        h = discovery.parse_ssdp(raw.decode("utf-8", "replace"))
        if h.get("server"):
            self.scanner.passive_update(src, self._mac_of(pkt), {"ssdp_server": h["server"][:120], "services": set()})

    def _passive_dhcp(self, pkt):
        try:
            opts = {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple) and len(o) >= 2}
            chaddr = pkt[BOOTP].chaddr[:6]
            mac = ":".join(f"{b:02X}" for b in chaddr)
            hn = opts.get("hostname")
            vc = opts.get("vendor_class_id")
            info = {"services": set()}
            if hn:
                info["dhcp_hostname"] = hn.decode("utf-8", "replace") if isinstance(hn, bytes) else str(hn)
            if vc:
                info["dhcp_vendor"] = vc.decode("utf-8", "replace") if isinstance(vc, bytes) else str(vc)
            ip = opts.get("requested_addr") or (pkt[BOOTP].ciaddr if pkt[BOOTP].ciaddr != "0.0.0.0" else None)
            if len(info) > 1:
                self.scanner.passive_update(ip, mac, info)
        except Exception:
            pass

    # ------------------------------------------------------------------ periodic work
    def _loop(self):
        tick = 0
        while not self._stop.is_set():
            t0 = time.time()
            try:
                if tick % 2 == 0:
                    self._refresh_connections()
                self._second_tick()
                self.res.tick()
            except Exception:
                log.exception("monitor loop error")
            tick += 1
            time.sleep(max(0.0, 1.0 - (time.time() - t0)))

    def _slow_loop(self):
        n = 0
        while not self._stop.is_set():
            try:
                self._evaluate_apps()
                self.check_ports()
                if n % 3 == 0:
                    self.beacons.analyze()
                    self._poll_dns_cache()
                    self._check_uploads()
                if n % 6 == 0:  # every minute
                    self.alerts.check_system_files()
                    self.alerts.check_dns()
                    self.alerts.check_proxy()
                    self.alerts.check_autostart()
                    self._refresh_local_ips()
                    self.procs.forget_dead()
                    self.fw.maintain(self.enr)
                    self._prune_hosts()
                    self._capture_watchdog()
                    if self.usage is not None:
                        self.usage.tick()
                if n % 12 == 0:  # every 2 minutes
                    from .scanner import visible_networks, wifi_info
                    self.alerts.check_evil_twin(wifi_info(), visible_networks())
                if n % 360 == 0:  # hourly
                    self.db.prune(int(self.db.get_setting("history_days", 30)))
                    threading.Thread(target=self.intel.update, daemon=True, name="feeds").start()
                interval = int(self.db.get_setting("autoscan_minutes", 5) or 0)
                if interval and time.time() - self.scanner.last_scan > interval * 60:
                    threading.Thread(target=self.scanner.scan, daemon=True).start()
            except Exception:
                log.exception("slow loop error")
            n += 1
            self._stop.wait(10)

    def _second_tick(self):
        now = time.time()
        with self.lock:
            cur, self.cur = self.cur, defaultdict(lambda: [0, 0])
        if not self.sniffing:
            io = psutil.net_io_counters(pernic=True)
            if self.iface and self.iface in io:
                c = io[self.iface]
                tot = (c.bytes_recv, c.bytes_sent)
            else:
                tot = (sum(v.bytes_recv for k, v in io.items() if "loopback" not in k.lower() and k != "lo"),
                       sum(v.bytes_sent for k, v in io.items() if "loopback" not in k.lower() and k != "lo"))
            if self._last_io:
                d, u = max(tot[0] - self._last_io[0], 0), max(tot[1] - self._last_io[1], 0)
                cur["all traffic"] = [d, u]
                self.total_down += d
                self.total_up += u
            self._last_io = tot
        if self.passive is not None:
            try:
                self.passive.tick(now)
            except Exception:
                log.exception("passive meter")
        down = sum(v[0] for v in cur.values())
        up = sum(v[1] for v in cur.values())
        self.timeline.append({"t": now, "down": down, "up": up, "apps": {k: v for k, v in cur.items() if v[0] or v[1]}})
        minute = int(now // 60)
        for k, v in cur.items():
            self._minute_buf[k][0] += v[0]
            self._minute_buf[k][1] += v[1]
        if minute != self._minute:
            rows = [(self._minute, k, v[0], v[1]) for k, v in self._minute_buf.items() if v[0] or v[1]]
            if rows:
                self.db.add_history(rows)
            self._minute_buf = defaultdict(lambda: [0, 0])
            self._minute = minute

    def _refresh_connections(self):
        try:
            raw = psutil.net_connections(kind="inet")
        except Exception as e:
            log.debug("net_connections failed: %s", e)
            return
        pm, listening, conns = {}, defaultdict(set), []
        for c in raw:
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            if c.laddr:
                if c.pid:
                    pm[(proto, c.laddr.port)] = c.pid
                if c.status == psutil.CONN_LISTEN and c.pid is not None:
                    listening[c.pid].add(c.laddr.port)
        self.port_map, self.listening = pm, listening
        now = time.time()
        keys = set()
        bound = []
        for c in raw:
            if not c.raddr:
                if c.laddr and (c.type != socket.SOCK_STREAM or c.status == psutil.CONN_LISTEN):
                    binfo = self.procs.info(c.pid)
                    bound.append({"proto": "TCP" if c.type == socket.SOCK_STREAM else "UDP", "laddr": c.laddr.ip,
                                  "lport": c.laddr.port, "pid": c.pid, "app": binfo["name"], "key": binfo["key"]})
                continue
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            info = self.procs.info(c.pid)
            rip = c.raddr.ip
            inbound = c.pid is not None and c.laddr and c.laddr.port in listening.get(c.pid, set())
            ck = (proto, c.laddr.port if c.laddr else 0, rip, c.raddr.port)
            keys.add(ck)
            if not self.sniffing and ck not in self._prev_conn_keys and not inbound and not is_private(rip):
                self.beacons.record(info["key"], rip, now)  # polling-mode beacon events
            conns.append({"proto": proto, "laddr": c.laddr.ip if c.laddr else "", "lport": c.laddr.port if c.laddr else 0,
                          "raddr": rip, "rport": c.raddr.port, "status": c.status, "pid": c.pid,
                          "app": info["name"], "key": info["key"], "inbound": bool(inbound)})
            with self.lock:
                app = self.apps.get(info["key"])
                if app is None:
                    app = self.apps[info["key"]] = AppStat(info)
                if c.pid:
                    app.pids.add(c.pid)
                app.last_seen = now
                if rip not in app.hosts:
                    self._new_host(app, rip)
                    app.hosts[rip] += 0
                if c.raddr.port in (443, 853) and rip in DOH_IPS:
                    app.doh = True
                h = self.hosts.get(rip)
                if h is None:
                    h = self.hosts[rip] = HostStat(rip)
                h.apps.add(info["key"])
                h.last_seen = now
            self._first_activity(info, rip)
        self._prev_conn_keys = keys
        self.conns = conns
        self.bound = bound
        self._prune_flows()
        self.alerts.check_rdp(conns)
        # resolve SYNs seen by the sniffer to apps now that the socket table is fresh
        while self._pending_syn:
            lport, rip, ts = self._pending_syn.popleft()
            if is_private(rip):
                continue
            pid = pm.get(("TCP", lport))
            if pid:
                key = self.procs.info(pid)["key"]
            else:  # connection already closed: attribute via the host's known app, if unambiguous
                apps = self.hosts.get(rip).apps if rip in self.hosts else set()
                key = next(iter(apps)) if len(apps) == 1 else "system"
            self.beacons.record(key, rip, ts)

    def _poll_dns_cache(self):
        """Windows DNS client cache -> domain names even without packet capture."""
        if not IS_WINDOWS:
            return
        self._dns_polls = getattr(self, "_dns_polls", 0) + 1
        if self.sniffing and self._dns_polls % 10:  # capture sees DNS live; cache poll every ~5 min as a safety net
            return
        out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                   "Get-DnsClientCache | ForEach-Object { \"$($_.Entry)|$($_.Data)|$($_.Type)\" }"], timeout=20)
        for line in out.splitlines():
            parts = line.strip().split("|")
            if len(parts) != 3:
                continue
            entry, data, typ = parts
            if typ in ("1", "28") and data:
                self.enr.learn_dns(entry, data)
                self.dnslog.record(entry, QTYPES.get(int(typ), typ), [data], source="cache")

    def _new_host(self, app, ip):
        """Watched apps: alert the first time they contact each internet host."""
        if not self.fw.is_watched(app.key) or is_private(ip) or _is_multicast_or_broadcast(ip):
            return
        threading.Thread(target=self._watched_alert, args=(app.name, app.key, ip), daemon=True).start()

    def _watched_alert(self, name, key, ip):
        time.sleep(1.5)  # give DNS/SNI a moment so the alert can show a name
        host = self.enr.name(ip)
        g = self.enr.geo(ip)
        self.alerts.add("watched_app", "warning", f"Watched app {name} contacted {host or ip}",
                        f"{ip}" + (f" ({host})" if host else "") + (f" · {g.get('country')}" if g.get("country") else "")
                        + (f" · {g.get('org')}" if g.get("org") else "") + f"\nYou asked to be told about every new host {name} talks to.",
                        dedupe_s=86400)

    def _check_uploads(self):
        allow = tuple(self.db.get_setting("upload_allow", UPLOAD_ALLOW_DEFAULT) or [])
        mb = float(self.db.get_setting("upload_alert_mb", 20) or 20)
        risky = frozenset(k for k, s in self._risk_cache.items() if s >= 2)
        flags = {}
        for key, up, down in upload_heavy(self.timeline, min_bytes=int(mb * 1048576), risky_keys=risky, allow=allow):
            if self.fw.is_ignored(key):
                continue
            name = self.apps[key].name if key in self.apps else key
            txt = f"{human_bytes(up)} up vs {human_bytes(down)} down in 10 min"
            flags[key] = txt
            self.alerts.add("upload_heavy", "critical" if key in risky else "warning",
                            f"{name} is uploading heavily", f"{txt}. Info-stealers and ransomware exfiltrate data like this; "
                            "backup/sync apps do too (add them to the allow list in Settings).", dedupe_s=1800)
        self._upload_flags = {**{k: v for k, v in self._upload_flags.items() if k in self.apps}, **flags}

    def _first_activity(self, info, rip):
        exe = info.get("exe")
        if not exe or exe in self._known_apps or is_private(rip):
            return
        self._known_apps.add(exe)
        self.db.x("INSERT OR IGNORE INTO known_apps(exe, name, first_seen) VALUES(?,?,?)", (exe, info["name"], time.time()))
        if self._baseline and time.time() - self.started < 120:
            return  # first ever run: learn what's already here quietly
        self.alerts.add("first_activity", "info", f"First network activity: {info['name']}", f"{exe} → {rip}")
        if self.db.get_setting("firewall_mode", "off") == "block_new" and not self.fw.is_trusted(exe):
            ok, msg = self.fw.block(exe)
            self.alerts.add("first_activity", "warning", f"Auto-blocked new app: {info['name']}", msg)

    def _evaluate_apps(self):
        for a in self.app_list():
            self._risk_cache[a["key"]] = a["risk_score"]
            if a["ignored"]:
                continue
            if self.vt and a.get("sha256") and a["exe"]:
                self.vt.request(a["sha256"], a["name"], priority=1 if a["risk_score"] >= 2 else 5)
            if a["risk_level"] in ("medium", "high") and a["exe"]:
                sev = "critical" if a["risk_level"] == "high" else "warning"
                self.alerts.add("suspicious_app", sev, f"Suspicious app: {a['name']}",
                                f"{a['exe']}\nWhy: " + "; ".join(a["risk_reasons"]), dedupe_s=6 * 3600)
            if a.get("blacklisted"):
                self.alerts.add("blacklist", "critical", f"{a['name']} contacted a known-bad host",
                                f"{a['exe']}\nListed by: {a['blacklisted']}", dedupe_s=3600)
            for b in a.get("beacons", []):
                if a["risk_score"] >= 2 or (a.get("signature") or {}).get("status") not in ("Valid", "Pending", "N/A"):
                    self.alerts.add("beaconing", "warning", f"Beaconing: {a['name']} → {b.get('name') or b['ip']}",
                                    f"Connects every ~{b['period']:.0f}s ({b['count']} times, {int(b['consistency']*100)}% regular). "
                                    "Regular check-ins to one host are typical of malware command-and-control.", dedupe_s=6 * 3600)

    # ------------------------------------------------------------------ views
    def app_list(self):
        with self.lock:
            apps = list(self.apps.values())
        out = []
        active_keys = {c["key"] for c in self.conns}
        now = time.time()
        udp_counts: Counter = Counter()
        with self.lock:
            for (proto, _lp, _rip, _rp), f in self.flows.items():
                if proto == "UDP" and now - f["last"] < 60:
                    udp_counts[f["key"]] += 1
                    active_keys.add(f["key"])
        for a in apps:
            info = self.procs.enrich(a.info)
            names = [self.enr.name(ip) or ip for ip in a.hosts]
            bl = None
            if len(self.intel):
                for ip in list(a.hosts):
                    bl = self.intel.match(ip, self.enr.name(ip))
                    if bl:
                        break
            doh = a.doh or any(n.endswith(DOH_NAMES) for n in names if n)
            beacons = [{**b, "name": self.enr.name(b["ip"])} for b in self.beacons.for_app(a.key)]
            vt = self.vt.get(info.get("sha256")) if self.vt else None
            extra = {"doh": doh, "beacons": beacons, "vt": vt, "upload_heavy": self._upload_flags.get(a.key)}
            score, reasons = risk_assessment(info, [n for n in names if n], bl, extra)
            ins = sum(1 for c in self.conns if c["key"] == a.key and c["inbound"])
            outs = sum(1 for c in self.conns if c["key"] == a.key and not c["inbound"]) + udp_counts.get(a.key, 0)
            top = [{"ip": ip, "name": self.enr.name(ip), "bytes": b, **self.enr.geo(ip)} for ip, b in a.hosts.most_common(25)]
            out.append({
                "key": a.key, "name": a.name, "exe": a.exe, "pids": sorted(a.pids)[:10], "down": a.down, "up": a.up,
                "hosts": top, "host_count": len(a.hosts), "in_conns": ins, "out_conns": outs,
                "active": a.key in active_keys, "first_seen": a.first_seen, "last_seen": a.last_seen,
                "version": info.get("version") or {}, "signature": info.get("signature"), "sha256": info.get("sha256"),
                "user": info.get("user"), "parent": info.get("parent"),
                "risk_score": score, "risk_level": risk_level(score), "risk_reasons": reasons,
                "blacklisted": bl, "blocked": self.fw.block_info(a.exe), "trusted": self.fw.is_trusted(a.exe),
                "ignored": self.fw.is_ignored(a.key), "watched": self.fw.is_watched(a.key),
                "running": bool(a.pids) and any(c["key"] == a.key for c in self.conns) or a.key in active_keys,
                "beacons": beacons, "doh": doh, "vt": vt, "upload_heavy": self._upload_flags.get(a.key),
            })
        out.sort(key=lambda x: (-x["risk_score"], -(x["down"] + x["up"]), x["name"].lower()))
        return out

    def host_list(self):
        favs = {r["value"] for r in self.db.q("SELECT value FROM favorites WHERE kind='host'")}
        with self.lock:
            hosts = list(self.hosts.values())
            apps = dict(self.apps)
        out = []
        for h in hosts:
            name = self.enr.name(h.ip)
            g = self.enr.geo(h.ip)
            out.append({
                "ip": h.ip, "name": name, "sni": self.enr.sni_names.get(h.ip), **g, "down": h.down, "up": h.up,
                "packets": h.packets, "apps": [apps[k].name for k in h.apps if k in apps],
                "services": [s for s, _ in h.services.most_common(3)], "first_seen": h.first_seen,
                "last_seen": h.last_seen, "local": is_private(h.ip),
                "blacklisted": self.intel.match(h.ip, name), "favorite": h.ip in favs,
                "flags": domain_flags(name) if name else [], "blocked": self.fw.host_blocked(h.ip, name),
            })
        out.sort(key=lambda x: -(x["down"] + x["up"]))
        return out

    def dns_view(self, limit=1000):
        with self.dnslog.lock:
            domains = [dict(d) for d in self.dnslog.domains.values()]
            recent = list(self.dnslog.recent)[-500:]
        with self.lock:
            app_names = {k: a.name for k, a in self.apps.items()}
            host_apps = {ip: set(h.apps) for ip, h in self.hosts.items()}
        rows = []
        for d in sorted(domains, key=lambda x: -x["last"])[:limit]:
            apps = set()
            for ip in d["answers"]:
                apps |= {app_names.get(k, k) for k in host_apps.get(ip, ())}
            threat = self.intel.match(None, d["name"]) or next((self.intel.match(ip, None) for ip in d["answers"]
                                                                 if self.intel.match(ip, None)), None)
            rows.append({"name": d["name"], "count": d["count"], "first": d["first"], "last": d["last"],
                         "answers": sorted(d["answers"])[:8], "types": sorted(d["types"]), "flags": d["flags"],
                         "threat": threat, "apps": sorted(a for a in apps if a)[:5]})
        return {"domains": rows, "recent": recent[::-1], "total": len(domains)}

    def countries(self):
        agg = defaultdict(lambda: {"bytes": 0, "hosts": 0, "country": None})
        for h in self.host_list():
            k = h.get("cc") or "??"
            agg[k]["bytes"] += h["down"] + h["up"]
            agg[k]["hosts"] += 1
            agg[k]["country"] = h.get("country") or "Unknown (download GeoIP DB)"
        return sorted(({"cc": k, **v} for k, v in agg.items()), key=lambda x: -x["bytes"])

    def _prune_hosts(self, soft=3000, hard=20000, idle_s=6 * 3600, per_app=2000):
        """Keep long-running (tray) sessions bounded: forget hosts idle for hours once the table is large,
        and never keep more than `hard`. Per-app host lists are trimmed to their busiest entries.
        Totals are already saved per minute in the history table, so nothing on the Graph is lost."""
        now = time.time()
        with self.lock:
            if len(self.hosts) > soft:
                for ip in [ip for ip, h in self.hosts.items() if now - h.last_seen > idle_s]:
                    del self.hosts[ip]
            if len(self.hosts) > hard:
                for ip, _ in sorted(self.hosts.items(), key=lambda kv: kv[1].last_seen)[:len(self.hosts) - hard]:
                    del self.hosts[ip]
            for a in self.apps.values():
                if len(a.hosts) > per_app:
                    a.hosts = Counter(dict(a.hosts.most_common(per_app)))

    def _prune_flows(self, max_idle=180):
        cutoff = time.time() - max_idle
        with self.lock:
            for k in [k for k, f in self.flows.items() if f["last"] < cutoff]:
                self.flows.pop(k, None)

    def _conn_row(self, c, f=None):
        rip = c["raddr"]
        remote = rip if rip not in ("", "*") else None
        name = self.enr.name(remote) if remote else None
        svc = (f or {}).get("svc") or (service_for(c["lport"], c["rport"] or 0, c["proto"]) if c["rport"] else
                                      service_for(c["lport"], c["lport"], c["proto"]))
        if f and f.get("types"):
            svc = ", ".join(f["types"])
        return {**c, "rname": name, **(self.enr.geo(remote) if remote else {"country": None, "cc": None, "asn": None, "org": None}),
                "threat": self.intel.match(remote, name) if remote else None, "service": svc,
                "category": category(c["proto"], (f or {}).get("svc") or svc),
                "bytes_up": (f or {}).get("up"), "bytes_down": (f or {}).get("down"), "last": (f or {}).get("last"),
                "suspicious_port": self._port_flag(c)}

    def _watch(self):
        txt = self.db.get_setting("watch_ports", "") or ""
        if getattr(self, "_watch_cache", (None,))[0] != txt:
            self._watch_cache = (txt, parse_watch_ports(txt))
        return self._watch_cache[1]

    def _port_flag(self, c) -> str | None:
        if c.get("listening"):
            p = c["lport"]
            if c.get("exposed") and p in RISKY_LISTEN and not self._is_system(c):
                return f"{RISKY_LISTEN[p]} open to your network"
            v = port_verdict(p, c["proto"], self._watch())
            return f"listening on {v[0]}" if v and v[1] != "info" else None
        v = port_verdict(c.get("rport") or 0, c["proto"], self._watch())
        if v and v[1] != "info" and not self._tor_ok(c, v):
            return v[0]
        return None

    @staticmethod
    def _is_system(c) -> bool:
        return c.get("pid") in (0, 4) or (c.get("key") or "") in ("system", "nt kernel & system")

    @staticmethod
    def _tor_ok(c, verdict) -> bool:
        return verdict[0].startswith("Tor") and any(t in (c.get("key") or "").lower() or t in (c.get("app") or "").lower()
                                                    for t in TOR_APPS)

    def check_ports(self):
        """Raise alerts for suspicious remote ports and risky listening ports (called every ~10 s)."""
        watch = self._watch()
        for c in self.connections(listening=True):
            if self.fw.is_ignored(c.get("key") or ""):
                continue
            if c.get("listening"):
                p = c["lport"]
                if self._is_system(c) and p in SYSTEM_OK_LISTEN:
                    continue
                v = port_verdict(p, c["proto"], watch)
                if c.get("exposed") and p in RISKY_LISTEN and not self._is_system(c):
                    self.alerts.add("suspicious_port", "warning", f"{c['app']} opened {RISKY_LISTEN[p]} to your network",
                                    f"{c['proto']} port {p} is listening on all interfaces, so other devices on your network "
                                    "(and the internet, if your router forwards it) may reach it. Turn the feature off if you "
                                    "don't use it, or block the app in the Firewall tab.", dedupe_s=12 * 3600)
                elif v and v[1] == "critical":
                    self.alerts.add("suspicious_port", "critical", f"{c['app']} is listening on {v[0]} port {p}",
                                    f"{c['proto']} port {p} ({v[0]}) is open on this PC. Malware uses this port to accept "
                                    "remote control connections.", dedupe_s=12 * 3600)
                continue
            v = port_verdict(c.get("rport") or 0, c["proto"], watch)
            if not v or v[1] == "info" or self._tor_ok(c, v):
                continue
            where = c.get("rname") or c["raddr"]
            self.alerts.add("suspicious_port", v[1], f"{c['app']} connected to {v[0]} port {c['rport']}",
                            f"{c['proto']} {c['laddr']}:{c['lport']} → {where}:{c['rport']}"
                            + (f" ({c.get('country')})" if c.get("country") else "")
                            + f"\nPort {c['rport']} is typical of {v[0]}. Legit software rarely uses it.",
                            dedupe_s=6 * 3600)

    def connections(self, listening=False):
        """TCP from the OS socket table (+ capture byte counts), UDP flows from capture,
        and optionally listening TCP / bound UDP sockets."""
        now = time.time()
        with self.lock:
            flows = list(self.flows.items())
        by_key = {k: f for k, f in flows}
        out, seen = [], set()
        for c in self.conns:
            k = (c["proto"], c["lport"], c["raddr"], c["rport"])
            seen.add(k)
            out.append(self._conn_row(c, by_key.get(k)))
        for (proto, lport, rip, rport), f in flows:
            if proto == "TCP" or (proto, lport, rip, rport) in seen or now - f["last"] > 120:
                continue
            info = self.procs.info(f["pid"]) if f["pid"] else {"name": "System / unattributed", "key": "system"}
            c = {"proto": proto, "laddr": f["lip"], "lport": lport, "raddr": rip, "rport": rport,
                 "status": "ACTIVE" if now - f["last"] < 15 else "IDLE", "pid": f["pid"], "app": info["name"],
                 "key": info["key"], "inbound": f["dir"] == "down"}
            out.append(self._conn_row(c, f))
        if listening:
            for b in self.bound:
                c = {**b, "raddr": "*", "rport": 0, "status": "LISTEN" if b["proto"] == "TCP" else "BOUND",
                     "inbound": True, "listening": True,
                     "exposed": b["laddr"] in ("0.0.0.0", "::") }
                out.append(self._conn_row(c))
        return out

    def timeline_view(self, seconds=300, app=None, top=False):
        """Per-second samples. With top=True each sample also lists its 3 busiest apps (for the graph tooltip)."""
        cutoff = time.time() - seconds
        names = {k: a.name for k, a in self.apps.items()}
        res = []
        for s in list(self.timeline):
            if s["t"] < cutoff:
                continue
            if app:
                v = s["apps"].get(app, [0, 0])
                res.append({"t": s["t"], "down": v[0], "up": v[1]})
            else:
                row = {"t": s["t"], "down": s["down"], "up": s["up"]}
                if top and s["apps"]:
                    busiest = sorted(s["apps"].items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:3]
                    row["top"] = [[names.get(k, k.replace("/", "\\").split("\\")[-1]), v[0], v[1]] for k, v in busiest]
                res.append(row)
        return res

    def history(self, hours=24, app=None):
        start = int(time.time() // 60) - hours * 60
        if app:
            rows = self.db.q("SELECT minute, down, up FROM history WHERE minute>=? AND app=? ORDER BY minute", (start, app))
        else:
            rows = self.db.q("SELECT minute, SUM(down) down, SUM(up) up FROM history WHERE minute>=? GROUP BY minute ORDER BY minute", (start,))
        top = self.db.q("SELECT app, SUM(down) down, SUM(up) up FROM history WHERE minute>=? GROUP BY app "
                        "ORDER BY SUM(down)+SUM(up) DESC LIMIT 15", (start,))
        return {"series": [{"t": r["minute"] * 60, "down": r["down"], "up": r["up"]} for r in rows], "top_apps": top}

    # ------------------------------------------------------------------ PCAP
    def export_pcap(self, path):
        if not len(self.packets):
            raise RuntimeError("No packets captured yet (packet capture must be active)")
        return self.packets.write_pcap(path)

    def analyze_pcap(self, path):
        """Offline Sniffnet-style report for an imported PCAP file (with SNI/QUIC names)."""
        if not HAVE_SCAPY:
            raise RuntimeError("Scapy is required for PCAP import")
        hosts = defaultdict(lambda: {"bytes": 0, "packets": 0, "services": Counter()})
        services, protos = Counter(), Counter()
        names: dict[str, str] = {}
        quic = QuicSniTracker()
        first = last = None
        timeline = defaultdict(int)
        # Stream the file instead of loading it whole (rdpcap): a few hundred MB of packets as Scapy objects
        # can take several GB of memory and minutes of work, which used to end in "Failed to fetch".
        count = total = 0
        partial = None
        t_start = time.time()
        reader = PcapReader(path)
        try:
            for p in reader:
                if count >= MAX_ANALYZE_PACKETS:
                    partial = f"Stopped after the first {MAX_ANALYZE_PACKETS:,} packets."
                    break
                if count % 5000 == 0 and time.time() - t_start > MAX_ANALYZE_SECONDS:
                    partial = f"Stopped after {MAX_ANALYZE_SECONDS} seconds ({count:,} packets analysed)."
                    break
                count += 1
                total += len(p)
                self._analyze_one(p, hosts, services, protos, names, quic, timeline)
                t = float(p.time)
                first = t if first is None else min(first, t)
                last = t if last is None else max(last, t)
        finally:
            reader.close()
        if count == 0:
            raise RuntimeError("the file contains no packets")
        host_rows = []
        for ip, v in sorted(hosts.items(), key=lambda kv: -kv[1]["bytes"])[:500]:
            name = names.get(ip)
            host_rows.append({"ip": ip, "name": name, **self.enr.geo(ip), "bytes": v["bytes"], "packets": v["packets"],
                              "services": [s for s, _ in v["services"].most_common(3)],
                              "blacklisted": self.intel.match(ip, name)})
        return {"packets": count, "bytes": total, "start": first, "end": last, "partial": partial,
                "protocols": protos.most_common(), "services": services.most_common(30), "hosts": host_rows,
                "timeline": [{"t": k, "bytes": v} for k, v in sorted(timeline.items())]}

    def _analyze_one(self, p, hosts, services, protos, names, quic, timeline):
        n = len(p)
        t = float(p.time)
        timeline[int(t)] += n
        if DNS in p and p[DNS].qr == 1:
            try:
                d = p[DNS]
                qd = d.qd[0] if isinstance(d.qd, list) and d.qd else d.qd
                rrs = d.an if isinstance(d.an, list) else [d.an[i] for i in range(d.ancount or 0)]
                for rr in rrs or []:
                    if getattr(rr, "type", None) in (1, 28):
                        names.setdefault(str(rr.rdata), (qd.qname if qd is not None else rr.rrname).decode().rstrip("."))
            except Exception:
                pass
        ipl = p[IP] if IP in p else p[IPv6] if IPv6 in p else None
        if ipl is None:
            protos["ARP" if ARP in p else "Other L2"] += n
            return
        if TCP in p:
            proto, sp, dp = "TCP", p[TCP].sport, p[TCP].dport
            raw = bytes(p[TCP].payload)
            if raw[:1] == b"\x16":
                sni = sni_from_tls_record(raw)
                if sni:
                    names[ipl.dst] = sni
        elif UDP in p:
            proto, sp, dp = "UDP", p[UDP].sport, p[UDP].dport
            if dp == 443:
                sni = quic.feed(bytes(p[UDP].payload))
                if sni:
                    names[ipl.dst] = sni
        else:
            proto, sp, dp = IP_PROTOS.get(getattr(ipl, "proto", getattr(ipl, "nh", 0)), "Other IP"), 0, 0
        svc = service_for(sp, dp, proto) if proto in ("TCP", "UDP") else proto
        protos["QUIC" if svc.startswith("QUIC") else proto] += n
        services[svc] += n
        for ip in (ipl.src, ipl.dst):
            if not is_private(ip):
                hosts[ip]["bytes"] += n
                hosts[ip]["packets"] += 1
                hosts[ip]["services"][svc] += n
