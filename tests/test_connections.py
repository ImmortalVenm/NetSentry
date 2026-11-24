"""UDP flows from capture appear in Connections (Windows never reports UDP remote addresses)."""
import os, sys, types
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry import monitor as M

for _n in ("ARP", "DNS", "IP", "TCP", "UDP", "IPv6", "BOOTP", "DHCP", "Ether"):
    setattr(M, _n, _n)

class L:
    def __init__(self, **kw): self.__dict__.update(kw)
class Pkt:
    def __init__(self, n, layers): self.n, self._l = n, layers
    def __len__(self): return self.n
    def __contains__(self, k): return k in self._l
    def __getitem__(self, k): return self._l[k]

def make_monitor():
    db = types.SimpleNamespace(get_setting=lambda k, d=None: d, q=lambda *a: [])
    intel = types.SimpleNamespace(match=lambda *a: None, __len__=lambda s: 0)
    alerts = types.SimpleNamespace(on_arp_packet=lambda *a: None, blacklist=intel)
    fw = types.SimpleNamespace(block_info=lambda e: None, is_trusted=lambda e: False,
                               is_ignored=lambda k: False, is_watched=lambda k: False)
    m = M.Monitor(db, alerts, fw, types.SimpleNamespace(net={}), None)
    m.local_ips = {"10.2.0.2"}
    apps = {4242: ("chrome.exe", "Chrome"), 777: ("protonvpn.wireguardservice.exe", "ProtonVPN WireGuard"), 900: ("discord.exe", "Discord")}
    m.procs.info = lambda pid: {"key": apps[pid][0], "name": apps[pid][1], "exe": "", "pid": pid} if pid in apps else \
        {"key": "system", "name": "System / unattributed", "exe": ""}
    m.port_map = {("UDP", 51000): 4242, ("UDP", 55555): 777, ("UDP", 50010): 900, ("TCP", 60000): 4242}
    return m

def udp(m, src, dst, sport, dport, n=1200, payload=b""):
    m._on_packet(Pkt(n, {"IP": L(src=src, dst=dst, proto=17), "UDP": L(sport=sport, dport=dport, payload=payload)}))

def test_udp_flows_listed():
    m = make_monitor()
    for _ in range(3):
        udp(m, "10.2.0.2", "142.250.72.14", 51000, 443, payload=b"\x40abc")   # QUIC short header (not Initial)
        udp(m, "142.250.72.14", "10.2.0.2", 443, 51000, n=1350)
    udp(m, "10.2.0.2", "185.159.157.10", 55555, 51820)                         # WireGuard tunnel
    udp(m, "10.2.0.2", "66.22.200.5", 50010, 50003)                            # Discord voice
    udp(m, "192.168.254.43", "239.255.255.250", 1900, 1900)                    # someone else's multicast: ignore
    udp(m, "10.2.0.2", "224.0.0.251", 5353, 5353)                              # our multicast: ignore
    rows = m.connections()
    udp_rows = {(r["app"], r["service"]): r for r in rows if r["proto"] == "UDP"}
    print("  ", sorted(udp_rows))
    assert ("Chrome", "QUIC (HTTP/3)") in udp_rows
    q = udp_rows[("Chrome", "QUIC (HTTP/3)")]
    assert q["bytes_up"] == 3 * 1200 and q["bytes_down"] == 3 * 1350 and q["status"] == "ACTIVE" and not q["inbound"]
    assert ("ProtonVPN WireGuard", "WireGuard") in udp_rows
    assert any(a == "Discord" for a, _ in udp_rows)
    assert len(udp_rows) == 3, "multicast/broadcast must not appear as connections"

def test_listening_ports_and_tcp_bytes():
    m = make_monitor()
    m.conns = [{"proto": "TCP", "laddr": "10.2.0.2", "lport": 60000, "raddr": "20.43.161.105", "rport": 443,
                "status": "ESTABLISHED", "pid": 4242, "app": "Chrome", "key": "chrome.exe", "inbound": False}]
    m._on_packet(Pkt(1500, {"IP": L(src="20.43.161.105", dst="10.2.0.2", proto=6),
                            "TCP": L(sport=443, dport=60000, flags=0x10, payload=None)}))
    m.bound = [{"proto": "UDP", "laddr": "0.0.0.0", "lport": 5353, "pid": 4242, "app": "Chrome", "key": "chrome.exe"},
               {"proto": "TCP", "laddr": "127.0.0.1", "lport": 8765, "pid": 900, "app": "Discord", "key": "discord.exe"}]
    assert not any(r.get("listening") for r in m.connections())
    rows = m.connections(listening=True)
    tcp = next(r for r in rows if r["proto"] == "TCP" and not r.get("listening"))
    assert tcp["bytes_down"] == 1500 and tcp["service"] == "HTTPS"
    lst = [r for r in rows if r.get("listening")]
    assert len(lst) == 2 and lst[0]["status"] == "BOUND" and lst[0]["exposed"] and lst[1]["status"] == "LISTEN" and not lst[1]["exposed"]

def test_idle_flows_pruned():
    m = make_monitor()
    udp(m, "10.2.0.2", "8.8.8.8", 51000, 53)
    for f in m.flows.values():
        f["last"] -= 1000
    m._prune_flows()
    assert not m.flows

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("PASS", n)


def raw_ip(m, src, dst, proto, payload=b"", n=200, v6=False):
    layer = L(src=src, dst=dst, nh=proto, payload=payload) if v6 else L(src=src, dst=dst, proto=proto, payload=payload)
    m._on_packet(Pkt(n, {("IPv6" if v6 else "IP"): layer}))


def test_more_protocols_and_categories():
    m = make_monitor()
    raw_ip(m, "10.2.0.2", "203.0.113.7", 47)                                  # GRE
    raw_ip(m, "10.2.0.2", "198.51.100.9", 50)                                 # IPsec ESP
    raw_ip(m, "10.2.0.2", "198.51.100.10", 4)                                 # IPIP
    raw_ip(m, "10.2.0.2", "8.8.8.8", 1, payload=b"\x08\x00")                  # ICMP echo request
    raw_ip(m, "8.8.8.8", "10.2.0.2", 1, payload=b"\x00\x00")                  # ICMP echo reply
    raw_ip(m, "10.2.0.2", "2001:db8::1", 58, payload=bytes([128, 0]), v6=True)  # ICMPv6 ping
    raw_ip(m, "10.2.0.2", "192.0.2.50", 132, payload=bytes.fromhex("0b5a0f1c") + b"\x00" * 8)  # SCTP 2906 -> 3868
    raw_ip(m, "10.2.0.2", "192.0.2.51", 33, payload=bytes.fromhex("c35013c4") + b"\x00" * 8)   # DCCP 50000 -> 5060
    raw_ip(m, "192.168.254.254", "224.0.0.5", 89)                             # router's OSPF hello (multicast)
    raw_ip(m, "192.168.254.200", "192.168.254.201", 47)                       # other hosts' unicast GRE: ignore
    udp(m, "10.2.0.2", "203.0.113.20", 51001, 1701)                           # L2TP
    rows = {(r["proto"], r["raddr"]): r for r in m.connections()}
    get = lambda p, ip: rows[(p, ip)]
    assert get("GRE", "203.0.113.7")["category"] == "Tunnel"
    assert get("ESP (IPsec)", "198.51.100.9")["category"] == "Tunnel"
    assert get("IPIP", "198.51.100.10")["category"] == "Tunnel"
    icmp = get("ICMP", "8.8.8.8")
    assert icmp["category"] == "Control" and "Echo request (ping)" in icmp["service"] and "Echo reply" in icmp["service"]
    assert "Echo request" in get("ICMPv6", "2001:db8::1")["service"]
    sctp = get("SCTP", "192.0.2.50")
    assert sctp["lport"] == 2906 and sctp["rport"] == 3868 and sctp["service"] == "Diameter"
    dccp = get("DCCP", "192.0.2.51")
    assert dccp["lport"] == 50000 and dccp["rport"] == 5060
    assert get("OSPF", "192.168.254.254")["category"] == "Routing"
    assert ("GRE", "192.168.254.200") not in rows and ("GRE", "192.168.254.201") not in rows
    assert get("UDP", "203.0.113.20")["category"] == "Tunnel"
    print("   protocols seen:", sorted({r["proto"] for r in rows.values()}))


def test_websocket_and_bgp():
    m = make_monitor()
    m.port_map[("TCP", 60001)] = 4242
    m.conns = [{"proto": "TCP", "laddr": "10.2.0.2", "lport": 60001, "raddr": "198.51.100.30", "rport": 80, "status": "ESTABLISHED",
                "pid": 4242, "app": "Chrome", "key": "chrome.exe", "inbound": False},
               {"proto": "TCP", "laddr": "10.2.0.2", "lport": 60002, "raddr": "198.51.100.31", "rport": 179, "status": "ESTABLISHED",
                "pid": 900, "app": "Discord", "key": "discord.exe", "inbound": False}]
    hs = b"GET /live HTTP/1.1\r\nHost: chat.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    m._on_packet(Pkt(300, {"IP": L(src="10.2.0.2", dst="198.51.100.30", proto=6), "TCP": L(sport=60001, dport=80, flags=0x18, payload=hs)}))
    rows = {r["rport"]: r for r in m.connections()}
    assert rows[80]["service"].startswith("WebSocket") and rows[80]["category"] == "Web" and rows[80]["rname"] == "chat.example.com"
    assert rows[179]["service"] == "BGP" and rows[179]["category"] == "Routing"


def test_suspicious_port_alerts():
    m = make_monitor()
    got = []
    m.alerts.add = lambda kind, sev, title, detail="", dedupe_s=0: got.append((kind, sev, title))
    m.conns = [
        {"proto": "TCP", "laddr": "10.2.0.2", "lport": 50100, "raddr": "45.9.148.12", "rport": 4444, "status": "ESTABLISHED",
         "pid": 900, "app": "updater.exe", "key": "c:\\users\\me\\appdata\\local\\temp\\updater.exe", "inbound": False},
        {"proto": "TCP", "laddr": "10.2.0.2", "lport": 50101, "raddr": "185.220.101.1", "rport": 9001, "status": "ESTABLISHED",
         "pid": 901, "app": "tor.exe", "key": "c:\\tor browser\\tor\\tor.exe", "inbound": False},
        {"proto": "TCP", "laddr": "10.2.0.2", "lport": 50102, "raddr": "142.250.72.14", "rport": 443, "status": "ESTABLISHED",
         "pid": 4242, "app": "Chrome", "key": "chrome.exe", "inbound": False}]
    udp(m, "10.2.0.2", "51.15.0.1", 51000, 14444)                    # Chrome? (port_map 51000 -> Chrome) mining pool over UDP
    m.bound = [{"proto": "TCP", "laddr": "0.0.0.0", "lport": 3389, "pid": 1200, "app": "svchost.exe", "key": "svchost"},
               {"proto": "TCP", "laddr": "0.0.0.0", "lport": 445, "pid": 4, "app": "NT Kernel & System", "key": "nt kernel & system"},
               {"proto": "TCP", "laddr": "127.0.0.1", "lport": 5900, "pid": 1300, "app": "vnc.exe", "key": "vnc"}]
    m.check_ports()
    titles = [t for _, _, t in got]
    print("  ", titles)
    assert any("4444" in t and s == "critical" for _, s, t in got), "Metasploit port must alert critical"
    assert not any("9001" in t for t in titles), "Tor Browser using Tor ports must not alert"
    assert any("14444" in t for t in titles), "UDP flow to a mining pool port must alert"
    assert any("Remote Desktop to your network" in t for t in titles)
    assert not any("445" in t for t in titles), "Windows file sharing (System) must not alert"
    assert not any("vnc.exe" in t for t in titles), "localhost-only listener is not exposed"
    assert not any(":443" in t or " 443" in t for t in titles)
    rows = {r["rport"]: r for r in m.connections()}
    assert rows[4444]["suspicious_port"].startswith("Metasploit") and rows[443]["suspicious_port"] is None


def test_watch_list():
    from netsentry.detection import parse_watch_ports
    w = parse_watch_ports("2222 SSH odd port\n5000/udp Game\n6000-6002 X11\n# comment\nbad line\n99999 nope")
    assert w[2222][0] == "SSH odd port" and w[5000] == ("Game", "UDP") and set(range(6000, 6003)) <= set(w) and 99999 not in w
    m = make_monitor()
    m.db.get_setting = lambda k, d=None: "2222 SSH odd port" if k == "watch_ports" else d
    got = []
    m.alerts.add = lambda kind, sev, title, detail="", dedupe_s=0: got.append(title)
    m.conns = [{"proto": "TCP", "laddr": "10.2.0.2", "lport": 50200, "raddr": "203.0.113.5", "rport": 2222, "status": "ESTABLISHED",
                "pid": 900, "app": "Discord", "key": "discord.exe", "inbound": False}]
    m.check_ports()
    assert any("2222" in t and "watch list" in t for t in got), got
