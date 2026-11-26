"""Capture tab: start/restart keeps capture running when new settings fail; PCAP analysis streams the file."""
import os, sys, tempfile, time, types
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry import monitor as M
import test_connections as TC


class FakeSniffer:
    bad_ifaces = {"nope0"}
    bad_filters = {"tcp port"}
    def __init__(self, iface=None, filter=None, **k):
        self.iface, self.filter, self.exception, self.running = iface, filter, None, False
        self.thread = types.SimpleNamespace(is_alive=lambda: self.running and self.exception is None)
    def start(self):
        if self.iface in self.bad_ifaces:
            self.exception = OSError(f"Interface '{self.iface}' not found !")
        elif self.filter in self.bad_filters:
            self.exception = OSError("Cannot set filter: syntax error")
        else:
            self.running = True
    def stop(self):
        if not self.running:
            raise RuntimeError("Unsupported (not running ?)")
        self.running = False


_REAL = {k: getattr(M, k) for k in ("AsyncSniffer", "HAVE_SCAPY", "is_admin", "time") if hasattr(M, k)}


def _restore():
    for k, v in _REAL.items():
        setattr(M, k, v)


def _mon():
    m = TC.make_monitor()
    saved = {}
    m.db = types.SimpleNamespace(set_setting=lambda k, v: saved.__setitem__(k, v), get_setting=lambda k, d=None: saved.get(k, d))
    M.AsyncSniffer, M.HAVE_SCAPY, M.is_admin = FakeSniffer, True, lambda: True
    M.time = types.SimpleNamespace(sleep=lambda s: None, time=time.time, strftime=time.strftime, localtime=time.localtime)
    return m, saved


def test_bad_filter_or_adapter_keeps_previous_capture_running():
    m, saved = _mon()
    assert m.start_capture("Wi-Fi", "") and m.sniffing and saved["iface"] == "Wi-Fi"
    assert not m.start_capture("Wi-Fi", "tcp port")
    assert m.sniffing and m.iface == "Wi-Fi" and m.bpf == "", "falls back to the working settings"
    assert "filter 'tcp port' isn't valid" in m.sniff_error and "still running on Wi-Fi" in m.sniff_error
    assert saved["bpf"] == "", "a filter that failed is not saved"
    assert not m.start_capture("nope0", "")
    assert m.sniffing and "Adapter 'nope0' wasn't found" in m.sniff_error and saved["iface"] == "Wi-Fi"
    m.pause(True); assert not m.sniffing and m.paused
    m.pause(False); assert m.sniffing and m.iface == "Wi-Fi"
    _restore()


def test_pcap_analysis_streams_and_stops_at_the_limit():
    try:
        from scapy.all import Ether, IP, TCP, UDP, wrpcap
    except ImportError:
        print("SKIP (scapy not installed)"); return
    _restore()
    m = TC.make_monitor()
    m.enr = types.SimpleNamespace(geo=lambda ip: {"cc": "", "country": "", "org": ""})
    m.alerts = types.SimpleNamespace(blacklist=types.SimpleNamespace(match=lambda ip, name: None))
    pkts = []
    for i in range(300):
        p = Ether() / IP(src="192.168.1.5", dst="142.250.72.14") / (TCP(sport=50000 + i, dport=443) if i % 2 else UDP(sport=50000 + i, dport=53))
        p.time = 1_700_000_000 + i
        pkts.append(p)
    path = os.path.join(tempfile.mkdtemp(), "t.pcap")
    wrpcap(path, pkts)
    r = m.analyze_pcap(path)
    assert r["packets"] == 300 and r["partial"] is None and r["bytes"] == sum(len(p) for p in pkts)
    assert r["hosts"][0]["ip"] == "142.250.72.14" and r["start"] == 1_700_000_000 and r["end"] == 1_700_000_299
    M.MAX_ANALYZE_PACKETS = 100
    r = m.analyze_pcap(path)
    assert r["packets"] == 100 and "first 100" in r["partial"]
    M.MAX_ANALYZE_PACKETS = 2_000_000
    bad = os.path.join(tempfile.mkdtemp(), "bad.pcap"); open(bad, "wb").write(b"not a capture")
    try:
        m.analyze_pcap(bad); assert False
    except Exception:
        pass


def test_filter_shorthand_and_vpn_detection():
    from netsentry.monitor import normalize_bpf, is_vpn_adapter
    assert normalize_bpf("1023") == ("port 1023", "Using 'port 1023'")
    assert normalize_bpf("80, 443")[0] == "port 80 or port 443"
    assert normalize_bpf("1000-2000")[0] == "portrange 1000-2000"
    assert normalize_bpf("192.168.1.10")[0] == "host 192.168.1.10"
    assert normalize_bpf("10.0.0.0/8")[0] == "net 10.0.0.0/8"
    assert normalize_bpf("tcp port 80") == ("tcp port 80", None)
    assert normalize_bpf("70000") == ("70000", None)            # not a port: left for the real error message
    assert is_vpn_adapter("ProtonVPN", "WireGuard Tunnel") and is_vpn_adapter("Ethernet 3", "TAP-Windows Adapter V9")
    assert not is_vpn_adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz")


def test_watchdog_restarts_and_falls_back_when_vpn_adapter_disappears():
    m, saved = _mon()
    up = {"Wi-Fi", "ProtonVPN"}
    m.interfaces = lambda: [{"name": n, "up": True, "ips": ["10.2.0.2"], "vpn": n == "ProtonVPN", "desc": ""} for n in up]
    FakeSniffer.bad_ifaces = {"nope0"}
    assert m.start_capture("ProtonVPN", "")
    # VPN disconnects: the adapter is gone and the capture thread died
    up.discard("ProtonVPN"); FakeSniffer.bad_ifaces = {"nope0", "ProtonVPN"}
    m.sniffer.exception = OSError("adapter removed")
    m._capture_watchdog()
    assert m.sniffing and m.iface is None and "disappeared" in m.sniff_error and saved["iface"] == "ProtonVPN"
    # VPN reconnects: switch back automatically
    up.add("ProtonVPN"); FakeSniffer.bad_ifaces = {"nope0"}
    m._capture_watchdog()
    assert m.sniffing and m.iface == "ProtonVPN"
    m._capture_watchdog()                                        # healthy: nothing changes
    assert m.iface == "ProtonVPN"
    _restore()
