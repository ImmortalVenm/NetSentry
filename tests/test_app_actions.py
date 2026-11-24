"""App action policies: extend/permanent, ignore mutes alerts, watch alerts on new hosts, protected processes."""
import os, sys, tempfile, time, types
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry.db import DB
from netsentry.firewall import Firewall, internet_ranges
from netsentry import monitor as M
import test_connections as TC


def test_internet_ranges_exclude_lan():
    import ipaddress
    nets = [ipaddress.ip_network(n) for n in internet_ranges() if ":" not in n]
    inside = lambda ip: any(ipaddress.ip_address(ip) in n for n in nets)
    assert inside("8.8.8.8") and inside("45.9.148.12") and inside("172.32.0.1")
    for lan in ("192.168.254.34", "10.0.0.5", "172.16.9.9", "169.254.1.1", "100.64.0.1", "224.0.0.251", "127.0.0.1"):
        assert not inside(lan), lan
    assert len(internet_ranges()) <= 500, "must fit one firewall rule"


def test_extend_and_permanent():
    fw = Firewall(DB(os.path.join(tempfile.mkdtemp(), "t.db")))
    fw._add_rule("app", r"C:\x\a.exe", ["NetSentry Block x"], 60, scope="internet")
    r = fw.rules()[0]
    first = r["expires"]
    ok, _ = fw.extend(r["id"], 60)
    assert ok and abs(fw.rules()[0]["expires"] - (first + 3600)) < 2
    ok, msg = fw.extend(r["id"], None)
    assert ok and fw.rules()[0]["expires"] is None and "permanent" in msg
    assert fw.block_info(r"C:\x\a.exe")["scope"] == "internet"


def test_ignore_and_watch_policies():
    db = DB(os.path.join(tempfile.mkdtemp(), "t.db"))
    fw = Firewall(db)
    fw.set_ignored(r"c:\games\launcher.exe", True)
    fw.set_watched(r"C:\Tools\New.exe", True)
    fw2 = Firewall(db)  # persisted across restarts
    assert fw2.is_ignored(r"C:\Games\Launcher.exe") and fw2.is_watched(r"c:\tools\new.exe")
    fw2.set_ignored(r"c:\games\launcher.exe", False)
    assert not Firewall(db).is_ignored(r"c:\games\launcher.exe")


def test_ignored_app_raises_no_port_alert_and_watched_app_alerts_on_new_host():
    m = TC.make_monitor()
    got = []
    m.alerts.add = lambda kind, sev, title, detail="", dedupe_s=0: got.append((kind, title))
    m.fw = types.SimpleNamespace(block_info=lambda e: None, is_trusted=lambda e: False,
                                 is_ignored=lambda k: k == "discord.exe", is_watched=lambda k: k == "chrome.exe")
    m.conns = [{"proto": "TCP", "laddr": "10.2.0.2", "lport": 50100, "raddr": "45.9.148.12", "rport": 4444, "status": "ESTABLISHED",
                "pid": 900, "app": "Discord", "key": "discord.exe", "inbound": False}]
    m.check_ports()
    assert not got, f"ignored app must not alert: {got}"
    # watched app (Chrome via port_map 51000) reaches two new public hosts and one LAN host
    TC.udp(m, "10.2.0.2", "142.250.72.14", 51000, 443)
    TC.udp(m, "10.2.0.2", "142.250.72.14", 51000, 443)        # same host again: no second alert
    TC.udp(m, "10.2.0.2", "151.101.1.1", 51000, 443)
    TC.udp(m, "10.2.0.2", "192.168.254.254", 51000, 53)       # LAN: never alerts
    time.sleep(2.2)                                            # alerts fire after a short naming delay
    watched = [t for k, t in got if k == "watched_app"]
    print("  ", watched)
    assert len(watched) == 2 and any("142.250.72.14" in t for t in watched) and any("151.101.1.1" in t for t in watched)


def test_end_process_refuses_protected():
    from netsentry.server import _end_process
    for exe in (r"C:\Windows\System32\lsass.exe", r"C:\Windows\explorer.exe", r"C:\Windows\System32\svchost.exe", sys.executable):
        ok, msg = _end_process(exe)
        assert not ok and "Refusing" in msg, (exe, msg)
    ok, msg = _end_process(r"C:\nope\not-running.exe")
    assert not ok and "isn't running" in msg


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("PASS", n)
