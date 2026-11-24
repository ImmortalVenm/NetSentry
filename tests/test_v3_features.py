"""v3: network-wide DNS (Pi-hole/AdGuard), phone alerts, settings backup, data cap, device presence, diagnostics."""
import datetime as dt, http.server, json, os, sys, tempfile, threading, time, types
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry.db import DB
from netsentry import netdns as ND, notifier as NT, backup as BK, usage as US
from netsentry.firewall import Firewall


def tmpdb():
    return DB(os.path.join(tempfile.mkdtemp(), "t.db"))


class Alerts:
    def __init__(self): self.got = []
    def add(self, kind, sev, title, detail="", dedupe_s=0): self.got.append((kind, sev, title, detail))


def _serve(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ------------------------------------------------------------------ network DNS
def test_parsers():
    p6 = ND.parse_pihole6({"queries": [{"time": 100.5, "type": "A", "domain": "Ads.Example.com.", "status": "GRAVITY", "client": {"ip": "192.168.1.9", "name": "tv"}},
                                       {"time": 101, "type": "AAAA", "domain": "ok.com", "status": "FORWARDED", "client": "192.168.1.8"}]})
    assert p6[0]["domain"] == "ads.example.com" and p6[0]["blocked"] and p6[0]["client"] == "tv"
    assert p6[1]["ip"] == "192.168.1.8" and not p6[1]["blocked"]
    p5 = ND.parse_pihole5({"data": [["1700000000", "A", "evil.top", "192.168.1.4", "1"], ["1700000001", "A", "ok.com", "192.168.1.4", "2"]]})
    assert p5[0]["blocked"] and not p5[1]["blocked"] and p5[0]["t"] == 1700000000
    ag = ND.parse_adguard({"data": [{"time": "2026-10-23T10:00:00.123456789Z", "client": "192.168.1.5", "client_info": {"name": "phone"},
                                     "question": {"name": "tracker.net", "type": "A"}, "reason": "FilteredBlackList"},
                                    {"time": "2026-10-23T10:00:01Z", "client": "192.168.1.5", "question": {"name": "ok.com", "type": "A"}, "reason": "NotFilteredNotFound"}]})
    assert ag[0]["blocked"] and ag[0]["client"] == "phone" and not ag[1]["blocked"] and ag[0]["t"] > 1.7e9


def test_pihole6_client_auth_reauth_and_bad_domain_alert():
    state = {"sid": "A", "calls": 0, "now": time.time()}

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _j(self, code, obj):
            b = json.dumps(obj).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if body.get("password") != "pw": return self._j(401, {})
            self._j(200, {"session": {"valid": True, "sid": state["sid"]}})
        def do_GET(self):
            state["calls"] += 1
            if self.headers.get("X-FTL-SID") != state["sid"]: return self._j(401, {})
            now = state["now"]                  # same log on every read: nothing may be counted twice
            self._j(200, {"queries": [{"time": now - 5, "type": "A", "domain": "guard7.barnfabric.click", "status": "FORWARDED", "client": {"ip": "192.168.1.20", "name": ""}},
                                      {"time": now - 4, "type": "A", "domain": "netflix.com", "status": "FORWARDED", "client": {"ip": "192.168.1.20", "name": ""}}]})
    srv, url = _serve(H)
    db, al = tmpdb(), Alerts()
    for k, v in (("dns_source", "pihole"), ("dns_url", url), ("pihole_password", "pw")):
        db.set_setting(k, v)
    scanner = types.SimpleNamespace(devices=lambda: [{"ip": "192.168.1.20", "display_name": "Living-room TV"}])
    intel = types.SimpleNamespace(match=lambda ip, name: "Your blacklist" if name and name.endswith("barnfabric.click") else None)
    ND.POLL_S = 3600
    nd = ND.NetworkDNS(db, al, scanner, intel)
    msg = nd.test()
    assert "Pi-hole v6" in msg and nd.flavor == "pihole6"
    assert al.got and al.got[0][0] == "lan_dns" and al.got[0][1] == "critical" and "Living-room TV" in al.got[0][2]
    state["sid"] = "B"                                    # session expired -> one transparent re-login
    nd.ingest(nd.fetch())
    v = nd.view()
    assert v["clients"][0]["name"] == "Living-room TV" and v["domains"][0]["count"] == 1
    assert nd.device_summary("192.168.1.20")["queries"] == 2 and state["calls"] >= 3
    assert nd.diag()[0] == "ok"
    db.set_setting("pihole_password", "wrong"); nd.reset()
    try:
        nd.test(); assert False, "bad password must fail"
    except RuntimeError as e:
        assert "password" in str(e)
    srv.shutdown()


# ------------------------------------------------------------------ notifier
def test_notifier_filters_rate_limits_and_posts_ntfy_json():
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            got.append((self.path, self.headers.get("Content-Type"), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    srv, url = _serve(H)
    db = tmpdb()
    for k, v in (("notify_enabled", True), ("notify_ntfy_on", True), ("notify_ntfy_server", url), ("notify_ntfy_topic", "netsentry-abc"),
                 ("notify_min_sev", "critical")):
        db.set_setting(k, v)
    n = NT.RemoteNotifier(db)
    n.enqueue("new_device", "warning", "below threshold", "x")
    n.enqueue("blacklist", "critical", "Known-bad host", "45.9.148.12 via C:\\x.exe")
    time.sleep(1.0)
    assert len(got) == 1
    path, ctype, msg = got[0]
    assert path == "/" and ctype == "application/json" and msg["topic"] == "netsentry-abc" and msg["priority"] == 5
    assert "45.9.148.12" not in msg["message"], "details are off by default"
    for i in range(20):
        n.enqueue("blacklist", "critical", f"a{i}", "")
    time.sleep(1.5)
    assert len(got) == NT.MAX_PER_HOUR, len(got)
    assert n.diag()[0] == "ok"
    t = NT.new_topic(); assert t.startswith("netsentry-") and len(t) >= 25 and t.replace("-", "").isalnum()
    srv.shutdown()


# ------------------------------------------------------------------ backup
def test_backup_round_trip_without_secrets():
    a = tmpdb()
    fa = Firewall(a)
    a.set_setting("upload_alert_mb", 55); a.set_setting("vt_api_key", "SECRETKEY123"); a.set_setting("trusted_apps", [r"C:\b\browser.exe"])
    fa.set_watched(r"c:\tools\x.exe", True)
    fa._add_rule("domain", "evil.top", ["NetSentry Block domain evil.top"], None)
    a.x("ALTER TABLE devices ADD COLUMN important INTEGER DEFAULT 0")
    a.x("INSERT INTO devices(mac, ip, vendor, custom_name, trusted, important, first_seen, last_seen) VALUES('AA:BB:CC:DD:EE:FF','192.168.1.7','Acme','Garage cam',1,1,0,0)")
    a.x("INSERT INTO known_apps(exe, name, first_seen) VALUES('C:\\b\\browser.exe','browser.exe',1)")
    data = json.loads(json.dumps(BK.export_settings({"db": a, "firewall": fa})))
    assert "vt_api_key" not in data["settings"] and data["rules"][0]["target"] == "evil.top"
    assert "SECRETKEY123" not in json.dumps(data)
    b = tmpdb(); fb = Firewall(b)
    b.x("ALTER TABLE devices ADD COLUMN important INTEGER DEFAULT 0")
    data["settings"]["Bad Key!"] = 1; data["settings"]["lockdown"] = {"on": True}
    r = BK.import_settings({"db": b, "firewall": fb}, data)
    assert r["ok"] and b.get_setting("upload_alert_mb") == 55 and b.get_setting("lockdown") is None
    assert fb.is_watched(r"C:\Tools\X.exe") and b.get_setting("trusted_apps") == [r"C:\b\browser.exe"]
    dev = b.q("SELECT custom_name, trusted, important FROM devices WHERE mac='AA:BB:CC:DD:EE:FF'")[0]
    assert dev == {"custom_name": "Garage cam", "trusted": 1, "important": 1}
    assert b.q("SELECT COUNT(*) c FROM known_apps")[0]["c"] == 1
    assert r["failed"], "non-admin test run: block is reported, not silently dropped"
    assert not BK.import_settings({"db": b, "firewall": fb}, {"hello": 1})["ok"]


# ------------------------------------------------------------------ data cap
def test_usage_cycle_status_and_alerts():
    assert US.cycle_bounds(dt.date(2026, 3, 2), 15) == (dt.date(2026, 2, 15), dt.date(2026, 3, 15))
    db, al = tmpdb(), Alerts()
    mon = types.SimpleNamespace(wan_bytes=0, total_down=0, total_up=0, sniffing=True)
    u = US.DataUsage(db, mon, al)
    db.set_setting("cap_gb", 10); db.set_setting("cap_reset_day", 1)
    u.tick()                                            # baseline
    mon.wan_bytes, mon.total_down = 8.5e9, 9e9
    u.tick()
    st = u.status()
    assert abs(st["used"] - 8.5e9) < 1 and 84 < st["pct"] < 86 and st["days"][dt.date.today().day - 1]["bytes"] == 8.5e9
    assert [g[1] for g in al.got] == ["warning"]
    u.check()
    assert len(al.got) == 1, "80% alert only once per month"
    mon.wan_bytes = 10.5e9; u.tick()
    assert al.got[-1][1] == "critical" and len(al.got) == 2
    mon.sniffing = False; mon.total_down += 1e9; u.tick()       # no capture: everything counts
    assert abs(u.status()["used"] - 11.5e9) < 1


# ------------------------------------------------------------------ presence
def test_presence_intervals_and_important_device_alerts():
    from netsentry.scanner import Scanner
    db, al = tmpdb(), Alerts()
    sc = Scanner(db, al)
    now = time.time()
    db.x("INSERT INTO devices(mac, ip, custom_name, important, first_seen, last_seen) VALUES('AA:00:00:00:00:01','192.168.1.50','NAS',1,?,?)", (now - 3600, now - 3600))
    sc.online = {"AA:00:00:00:00:01"}
    sc.record_presence(now - 1200); sc.record_presence(now - 900)        # 5 min apart -> one interval
    sc.record_presence(now)                                            # 15 min gap with 5-min scans -> new interval? gap limit is 13.5 min
    iv = sc.presence("AA:00:00:00:00:01", 1)
    assert len(iv) == 2 and abs(iv[0]["end"] - (now - 900)) < 1, iv
    sc.online = set()
    sc.check_important(now)
    assert al.got and al.got[-1][0] == "device_offline" and "NAS went offline" in al.got[-1][2]
    sc.check_important(now + 60)
    assert len(al.got) == 1, "offline alert once"
    sc.online = {"AA:00:00:00:00:01"}; db.x("UPDATE devices SET last_seen=?", (now + 120,))
    sc.check_important(now + 120)
    assert "back online" in al.got[-1][2] and len(al.got) == 2


# ------------------------------------------------------------------ diagnostics
def test_diagnostics_never_leak_secrets_and_survive_broken_checks():
    from netsentry import diagnostics as DG
    db = tmpdb(); db.set_setting("vt_api_key", "VTKEY-123456789"); db.set_setting("notify_smtp_password", "hunter2hunter2")
    from netsentry.pcapbuf import PacketRing
    mon = types.SimpleNamespace(sniffing=False, sniff_error="no Npcap", iface=None, packets=PacketRing(), hosts={}, apps={},
                                enr=types.SimpleNamespace(country_db=None, asn_db=None))
    bl = types.SimpleNamespace(info=lambda: [], __len__=lambda s: 0)
    class BL:
        def info(self): return []
        def __len__(self): return 0
    ctx = {"monitor": mon, "firewall": Firewall(db), "db": db, "scanner": None, "resources": types.SimpleNamespace(gpu={}),
           "alerts": types.SimpleNamespace(blacklist=BL()), "diag_extra": [("Broken", lambda: 1 / 0)]}
    checks = DG.run_checks(ctx)
    names = {c["name"]: c for c in checks}
    assert names["Broken"]["status"] == "fail" and "crashed" in names["Broken"]["detail"]
    assert all(c["status"] in ("ok", "warn", "fail", "info", "skip") for c in checks)
    txt = DG.report_text(ctx, checks + [{"name": "leak", "status": "info", "detail": "key VTKEY-123456789 pw hunter2hunter2"}])
    assert "VTKEY-123456789" not in txt and "hunter2hunter2" not in txt
