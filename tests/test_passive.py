"""Speed and ping measured from normal traffic (no test traffic)."""
import os, sys, tempfile, time, types
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry.db import DB
from netsentry.passive import PassiveMeter, WINDOW
import test_connections as TC


def _meter(sniffing=True):
    db = DB(os.path.join(tempfile.mkdtemp(), "t.db"))
    db.x("CREATE TABLE IF NOT EXISTS speedtests (id INTEGER PRIMARY KEY, ts REAL, engine TEXT, down REAL, up REAL, ping REAL)")
    db.x("INSERT INTO speedtests(ts, engine, down, up, ping) VALUES(?,?,?,?,?)", (time.time() - 3600, "cloudflare", 500.0, 40.0, 12))
    mon = types.SimpleNamespace(sniffing=sniffing, wan_down=0, wan_up=0, total_down=0, total_up=0)
    speed = types.SimpleNamespace(state={"running": False, "finished_at": None})
    return PassiveMeter(db, mon, speed), mon, speed


def test_best_sustained_speed_needs_full_window_and_skips_speed_tests():
    pm, mon, speed = _meter()
    t = 1_000_000.0
    pm.tick(t)
    # a 3-second burst at 800 Mbps is NOT a sustained 10 s -> no record
    for i in range(1, 4):
        mon.wan_down += 100_000_000; pm.tick(t + i)
    for i in range(4, 4 + WINDOW):
        pm.tick(t + i)
    assert pm.today["best_down"] < 300, pm.today
    # 12 s at 400 Mbps down / 20 Mbps up
    base = t + 4 + WINDOW
    for i in range(1, 13):
        mon.wan_down += 50_000_000; mon.wan_up += 2_500_000; pm.tick(base + i)
    assert 395 <= pm.today["best_down"] <= 405 and 19.5 <= pm.today["best_up"] <= 20.5, pm.today
    # NetSentry's own speed test (900 Mbps) must not count
    speed.state["running"] = True
    for i in range(13, 30):
        mon.wan_down += 112_500_000; pm.tick(base + i)
    assert pm.today["best_down"] <= 405
    v = pm.view()
    assert v["last_test"]["down"] == 500.0 and v["days"][-1]["best_down"] == pm.today["best_down"] and v["testing"]


def test_handshake_rtt_and_retransmit_rule():
    pm, _, _ = _meter()
    now = time.time()
    pm.syn(50000, "142.250.72.14", 443, now - 2.000); pm.synack(50000, "142.250.72.14", 443, now - 1.975)   # 25 ms
    pm.syn(50001, "151.101.1.1", 443, now - 1.0); pm.syn(50001, "151.101.1.1", 443, now - 0.0)             # retransmitted
    pm.synack(50001, "151.101.1.1", 443, now + 0.03)
    pm.synack(50002, "1.1.1.1", 443, now)                                                                   # no SYN seen
    for i, ms in enumerate([10, 12, 14, 40, 200]):
        pm.syn(51000 + i, "8.8.8.8", 443, now); pm.synack(51000 + i, "8.8.8.8", 443, now + ms / 1000)
    st = pm.ping_stats(now - 60)
    assert (st["n"], st["median"], st["p10"], st["p90"]) == (6, 19.5, 12, 200), st


def test_monitor_feeds_meter_from_tcp_packets():
    m = TC.make_monitor()
    got = []
    m.passive = types.SimpleNamespace(syn=lambda *a: got.append(("syn",) + a), synack=lambda *a: got.append(("synack",) + a))
    syn = TC.Pkt(60, {"IP": TC.L(src="10.2.0.2", dst="142.250.72.14", proto=6), "TCP": TC.L(sport=60000, dport=443, flags=0x02, payload=None)})
    syn.time = 100.0
    ack = TC.Pkt(60, {"IP": TC.L(src="142.250.72.14", dst="10.2.0.2", proto=6), "TCP": TC.L(sport=443, dport=60000, flags=0x12, payload=None)})
    ack.time = 100.03
    lan = TC.Pkt(60, {"IP": TC.L(src="10.2.0.2", dst="192.168.1.5", proto=6), "TCP": TC.L(sport=60001, dport=445, flags=0x02, payload=None)})
    for p in (syn, ack, lan):
        m._on_packet(p)
    assert got == [("syn", 60000, "142.250.72.14", 443, 100.0), ("synack", 60000, "142.250.72.14", 443, 100.03)], got
    assert m.wan_up == 60 and m.wan_down == 60
