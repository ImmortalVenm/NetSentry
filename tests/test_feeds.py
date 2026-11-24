import os, sys, time, random
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry.feeds import Matcher

def test_matcher():
    m = Matcher()
    m.add_entries(["# comment", "10.0.0.0/8", "192.168.0.0/16", "0.0.0.0/8", "185.220.0.0/16", "185.220.101.0/24",
                   "1.2.3.4", "45.9.148.0/22 ; x", "0.0.0.0 evil.example", "*.barnfabric.click", "telegra.ph", "203.0.113.5:443"], "T")
    m.finalize()
    assert m.match("192.168.254.34", None) is None, "private ranges must never match"
    assert m.match("10.1.1.1", None) is None
    assert m.match("185.220.101.7", None) == "T" and m.match("185.220.5.5", None) == "T"
    assert m.match("1.2.3.4", None) == "T" and m.match("1.2.3.5", None) is None
    assert m.match("45.9.151.255", None) == "T"
    assert m.match(None, "guard7.barnfabric.click") == "T"
    assert m.match(None, "notbarnfabric.click") is None
    assert m.match(None, "api.telegra.ph") == "T"
    assert m.match(None, "evil.example") == "T"
    assert m.match("8.8.8.8", "dns.google") is None

def test_perf():
    m = Matcher()
    m.add_entries([f"{random.randint(11,220)}.{random.randint(0,255)}.{random.randint(0,255)}.0/24" for _ in range(20000)], "F")
    m.add_entries([f"d{i}x{random.randint(0,1<<30)}.top" for i in range(230000)], "F")
    m.finalize()
    t = time.time()
    for i in range(50000):
        m.match(f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{i%255}", f"host{i}.example.com")
    dt = time.time() - t
    print(f"  50k lookups against {len(m)} entries: {dt*1000:.0f} ms")
    assert dt < 3

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("PASS", n)


def test_never_flags_private_or_reserved_addresses():
    m = Matcher()
    m.add_entries(["203.0.112.0/23", "192.168.0.0/15", "100.64.0.0/9"], "F")  # feeds sometimes list ranges overlapping reserved space
    m.finalize()
    assert m.match("203.0.113.7", None) is None, "TEST-NET-3 (reserved) must never match"
    assert m.match("203.0.112.9", None) == "F", "public part of the range still matches"
