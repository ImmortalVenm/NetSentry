import os, sys, random
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry.detection import BeaconDetector, looks_dga, domain_flags, upload_heavy
import time

def test_beacon_regular_with_missed_beats():
    b = BeaconDetector(); now = time.time(); t = now - 3600
    for i in range(30):
        t += 60 * (2 if i in (7, 19) else 1) + random.uniform(-3, 3)   # 60 s period, jitter, 2 missed beats
        b.record("c:\\x\\nethost1dcc90.exe", "149.154.164.13", t)
    found = b.analyze()
    k = ("c:\\x\\nethost1dcc90.exe", "149.154.164.13")
    assert k in found and 55 < found[k]["period"] < 65, found

def test_no_beacon_for_random_browsing():
    b = BeaconDetector(); t = time.time() - 3600
    for i in range(40):
        t += random.expovariate(1 / 90)
        b.record("chrome", "142.250.1.1", t)
    assert not b.analyze()

def test_dga_and_flags():
    assert looks_dga("xk2j9q8vz7w3hpl4.com")
    assert not looks_dga("www.microsoft.com") and not looks_dga("signal.org")
    assert "throwaway TLD" in domain_flags("guard7.barnfabric.click")
    assert "paste/messaging service" in domain_flags("api.telegra.ph")
    assert "DNS-over-HTTPS resolver" in domain_flags("cloudflare-dns.com")

def test_upload_heavy():
    now = time.time()
    tl = [{"t": now - i, "apps": {"c:\\x\\promanager.exe": [1000, 60000], "c:\\program files\\dropbox\\dropbox.exe": [0, 900000],
                                  "chrome.exe": [0, 900000]}} for i in range(500)]
    r = upload_heavy(tl, min_bytes=20 * 1024 * 1024, low_min_bytes=3 * 1024 * 1024,
                     risky_keys=frozenset({"c:\\x\\promanager.exe"}), allow=("dropbox.exe",))
    keys = [k for k, _, _ in r]
    assert keys == ["c:\\x\\promanager.exe"], r

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("PASS", n)
