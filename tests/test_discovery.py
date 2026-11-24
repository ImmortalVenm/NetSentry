"""mDNS / SSDP parsing tests using hand-built packets (Chromecast + Echo + printer style)."""
import os, socket, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry import discovery as D

def name(n): return b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\x00"
def rr(n, t, rd): return name(n) + struct.pack("!HHIH", t, 0x8001, 120, len(rd)) + rd
def txt(**kv): return b"".join(bytes([len(f"{k}={v}")]) + f"{k}={v}".encode() for k, v in kv.items())

def test_chromecast_response():
    inst = "Google-Home-Mini-5ad3cc95._googlecast._tcp.local"
    recs = [rr("_googlecast._tcp.local", 12, name(inst)),
            rr(inst, 16, txt(id="5ad3cc95", md="Google Home Mini", fn="Kitchen speaker")),
            rr(inst, 33, struct.pack("!HHH", 0, 0, 8009) + name("5ad3cc95.local")),
            rr("5ad3cc95.local", 1, socket.inet_aton("192.168.254.97"))]
    msg = struct.pack("!HHHHHH", 0, 0x8400, 0, len(recs), 0, 0) + b"".join(recs)
    parsed = D.parse_dns(msg)
    assert parsed["response"] and len(parsed["records"]) == 4
    into = {}
    D.interpret_mdns(parsed, "192.168.254.97", into)
    d = into["192.168.254.97"]
    assert d["friendly"] == "Kitchen speaker" and d["model"] == "Google Home Mini", d
    assert "googlecast" in d["services"]
    assert D.best_name(d) == "Kitchen speaker"

def test_compression_pointer():
    # second record name uses a compression pointer back to offset 12
    first = rr("printer.local", 1, socket.inet_aton("192.168.254.20"))
    ptr_rec = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 120, 0)
    msg = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 0) + first + ptr_rec
    p = D.parse_dns(msg)
    assert p["records"][1]["name"] == "printer.local"

def test_ssdp_headers():
    h = D.parse_ssdp("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.254.43:9197/dmr\r\nSERVER: Samsung-Linux/4.1, UPnP/1.0\r\n\r\n")
    assert h["location"].endswith("/dmr") and h["server"].startswith("Samsung")

def test_garbage():
    import random
    for _ in range(300):
        D.parse_dns(os.urandom(random.randint(0, 300)))

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("PASS", n)
