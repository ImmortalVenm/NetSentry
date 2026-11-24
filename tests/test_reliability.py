"""v3 reliability: packet buffer stays within its byte budget and writes valid pcap; idle hosts are pruned;
expiry tasks are well-formed and safe."""
import os, struct, sys, tempfile, time
import xml.dom.minidom
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry.pcapbuf import PacketRing, LINKTYPE_ETHERNET, LINKTYPE_RAW
from netsentry.firewall import expiry_task_xml, _task_names, MAX_ACTIONS
from netsentry import monitor as M
import test_connections as TC


def test_ring_byte_budget_and_pcap():
    r = PacketRing(max_packets=1000, max_bytes=10_000)
    for i in range(100):
        r.add(bytes([i % 256]) * 500, LINKTYPE_ETHERNET, ts=1000 + i * 0.5)
    assert r.size_bytes <= 10_000 and len(r) == 20
    r.add(b"\x45" + b"\0" * 59, LINKTYPE_RAW)                  # different link type -> skipped in the file
    path = os.path.join(tempfile.mkdtemp(), "x.pcap")
    n = r.write_pcap(path)
    data = open(path, "rb").read()
    magic, vmaj, vmin, _, _, snap, lt = struct.unpack("<IHHiIII", data[:24])
    assert (magic, vmaj, vmin, lt) == (0xA1B2C3D4, 2, 4, LINKTYPE_ETHERNET)
    assert n == 19 and len(data) == 24 + n * (16 + 500)
    sec, usec, incl, orig = struct.unpack("<IIII", data[24:40])
    assert incl == orig == 500 and usec in (0, 500000)


def test_idle_hosts_pruned_but_recent_kept():
    m = TC.make_monitor()
    now = time.time()
    for i in range(4000):
        h = M.HostStat(f"203.0.{i // 250}.{i % 250}")
        h.last_seen = now - (8 * 3600 if i < 3500 else 60)
        m.hosts[h.ip] = h
    m._prune_hosts()
    assert len(m.hosts) == 500 and all(now - h.last_seen < 3600 for h in m.hosts.values())
    m._prune_hosts(soft=10, hard=100)
    assert len(m.hosts) == 100


def test_expiry_task_xml_runs_netsh_directly():
    names = [f'NetSentry Block country RU #{i}' for i in range(65)] + ['NetSentry Block ab A&B%PATH%.exe']
    tns = _task_names("r1", len(names))
    assert len(tns) == 3
    x = expiry_task_xml(names[:MAX_ACTIONS], 1.9e9, tns[0])
    xml.dom.minidom.parseString(x.replace('encoding="UTF-16"', 'encoding="UTF-8"'))
    assert "S-1-5-18" in x and "<StartWhenAvailable>true" in x
    assert x.count("<Exec>") == MAX_ACTIONS + 1                # rules + self-delete
    assert ".cmd" not in x and ".bat" not in x and "powershell" not in x.lower()
    y = expiry_task_xml(names[-1:], 1.9e9, "\\NetSentry\\Expire r2")
    assert "A&amp;B%PATH%.exe" in y and "netsh.exe" in y
