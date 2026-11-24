"""Memory-light rolling packet buffer for PCAP export.

Keeps raw bytes (not Scapy objects, which cost several KB each) under a byte budget,
and writes a classic libpcap file without needing Scapy."""
from __future__ import annotations

import struct
import threading
import time
from collections import deque

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101          # bare IPv4/IPv6 packets (no link-layer header)
SNAPLEN = 65535


class PacketRing:
    def __init__(self, max_packets=20000, max_bytes=16 * 1024 * 1024):
        self.max_packets = max_packets
        self.max_bytes = max_bytes
        self._q: deque = deque()
        self._bytes = 0
        self._lock = threading.Lock()

    def __len__(self):
        return len(self._q)

    @property
    def size_bytes(self):
        return self._bytes

    def add(self, data: bytes, linktype=LINKTYPE_ETHERNET, ts: float | None = None):
        if not data:
            return
        data = bytes(data[:SNAPLEN])
        with self._lock:
            self._q.append((ts if ts is not None else time.time(), linktype, data))
            self._bytes += len(data)
            while self._q and (len(self._q) > self.max_packets or self._bytes > self.max_bytes):
                self._bytes -= len(self._q.popleft()[2])

    def clear(self):
        with self._lock:
            self._q.clear()
            self._bytes = 0

    def snapshot(self):
        with self._lock:
            return list(self._q)

    def write_pcap(self, path) -> int:
        """Write the buffer as a libpcap file. Packets whose link type differs from the first one are skipped
        (a pcap file holds one link type). Returns the number written."""
        pkts = self.snapshot()
        if not pkts:
            return 0
        lt = pkts[0][1]
        n = 0
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, lt))
            for ts, plt, data in pkts:
                if plt != lt:
                    continue
                sec = int(ts)
                f.write(struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(data), len(data)))
                f.write(data)
                n += 1
        return n
