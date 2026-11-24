"""Behavioural detections: C2 beaconing, upload-heavy apps, DNS log with flags, DoH use."""
from __future__ import annotations

import math
import statistics
import threading
import time
from collections import Counter, defaultdict, deque

from .apps import BROWSERS, DEAD_DROP_DOMAINS, RISKY_TLDS

# Well-known DNS-over-HTTPS / DNS-over-TLS resolvers. Browsers using these is
# normal; a random EXE using them is a classic way to hide its lookups.
DOH_IPS = {
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9",
    "149.112.112.112", "9.9.9.11", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "45.90.28.0", "45.90.30.0", "76.76.2.0", "76.76.10.0", "185.228.168.9", "185.228.169.9", "194.242.2.2",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe",
}
DOH_NAMES = ("cloudflare-dns.com", "dns.google", "dns.quad9.net", "doh.opendns.com", "dns.adguard-dns.com",
             "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.mullvad.net", "mozilla.cloudflare-dns.com",
             "chrome.cloudflare-dns.com", "doh.dns.sb", "dns.controld.com")

UPLOAD_ALLOW_DEFAULT = [
    "onedrive.exe", "dropbox.exe", "googledrivefs.exe", "icloud", "backblaze", "bztransmit", "carbonite",
    "teams.exe", "ms-teams.exe", "zoom.exe", "slack.exe", "discord.exe", "obs64.exe", "obs32.exe",
    "webex", "skype", "msedgewebview2.exe", "outlook.exe", "olk.exe", "signal.exe", "whatsapp", "steam.exe",
    "python", "speedtest",  # NetSentry's own speed test
]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def looks_dga(domain: str) -> bool:
    """Random-looking (algorithmically generated) second-level label."""
    parts = domain.lower().rstrip(".").split(".")
    if len(parts) < 2:
        return False
    label = parts[-2] if len(parts[-1]) > 2 or len(parts) < 3 else parts[-3]
    if len(label) < 12:
        return False
    digits = sum(ch.isdigit() for ch in label) / len(label)
    vowels = sum(ch in "aeiou" for ch in label) / len(label)
    return entropy(label) > 3.6 and (digits > 0.25 or vowels < 0.2)


def domain_flags(name: str) -> list[str]:
    n = name.lower()
    flags = []
    if n.endswith(RISKY_TLDS):
        flags.append("throwaway TLD")
    if any(d in n for d in DEAD_DROP_DOMAINS):
        flags.append("paste/messaging service")
    if looks_dga(n):
        flags.append("random-looking (DGA?)")
    if any(n == d or n.endswith("." + d) for d in DOH_NAMES):
        flags.append("DNS-over-HTTPS resolver")
    return flags


# ------------------------------------------------------------------ beaconing
class BeaconDetector:
    """Flags (app, host) pairs that connect at a near-constant interval.

    A connection-start timeline per pair; a pair is a beacon when >= 8 starts in
    the last 6 h have intervals clustered around one period P (10 s .. 2 h) -
    multiples of P (missed beats) count as consistent, so polling gaps don't hide it.
    """

    def __init__(self):
        self.events: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=64))
        self.lock = threading.Lock()
        self.found: dict[tuple, dict] = {}

    def record(self, app_key: str, ip: str, ts: float | None = None):
        ts = ts or time.time()
        with self.lock:
            dq = self.events[(app_key, ip)]
            if dq and ts - dq[-1] < 3:  # same burst
                return
            dq.append(ts)

    def analyze(self):
        now = time.time()
        found = {}
        with self.lock:
            items = [(k, list(v)) for k, v in self.events.items()]
            for k in [k for k, v in self.events.items() if v and now - v[-1] > 6 * 3600]:
                self.events.pop(k, None)
        for key, ts in items:
            ts = [t for t in ts if now - t < 6 * 3600]
            if len(ts) < 8:
                continue
            iv = [b - a for a, b in zip(ts, ts[1:])]
            period = statistics.median(iv)
            if not 10 <= period <= 7200:
                continue
            ok = 0
            for x in iv:
                k = max(1, round(x / period))
                if k <= 3 and abs(x - k * period) <= 0.15 * period + 2:
                    ok += 1
            score = ok / len(iv)
            if score >= 0.8:
                found[key] = {"app": key[0], "ip": key[1], "period": round(period, 1), "count": len(ts),
                              "consistency": round(score, 2), "last": ts[-1]}
        self.found = found
        return found

    def for_app(self, app_key):
        return [b for k, b in self.found.items() if k[0] == app_key]


# ------------------------------------------------------------------ DNS log
class DnsLog:
    def __init__(self, maxlen=3000):
        self.recent: deque = deque(maxlen=maxlen)
        self.domains: dict[str, dict] = {}
        self.lock = threading.Lock()

    def record(self, name: str, qtype: int | str = "A", answers=(), source="capture", client=None):
        name = name.lower().rstrip(".")
        if not name or name.endswith((".arpa", ".local")):
            return
        now = time.time()
        with self.lock:
            d = self.domains.get(name)
            if d is None:
                if len(self.domains) > 50000:
                    oldest = sorted(self.domains.items(), key=lambda kv: kv[1]["last"])[:10000]
                    for k, _ in oldest:
                        self.domains.pop(k, None)
                d = self.domains[name] = {"name": name, "count": 0, "first": now, "last": now, "answers": set(),
                                          "types": set(), "flags": domain_flags(name)}
            if source != "cache" or not d["count"]:
                d["count"] += 1
            d["last"] = now
            d["types"].add(str(qtype))
            for a in list(answers)[:8]:
                if len(d["answers"]) < 16:
                    d["answers"].add(str(a))
            if source != "cache":
                self.recent.append({"t": now, "name": name, "type": str(qtype), "answers": [str(a) for a in answers][:6],
                                    "client": client, "source": source})


QTYPES = {1: "A", 28: "AAAA", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 33: "SRV", 65: "HTTPS", 64: "SVCB", 255: "ANY"}


# ------------------------------------------------------------------ upload watch
def upload_heavy(timeline, window=600, min_bytes=20 * 1024 * 1024, low_min_bytes=3 * 1024 * 1024,
                 risky_keys=frozenset(), allow=()):
    """Return [(app_key, up, down)] for apps uploading far more than they download."""
    cutoff = time.time() - window
    up, down = Counter(), Counter()
    for s in list(timeline):
        if s["t"] < cutoff:
            continue
        for k, (d, u) in s["apps"].items():
            down[k] += d
            up[k] += u
    out = []
    for k, u in up.items():
        name = k.replace("/", "\\").split("\\")[-1]
        if name in BROWSERS or any(a in k for a in allow) or k in ("system", "all traffic"):
            continue
        threshold = low_min_bytes if k in risky_keys else min_bytes
        if u >= threshold and u > 3 * max(down[k], 1):
            out.append((k, u, down[k]))
    return out


# ------------------------------------------------------------------ suspicious ports
# (port) -> (label, severity). Outbound connections to these remote ports, or these ports
# listening on all interfaces, are unusual for a home PC. Sources: vendor RAT reports
# (default ports of common remote-access trojans), Tor / IRC / Stratum mining defaults.
SUSPICIOUS_PORTS = {
    23: ("Telnet (unencrypted remote login)", "warning"),
    25: ("SMTP direct mail (spam bots)", "warning"),
    1080: ("SOCKS proxy", "warning"),
    1177: ("njRAT default", "critical"), 5552: ("njRAT default", "critical"),
    1337: ("'leet' backdoor port", "critical"), 31337: ("Back Orifice backdoor", "critical"),
    12345: ("NetBus backdoor", "critical"), 27374: ("SubSeven backdoor", "critical"),
    1604: ("DarkComet RAT default", "critical"), 2404: ("Remcos RAT default", "critical"),
    4782: ("Quasar RAT default", "critical"), 6606: ("AsyncRAT default", "critical"),
    7707: ("AsyncRAT default", "critical"), 8808: ("AsyncRAT default", "critical"),
    4444: ("Metasploit / Meterpreter default", "critical"), 4445: ("Metasploit alt", "critical"),
    5555: ("Android ADB (remote control of Android devices)", "warning"),
    6660: ("IRC (botnet command channels)", "warning"), 6665: ("IRC (botnet command channels)", "warning"),
    6666: ("IRC (botnet command channels)", "warning"), 6667: ("IRC (botnet command channels)", "warning"),
    6668: ("IRC (botnet command channels)", "warning"), 6669: ("IRC (botnet command channels)", "warning"),
    6697: ("IRC over TLS", "warning"),
    9001: ("Tor relay", "warning"), 9030: ("Tor directory", "warning"), 9050: ("Tor SOCKS", "warning"),
    9051: ("Tor control", "warning"), 9150: ("Tor Browser SOCKS", "warning"),
    3333: ("Crypto-mining pool (Stratum)", "warning"), 7777: ("Crypto-mining pool (Stratum)", "warning"),
    14433: ("Crypto-mining pool (Stratum TLS)", "warning"), 14444: ("Crypto-mining pool (Stratum)", "warning"),
    45560: ("Crypto-mining pool (Stratum)", "warning"), 45700: ("Crypto-mining pool (Stratum)", "warning"),
    8333: ("Bitcoin node", "info"),
}
# Ports that should not be OPEN TO YOUR NETWORK on a home PC (listening on 0.0.0.0 / ::).
RISKY_LISTEN = {
    21: "FTP", 22: "SSH", 23: "Telnet", 3389: "Remote Desktop", 5900: "VNC", 5901: "VNC", 5902: "VNC",
    5985: "WinRM", 5986: "WinRM (TLS)", 5555: "ADB", 1080: "SOCKS proxy", 3128: "HTTP proxy", 8888: "HTTP proxy",
}
# Windows itself listens on these; never alert when the owner is the System process.
SYSTEM_OK_LISTEN = {135, 139, 445, 5040, 5357, 7680, 49664, 49665, 49666, 49667, 49668, 49669, 49670}
TOR_APPS = ("tor.exe", "tor browser", "torbrowser", "onionshare", "brave.exe")


def parse_watch_ports(text: str) -> dict:
    """User list, one per line: '8080 My label' or '8080/tcp My label' or '6000-6010 X11'."""
    out = {}
    for line in (text or "").splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        spec, _, label = line.partition(" ")
        proto = None
        if "/" in spec:
            spec, proto = spec.split("/", 1)
            proto = proto.upper() if proto.lower() in ("tcp", "udp") else None
        try:
            lo, _, hi = spec.partition("-")
            lo, hi = int(lo), int(hi or lo)
        except ValueError:
            continue
        if not (0 < lo <= hi <= 65535) or hi - lo > 2000:
            continue
        for p in range(lo, hi + 1):
            out[p] = ((label.strip() or "On your watch list")[:60], proto)
    return out


def port_verdict(port: int, proto: str, watch: dict) -> tuple | None:
    """(label, severity) for a remote port, or None."""
    if not port:
        return None
    if port in watch:
        label, wproto = watch[port]
        if wproto is None or wproto == proto:
            return (label + " (your watch list)", "warning")
    return SUSPICIOUS_PORTS.get(port)
