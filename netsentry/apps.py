"""Process identification and risk heuristics.

For every process that touches the network we collect: name, exe path,
version resource (CompanyName / FileVersion), Authenticode signature status,
SHA-256 (for a VirusTotal lookup link) and a simple risk score.

The risk score is a *triage hint*, not a verdict. It was designed around
patterns that commodity info-stealers commonly show on Windows:
unsigned binary, no version resource, random-looking file name, running
from a user-writable folder, and talking to "dead-drop" paste/blog
services or throwaway TLDs.
"""
from __future__ import annotations

import ctypes
import json
import logging
import math
import ntpath
import os
import queue
import re
import threading
from collections import Counter

import psutil

from .util import IS_WINDOWS, run, sha256_file

log = logging.getLogger("netsentry.apps")

# Services commonly abused as C2 "dead drop resolvers" (MITRE ATT&CK T1102.001)
# or exfil channels. Legit for browsers; suspicious for random EXEs.
DEAD_DROP_DOMAINS = (
    "telegra.ph", "api.telegram.org", "t.me", "pastebin.com", "paste.ee", "rentry.co",
    "rentry.org", "ghostbin", "hastebin", "dpaste", "controlc.com", "justpaste.it",
    "discord.com/api/webhooks", "discordapp.com", "transfer.sh", "file.io", "gofile.io",
    "anonfiles", "ngrok", "trycloudflare.com", "duckdns.org", "no-ip", "ddns.net",
    "ipinfo.io", "ip-api.com", "api.ipify.org", "icanhazip.com", "checkip.amazonaws.com",
)
# TLDs disproportionately used by throwaway malware infrastructure.
RISKY_TLDS = (
    ".click", ".top", ".xyz", ".icu", ".cfd", ".sbs", ".rest", ".lol", ".zip", ".mov",
    ".monster", ".quest", ".buzz", ".cyou", ".gq", ".tk", ".ml", ".cf", ".ga", ".bond",
    ".online", ".site", ".fun", ".run",
)
BROWSERS = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
    "duckduckgo.exe", "msedgewebview2.exe", "duckduckgo.webview.exe", "arc.exe",
}
WRITABLE_HINTS = ("\\appdata\\local\\temp\\", "\\users\\public\\", "\\downloads\\", "\\windows\\temp\\")
ROOT_DROP_DIRS = ("\\programdata", "\\appdata\\roaming", "\\appdata\\local")  # EXE directly in these = odd
RANDOM_SUFFIX = re.compile(r"(?=[0-9a-f]*\d)[0-9a-f]{5,}$", re.I)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


# ---------------------------------------------------------------- version info
def file_version_info(path: str) -> dict:
    """Read CompanyName/FileVersion/ProductName from a Windows PE version resource."""
    if not IS_WINDOWS or not path:
        return {}
    try:
        ver = ctypes.windll.version
        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return {}
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return {}
        lp = ctypes.c_void_p()
        ln = ctypes.c_uint()
        if not ver.VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(lp), ctypes.byref(ln)) or not ln.value:
            langs = [(0x0409, 0x04B0)]
        else:
            arr = ctypes.cast(lp, ctypes.POINTER(ctypes.c_ushort * 2)).contents
            langs = [(arr[0], arr[1]), (0x0409, 0x04B0)]
        out = {}
        for key in ("CompanyName", "FileVersion", "ProductName", "FileDescription"):
            for lang, cp in langs:
                sub = f"\\StringFileInfo\\{lang:04x}{cp:04x}\\{key}"
                if ver.VerQueryValueW(buf, sub, ctypes.byref(lp), ctypes.byref(ln)) and ln.value:
                    out[key] = ctypes.wstring_at(lp, ln.value - 1).strip()
                    break
        return out
    except Exception:
        return {}


# ---------------------------------------------------------------- signatures
class SignatureChecker:
    """Checks Authenticode signatures with PowerShell in a background thread."""

    def __init__(self):
        self.results: dict[str, dict] = {}
        self.q: "queue.Queue[str]" = queue.Queue()
        threading.Thread(target=self._worker, daemon=True, name="sigcheck").start()

    def get(self, exe: str) -> dict | None:
        if not exe:
            return None
        if exe not in self.results:
            self.results[exe] = {"status": "Pending", "signer": None}
            self.q.put(exe)
        return self.results[exe]

    def _worker(self):
        while True:
            exe = self.q.get()
            if not IS_WINDOWS:
                self.results[exe] = {"status": "N/A", "signer": None}
                continue
            safe = exe.replace("'", "''")
            ps = (
                f"$s = Get-AuthenticodeSignature -LiteralPath '{safe}'; "
                "[pscustomobject]@{Status=[string]$s.Status; "
                "Signer=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{$null}} | ConvertTo-Json -Compress"
            )
            txt = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=30)
            try:
                d = json.loads(txt)
                signer = d.get("Signer") or ""
                m = re.search(r"CN=\"?([^\",]+)", signer)
                self.results[exe] = {"status": d.get("Status") or "Unknown", "signer": m.group(1) if m else signer or None}
            except Exception:
                self.results[exe] = {"status": "Unknown", "signer": None}


class HashWorker:
    def __init__(self):
        self.results: dict[str, str | None] = {}
        self.q: "queue.Queue[str]" = queue.Queue()
        threading.Thread(target=self._worker, daemon=True, name="hasher").start()

    def get(self, exe):
        if exe and exe not in self.results:
            self.results[exe] = None
            self.q.put(exe)
        return self.results.get(exe)

    def _worker(self):
        while True:
            exe = self.q.get()
            self.results[exe] = sha256_file(exe)


# ---------------------------------------------------------------- process cache
class ProcessRegistry:
    def __init__(self):
        self._cache: dict[int, dict] = {}
        self.sig = SignatureChecker()
        self.hashes = HashWorker()
        self._ver: dict[str, dict] = {}

    def info(self, pid: int | None) -> dict:
        if pid is None or pid <= 0:
            return {"key": "System", "name": "System / unattributed", "exe": "", "pid": pid or 0}
        c = self._cache.get(pid)
        if c:
            return c
        try:
            p = psutil.Process(pid)
            name = p.name()
            try:
                exe = p.exe()
            except Exception:
                exe = ""
            try:
                user = p.username()
            except Exception:
                user = None
            try:
                parent = p.parent().name() if p.parent() else None
            except Exception:
                parent = None
        except Exception:
            return {"key": f"pid:{pid}", "name": f"PID {pid} (exited)", "exe": "", "pid": pid}
        if pid == 4 or name.lower() == "system":
            name, exe = "NT Kernel & System", ""
        if exe and exe not in self._ver:
            self._ver[exe] = file_version_info(exe)
        d = {
            "key": (exe or name).lower(),
            "name": name,
            "exe": exe,
            "pid": pid,
            "user": user,
            "parent": parent,
            "version": self._ver.get(exe, {}),
        }
        if len(self._cache) > 5000:
            self._cache.clear()
        self._cache[pid] = d
        return d

    def forget_dead(self):
        alive = set(psutil.pids())
        for pid in list(self._cache):
            if pid not in alive:
                self._cache.pop(pid, None)

    def enrich(self, d: dict) -> dict:
        """Signature + hash (async, may be 'Pending' at first)."""
        exe = d.get("exe")
        out = dict(d)
        out["signature"] = self.sig.get(exe) if exe else None
        out["sha256"] = self.hashes.get(exe) if exe else None
        return out


def risk_assessment(app: dict, hosts: list[str], blacklisted=False, extra: dict | None = None) -> tuple[int, list[str]]:
    """Return (score, reasons) for an app. 0-1 low, 2-3 medium, >=4 high."""
    reasons, score = [], 0
    exe = (app.get("exe") or "").lower()
    name = (app.get("name") or "").lower()
    if not exe:
        return 0, []
    sig = (app.get("signature") or {}).get("status")
    ver = app.get("version") or {}
    is_browser = name in BROWSERS
    if sig and sig not in ("Valid", "Pending", "N/A", "Unknown"):
        score += 2
        reasons.append(f"Not validly signed ({sig})")
    if IS_WINDOWS and not ver.get("CompanyName") and not ver.get("FileVersion"):
        score += 1
        reasons.append("No version/publisher information")
    stem = os.path.splitext(ntpath.basename(exe))[0]  # ntpath handles both \ and /
    if RANDOM_SUFFIX.search(stem) or (len(stem) >= 10 and _entropy(stem) > 3.6 and not stem.isalpha()):
        score += 1
        reasons.append("Random-looking file name")
    parent_dir = ntpath.dirname(exe.replace("/", "\\"))
    if any(h in exe.replace("/", "\\") for h in WRITABLE_HINTS):
        score += 1
        reasons.append("Runs from a temp/public/downloads folder")
    elif parent_dir.endswith(ROOT_DROP_DIRS):
        score += 1
        reasons.append("EXE sits directly in " + parent_dir.rsplit("\\", 1)[-1] + " (unusual install location)")
    if not is_browser:
        dd = [h for h in hosts if any(d in h for d in DEAD_DROP_DOMAINS)]
        if dd:
            score += 2
            reasons.append("Contacts paste/blog/messaging service often used by malware: " + ", ".join(sorted(set(dd))[:3]))
        bad_tld = [h for h in hosts if h.endswith(RISKY_TLDS)]
        if bad_tld:
            score += 2
            reasons.append("Contacts throwaway-TLD domain: " + ", ".join(sorted(set(bad_tld))[:3]))
    if blacklisted:
        score += 3
        src = blacklisted if isinstance(blacklisted, str) else "your blacklist"
        reasons.append(f"Talks to a known-bad host (listed by {src})")
    extra = extra or {}
    if extra.get("doh") and not is_browser:
        score += 1
        reasons.append("Resolves names via DNS-over-HTTPS directly (bypasses normal DNS)")
    if extra.get("beacons"):
        b = extra["beacons"][0]
        score += 1 if sig == "Valid" else 2
        reasons.append(f"Beaconing: contacts {b['ip']} every ~{b['period']:.0f}s like clockwork ({b['count']} times)")
    vt = extra.get("vt")
    if vt and vt.get("found") and vt.get("malicious", 0) > 0:
        score += 4 if vt["malicious"] >= 3 else 2
        reasons.append(f"VirusTotal: {vt['malicious']} engines detect it" + (f" ({vt['label']})" if vt.get("label") else ""))
    if extra.get("upload_heavy"):
        score += 1
        reasons.append("Uploads much more than it downloads: " + extra["upload_heavy"])
    return score, reasons


def risk_level(score: int) -> str:
    return "high" if score >= 4 else "medium" if score >= 2 else "low"
