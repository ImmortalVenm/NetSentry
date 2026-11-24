"""Self-check: verifies the parts of NetSentry that depend on this PC (capture driver, firewall, scheduled
tasks, tray, Wi-Fi, GPU counters, data files) and builds a plain-text report the user can save or share.
Secrets (API keys, passwords, tokens) are never included."""
from __future__ import annotations

import importlib.util
import logging
import os
import platform
import sys
import time
from pathlib import Path

import psutil

from . import __version__
from .util import IS_WINDOWS, data_dir, is_admin, run_rc

log = logging.getLogger("netsentry.diag")
SECRET_KEYS = ("key", "token", "password", "secret", "pass", "auth")


def _chk(name, fn):
    t0 = time.time()
    try:
        status, detail = fn()
    except Exception as e:  # a broken check must not break the report
        status, detail = "fail", f"check crashed: {e}"
    return {"name": name, "status": status, "detail": detail, "ms": int((time.time() - t0) * 1000)}


def run_checks(ctx: dict) -> list[dict]:
    mon, fw, db, scanner, res = ctx["monitor"], ctx["firewall"], ctx["db"], ctx["scanner"], ctx["resources"]
    checks = []
    add = lambda n, f: checks.append(_chk(n, f))

    add("NetSentry version", lambda: ("ok", f"{__version__} · {'installed app' if getattr(sys, 'frozen', False) else 'Python ' + platform.python_version()}"
                                             f" · {platform.platform()}"))
    add("Running as Administrator", lambda: ("ok", "Yes") if is_admin() else
        ("fail", "No - packet capture and firewall control need Administrator. Start NetSentry with run_netsentry.bat or the installed shortcut."))

    def capture():
        try:
            import scapy  # noqa: F401
        except ImportError:
            return "fail", "Scapy is not installed - run run_netsentry.bat again, or reinstall."
        if IS_WINDOWS:
            root = os.environ.get("SystemRoot", r"C:\Windows")
            if not (Path(root) / "System32" / "Npcap").is_dir():
                return "fail", "Npcap is not installed - get it from https://npcap.com/#download (keep the defaults)."
        if mon.sniffing:
            return "ok", f"Capturing on {mon.iface or 'the default adapter'} · {len(mon.packets):,} packets buffered ({mon.packets.size_bytes / 1048576:.1f} MB)"
        return "fail", f"Not capturing: {mon.sniff_error or 'unknown reason'}"
    add("Packet capture (Npcap)", capture)

    def memory():
        rss = psutil.Process().memory_info().rss / 1048576
        msg = f"{rss:.0f} MB in use · {len(mon.hosts):,} hosts · {len(mon.apps):,} apps tracked"
        return ("ok" if rss < 400 else "warn"), msg + ("" if rss < 400 else " - higher than expected; please send this report")
    add("Memory use", memory)

    def win_fw():
        if not IS_WINDOWS:
            return "skip", "Windows only"
        rc, out = run_rc(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if rc != 0:
            return "fail", "netsh did not answer: " + out.strip()[:200]
        st = fw.status().get("profiles", {})
        off = [p for p, v in st.items() if v.upper() != "ON"]
        if off:
            return "warn", f"Windows Firewall is OFF for: {', '.join(off)}. NetSentry's blocks only work when it is on."
        return "ok", "On for " + ", ".join(st) if st else "On"
    add("Windows Firewall", win_fw)

    def rules_in_sync():
        if not IS_WINDOWS:
            return "skip", "Windows only"
        if not is_admin():
            return "skip", "needs Administrator"
        rules = fw.rules()
        names = [n for r in rules for n in r.get("names", [])][:40]
        missing = [n for n in names if run_rc(["netsh", "advfirewall", "firewall", "show", "rule", f"name={n}"])[0] != 0]
        if missing:
            return "warn", f"{len(missing)} rule(s) NetSentry thinks exist are missing in Windows Firewall (e.g. {missing[0]}). Remove and re-add that block."
        return "ok", f"{len(rules)} NetSentry block(s), all present in Windows Firewall"
    add("NetSentry firewall rules", rules_in_sync)

    def expiry_tasks():
        if not IS_WINDOWS:
            return "skip", "Windows only"
        from .firewall import _task_names
        timed = [r for r in fw.rules() if r.get("expires")]
        if not timed:
            return "ok", "No temporary blocks"
        bad = [r["target"] for r in timed if any(run_rc(["schtasks", "/Query", "/TN", tn])[0] != 0
                                                 for tn in _task_names(r["id"], len(r.get("names", []))))]
        if bad:
            return "warn", f"No expiry task for: {', '.join(bad[:3])}. They will still end while NetSentry runs."
        return "ok", f"{len(timed)} temporary block(s), each with its expiry task"
    add("Temporary-block expiry tasks", expiry_tasks)

    def startup():
        if not IS_WINDOWS:
            return "skip", "Windows only"
        from .tray import startup_enabled
        return ("ok", "Starts when you sign in") if startup_enabled() else ("info", "Off (Settings → Start NetSentry when I sign in)")
    add("Start with Windows", startup)

    def tray():
        miss = [m for m in ("pystray", "PIL") if importlib.util.find_spec(m) is None]
        return ("warn", "Missing: " + ", ".join(miss) + " (tray icon unavailable)") if miss else ("ok", "pystray + Pillow available")
    add("Tray icon", tray)

    def notify():
        return ("ok", "plyer available") if importlib.util.find_spec("plyer") else ("warn", "plyer missing - no desktop pop-ups")
    add("Desktop notifications", notify)

    def wifi():
        if not IS_WINDOWS:
            return "skip", "Windows only"
        from .scanner import wifi_info
        w = wifi_info()
        if not w:
            return "info", "No Wi-Fi adapter connected (fine on Ethernet)"
        return "ok", f"Connected to {w.get('ssid', '?')} ({w.get('auth') or w.get('authentication') or 'auth ?'})"
    add("Wi-Fi survey", wifi)

    def gpu():
        g = getattr(res, "gpu", {}) or {}
        if g.get("util") is None:
            return ("info" if IS_WINDOWS else "skip"), "GPU counters unavailable (normal on some PCs and virtual machines)"
        return "ok", f"{g.get('name') or 'GPU'} at {g['util']}%"
    add("GPU counters", gpu)

    def geoip():
        if mon.enr.country_db is None:
            return "warn", "Missing - country/ASN columns are blank. It downloads automatically when online; or run --update-geoip"
        return "ok", "Country" + (" + ASN" if mon.enr.asn_db else "") + " database loaded"
    add("GeoIP database", geoip)

    def feeds():
        info = ctx["alerts"].blacklist.info()
        errs = [f["name"] for f in info if f.get("enabled") and f.get("error")]
        total = len(ctx["alerts"].blacklist)
        newest = max((f.get("updated", 0) for f in info), default=0)
        age = (time.time() - newest) / 3600 if newest else None
        if errs:
            return "warn", f"{total:,} indicators; failed to update: {', '.join(errs)}"
        if age is None or age > 48:
            return "warn", f"{total:,} indicators; last update {'never' if age is None else f'{age:.0f} h ago'}"
        return "ok", f"{total:,} indicators, updated {age:.0f} h ago"
    add("Threat-intelligence feeds", feeds)

    def storage():
        d = data_dir()
        test = d / ".write_test"
        test.write_text("x")
        test.unlink()
        size = sum(f.stat().st_size for f in d.glob("*") if f.is_file()) / 1048576
        free = psutil.disk_usage(str(d)).free / 1073741824
        st = "ok" if free > 1 else "warn"
        return st, f"{d} · {size:.0f} MB used · {free:.1f} GB free on disk"
    add("Data folder", storage)

    for extra in ctx.get("diag_extra", []):   # notifier, Pi-hole, ... register their own checks
        add(extra[0], extra[1])
    return checks


def _log_tail(n=60):
    p = data_dir() / "netsentry.log"
    if not p.exists():
        return []
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    keep = [l for l in lines if " WARNING " in l or " ERROR " in l or "Traceback" in l or l.startswith("  ")]
    return keep[-n:]


def redact(text: str, ctx: dict) -> str:
    db = ctx["db"]
    for k, v in (db.all_settings() if hasattr(db, "all_settings") else {}).items():
        if isinstance(v, str) and len(v) >= 6 and any(s in k.lower() for s in SECRET_KEYS):
            text = text.replace(v, "•••")
    return text


def report_text(ctx: dict, checks: list[dict]) -> str:
    icon = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL", "info": "INFO", "skip": "SKIP"}
    out = [f"NetSentry diagnostics - {time.strftime('%Y-%m-%d %H:%M:%S')}", "=" * 60]
    out += [f"[{icon.get(c['status'], c['status'])}] {c['name']}: {c['detail']}" for c in checks]
    out += ["", "Recent warnings and errors from netsentry.log", "-" * 60]
    out += _log_tail() or ["(none)"]
    out += ["", "This report contains no API keys or passwords. It does list program paths and network names."]
    return redact("\n".join(out), ctx)
