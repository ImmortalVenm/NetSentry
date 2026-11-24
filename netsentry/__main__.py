"""Entry point:  python -m netsentry [options]

  --port 8765        dashboard port (127.0.0.1 only)
  --tray             run with a system-tray icon (background mode)
  --no-browser       don't open the dashboard automatically
  --update-geoip     download DB-IP Lite country + ASN databases and exit
  --update-oui       download the IEEE MAC vendor list and exit
  --update-feeds     download threat-intelligence feeds now and exit
  --unlock           turn firewall Lockdown off (emergency undo) and exit
  --remove-rules     remove every NetSentry firewall rule (and Lockdown) and exit
  --iface NAME       network adapter to capture on
"""
import argparse
import logging
import os
import socket
import threading
import time
import webbrowser
from pathlib import Path

from . import __version__
from .alerts import AlertManager
from .db import DB
from .firewall import Firewall
from .geo import update_geoip
from .monitor import Monitor
from .scanner import Scanner, default_route, update_oui
from .server import create_app
from .speedtest import SpeedTest
from .system import Resources
from .util import FROZEN, data_dir, is_admin, setup_logging
from .vt import VirusTotal

log = logging.getLogger("netsentry")


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _running_instance(port: int):
    try:
        import json
        import urllib.request
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/version", timeout=3) as r:
            return json.loads(r.read())
    except Exception:
        return {"version": "older than 2.1.1 (unknown)", "path": "unknown location"}


def _ask_running_to_show(port: int) -> bool:
    """Starting NetSentry again (Start menu / shortcut) while it already runs: ask the running copy to
    bring its window to the front instead of opening a second one."""
    try:
        if os.name == "nt":                     # let the running copy put its window in front of everything
            import ctypes
            ctypes.windll.user32.AllowSetForegroundWindow(-1)
        import urllib.request
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(f"http://127.0.0.1:{port}/show", data=b"", method="POST", headers={"X-NS-Show": "1"})
        with opener.open(req, timeout=3) as r:
            return r.status == 200
    except Exception:
        return False


def _message_box(title: str, text: str):
    print("\n" + text + "\n")
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, text, title, 0x30 | 0x40000)  # warning icon, topmost
        except Exception:
            pass


def _housekeeping(db, alerts):
    """Hourly: weekly-report reminder."""
    while True:
        try:
            last = db.get_setting("last_report_reminder", 0) or 0
            if last == 0:
                db.set_setting("last_report_reminder", time.time())
            elif time.time() - last > 7 * 86400:
                db.set_setting("last_report_reminder", time.time())
                alerts.add("report", "info", "Your weekly NetSentry report is ready",
                           "Open Settings → Reports → 'Last 7 days' to view or print it.", dedupe_s=0)
        except Exception:
            log.exception("housekeeping")
        time.sleep(3600)


def _ensure_data(mon, scanner_mod):
    """Fetch the free GeoIP / MAC-vendor files when missing (the installer doesn't ship them) and refresh
    the monthly GeoIP file when it is over 35 days old."""
    import sys as _sys, io
    try:
        geo = data_dir() / "dbip-country-lite.mmdb"
        if not geo.exists() or time.time() - geo.stat().st_mtime > 35 * 86400:
            _sys.stdout = _sys.stdout or io.StringIO()      # update_* print progress; windowless exe has no console
            update_geoip()
            try:
                import maxminddb
                for kind in ("country", "asn"):
                    p = data_dir() / f"dbip-{kind}-lite.mmdb"
                    if p.exists():
                        setattr(mon.enr, f"{kind}_db", maxminddb.open_database(str(p)))
                mon.enr.geo_cache.clear()
                log.info("GeoIP database ready")
            except Exception as e:
                log.warning("GeoIP reload failed: %s", e)
        if not (data_dir() / "oui.csv").exists():
            _sys.stdout = _sys.stdout or io.StringIO()
            update_oui()
            scanner_mod._oui = None
    except Exception as e:
        log.warning("Could not download data files (will retry next start): %s", e)


def main():
    import sys
    if FROZEN and len(sys.argv) == 1 and sys.stdout is None:   # double-clicked NetSentry.exe: tray + dashboard
        sys.argv.append("--tray")
    ap = argparse.ArgumentParser(prog="netsentry", description="Local network monitor (GlassWire/Fing/Sniffnet-style)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--tray", action="store_true", help="run in the background with a system-tray icon")
    ap.add_argument("--no-browser", action="store_true", help="don't open the dashboard automatically")
    ap.add_argument("--update-geoip", action="store_true", help="download DB-IP Lite country+ASN databases and exit")
    ap.add_argument("--update-oui", action="store_true", help="download the IEEE MAC vendor list and exit")
    ap.add_argument("--update-feeds", action="store_true", help="download threat-intelligence feeds and exit")
    ap.add_argument("--unlock", action="store_true", help="turn firewall Lockdown off and exit")
    ap.add_argument("--remove-rules", action="store_true", help="remove every NetSentry firewall rule (and Lockdown) and exit")
    ap.add_argument("--startup", choices=["on", "off"], help="turn Start-with-Windows on or off and exit")
    ap.add_argument("--import-settings", metavar="FILE", help="restore a settings backup (.json) and exit")
    ap.add_argument("--pause", action="store_true", help=argparse.SUPPRESS)   # keep the console open (Start-menu shortcuts)
    ap.add_argument("--iface", help="network adapter to capture on (default: auto)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    setup_logging(args.verbose)

    if args.startup:
        from .tray import set_startup
        print(set_startup(args.startup == "on")[1])
    one_shot = args.update_geoip or args.update_oui or args.update_feeds or args.unlock or args.remove_rules or args.import_settings
    if args.startup and not one_shot:
        return
    if one_shot:
        if args.update_geoip:
            update_geoip()
        if args.update_oui:
            update_oui()
        if args.update_feeds or args.unlock or args.remove_rules or args.import_settings:
            db = DB()
            if args.import_settings:
                from .backup import import_settings
                import json as _json
                with open(args.import_settings, encoding="utf-8") as f:
                    print(import_settings({"db": db, "firewall": Firewall(db)}, _json.load(f))["msg"])
            if args.update_feeds:
                alerts = AlertManager(db)
                alerts.blacklist.update(force=True)
                for f in alerts.blacklist.info():
                    print(f"  {f['name']}: {f.get('entries', 0)} entries {('ERROR ' + f['error']) if f.get('error') else ''}")
            if args.remove_rules:
                ok, msg = Firewall(db).remove_all()
                print(msg)
            elif args.unlock:
                ok, msg = Firewall(db).lockdown(False)
                print(msg)
                try:
                    if input("Also remove every NetSentry block rule? [y/N] ").strip().lower() == "y":
                        print(Firewall(db).remove_all()[1])
                except (EOFError, OSError):
                    pass
        if args.pause:
            try:
                input("\nPress Enter to close.")
            except (EOFError, OSError):
                pass
        return

    url = f"http://127.0.0.1:{args.port}/"
    if _port_in_use(args.port):  # already running: show it - unless it's a different version/copy
        other = _running_instance(args.port)
        here = str(Path(__file__).resolve().parent.parent)
        if other and (other.get("version") != __version__ or os.path.normcase(other.get("path", "")) != os.path.normcase(here)):
            msg = (f"Another NetSentry is already running:\n  version {other.get('version')}  in  {other.get('path')}\n\n"
                   f"You started version {__version__} in {here}.\n\n"
                   "Quit the running one first (right-click the NetSentry tray icon -> Quit, or close its window), "
                   "then start this one again.")
            log.warning(msg.replace("\n", " "))
            _message_box("NetSentry - older copy still running", msg)
            return
        log.info("NetSentry is already running - showing its window")
        if not _ask_running_to_show(args.port):
            webbrowser.open(url)
        return

    log.info("NetSentry %s starting (admin=%s)", __version__, is_admin())
    if not is_admin():
        log.warning("Not elevated: packet capture, ARP scan and firewall control are disabled. "
                    "Re-run from an Administrator terminal for full features.")
    db = DB()
    if args.iface:
        db.set_setting("iface", args.iface)
    alerts = AlertManager(db)
    fw = Firewall(db)
    scanner = Scanner(db, alerts)
    scanner.net = default_route()
    res = Resources()
    vt = VirusTotal(db, alerts)
    mon = Monitor(db, alerts, fw, scanner, res, vt=vt)
    fw.enr = mon.enr
    speed = SpeedTest(db, alerts, mon.enr)
    mon.start()
    threading.Thread(target=scanner.scan, daemon=True, name="first-scan").start()
    threading.Thread(target=alerts.blacklist.update, daemon=True, name="feeds").start()
    threading.Thread(target=_housekeeping, args=(db, alerts), daemon=True, name="housekeeping").start()
    from . import scanner as scanner_mod
    threading.Thread(target=_ensure_data, args=(mon, scanner_mod), daemon=True, name="data-files").start()

    from .notifier import RemoteNotifier
    notifier = RemoteNotifier(db)
    alerts.remote = notifier
    from .netdns import NetworkDNS
    netdns = NetworkDNS(db, alerts, scanner, alerts.blacklist)
    from .usage import DataUsage
    mon.usage = DataUsage(db, mon, alerts)
    from .passive import PassiveMeter
    mon.passive = PassiveMeter(db, mon, speed)
    ctx = {"monitor": mon, "alerts": alerts, "firewall": fw, "scanner": scanner, "resources": res, "db": db,
           "speedtest": speed, "vt": vt, "notifier": notifier, "netdns": netdns,
           "diag_extra": [("Phone & email alerts", notifier.diag), ("Network-wide DNS (Pi-hole / AdGuard)", netdns.diag)]}
    app = create_app(ctx, args.port)
    log.info("Dashboard: %s  (Ctrl+C to quit)", url)

    def serve():
        try:
            from waitress import serve as wserve  # type: ignore
            wserve(app, host="127.0.0.1", port=args.port, threads=8, _quiet=True)
        except ImportError:
            app.run(host="127.0.0.1", port=args.port, threaded=True, use_reloader=False)

    if not args.no_browser:
        from .window import open_ui
        threading.Timer(1.5, lambda: open_ui(url, db.get_setting("ui_mode", "window"))).start()
    if args.tray:
        threading.Thread(target=serve, daemon=True, name="web").start()
        from .tray import run_tray
        done = threading.Event()
        if run_tray(url, ctx, done.set):
            return
        log.info("Tray unavailable (pip install pystray pillow); running in this window instead")
        done.wait()
    else:
        serve()


if __name__ == "__main__":
    main()
