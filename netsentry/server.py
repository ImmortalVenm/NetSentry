"""Local web dashboard + JSON API.

Security model:
  * binds to 127.0.0.1 only (never exposed to your LAN);
  * every /api call must carry a per-session random token (X-NS-Token header;
    for the two download links - CSV export and the report - a ?t= query
    parameter), which stops other websites in your browser from driving
    NetSentry (CSRF);
  * the Host header must be localhost/127.0.0.1 (blocks DNS-rebinding);
  * strict Content-Security-Policy, no inline scripts.
"""
from __future__ import annotations

import ntpath
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request, send_file

from . import __version__
from .detection import UPLOAD_ALLOW_DEFAULT
from .report import export, render_report
from .scanner import HAVE_SCAPY, probe_ports, visible_networks, wifi_info
from .tray import set_startup, startup_enabled
from .util import IS_WINDOWS, data_dir, is_admin

STATIC = Path(__file__).parent / "static"
MAX_UPLOAD = 300 * 1024 * 1024
TOKEN_QUERY_PATHS = ("/api/export/", "/report")


def _mask(key: str) -> str:
    return (key[:4] + "…" + key[-4:]) if key and len(key) > 10 else ("set" if key else "")


PROTECTED_PROCS = {"system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
                   "svchost.exe", "dwm.exe", "explorer.exe", "fontdrvhost.exe", "msmpeng.exe", "securityhealthservice.exe"}


def _end_process(exe: str):
    """Terminate every running process with this executable path (refuses Windows core processes and NetSentry)."""
    import sys
    import psutil
    base = ntpath.basename(exe).lower()
    if base in PROTECTED_PROCS or os.path.normcase(exe) == os.path.normcase(sys.executable):
        return False, f"Refusing to end {ntpath.basename(exe)} - it's part of Windows or NetSentry."
    me = os.getpid()
    killed = 0
    for p in psutil.process_iter(["pid", "exe"]):
        try:
            if p.info["pid"] != me and p.info["exe"] and os.path.normcase(p.info["exe"]) == os.path.normcase(exe):
                p.terminate()
                killed += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    if not killed:
        return False, f"{ntpath.basename(exe)} isn't running (or needs Administrator rights to end)."
    return True, f"Ended {killed} process(es) of {ntpath.basename(exe)}. It may start again unless you block or remove it."


def _reveal(exe: str):
    if not IS_WINDOWS:
        return False, "Only available on Windows."
    if not os.path.exists(exe):
        return False, "File no longer exists - it may have been deleted or quarantined."
    import subprocess
    subprocess.Popen(["explorer.exe", "/select,", exe])
    return True, "Opened in File Explorer."


def create_app(ctx, port):
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify(error=f"That file is larger than {MAX_UPLOAD // 1048576} MB, the most NetSentry analyses at once."), 413
    token = secrets.token_urlsafe(32)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    mon, alerts, fw, scanner, res, db = ctx["monitor"], ctx["alerts"], ctx["firewall"], ctx["scanner"], ctx["resources"], ctx["db"]
    speed, vt = ctx["speedtest"], ctx["vt"]
    away = {"last_poll": db.get_setting("last_ui_seen", 0) or 0, "saved": 0.0}

    @app.before_request
    def guard():
        if request.host not in allowed_hosts:
            abort(403)
        needs = request.path.startswith("/api/") or request.path.startswith("/report")
        if needs:
            given = request.headers.get("X-NS-Token", "")
            if not given and request.method == "GET" and request.path.startswith(TOKEN_QUERY_PATHS):
                given = request.args.get("t", "")
            if not secrets.compare_digest(given, token):
                abort(401)

    @app.after_request
    def headers(resp):
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'")
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def body():
        return request.get_json(force=True, silent=True) or {}

    # ---------------------------------------------------------------- static
    @app.get("/")
    def index():
        html = (STATIC / "index.html").read_text(encoding="utf-8").replace("{{TOKEN}}", token)
        return html, 200, {"Content-Type": "text/html; charset=utf-8"}

    @app.post("/show")
    def show_window():
        # No token (a second NetSentry process asks the running one to show its window). The custom header
        # can't be sent cross-site without a CORS preflight, which this server never approves, so web pages
        # can't trigger it. It only opens/focuses the dashboard window.
        if request.headers.get("X-NS-Show") != "1":
            abort(403)
        from .window import open_ui
        return jsonify(ok=True, how=open_ui(f"http://127.0.0.1:{port}/", db.get_setting("ui_mode", "window")))

    @app.get("/version")
    def version():  # no token needed: lets a newly started copy detect an older one still running
        return jsonify(version=__version__, path=str(Path(__file__).resolve().parent.parent))

    @app.get("/favicon.ico")
    def favicon():
        return "", 204

    @app.get("/static/icon.png")
    def static_icon():
        p = STATIC / "icon.png"
        if p.is_file():
            return send_file(p)
        try:                        # running from a git checkout: draw the icon instead of shipping a binary file
            import io
            from .tray import _icon_image
            buf = io.BytesIO()
            _icon_image().resize((256, 256)).save(buf, "PNG")
            buf.seek(0)
            return send_file(buf, mimetype="image/png", max_age=86400)
        except Exception:
            abort(404)

    @app.get("/static/<path:name>")
    def static_file(name):
        p = (STATIC / name).resolve()
        if STATIC.resolve() not in p.parents or not p.is_file():
            abort(404)
        return send_file(p)

    # ---------------------------------------------------------------- status + "while you were away"
    def away_summary(since):
        from .discovery import best_name
        new_dev = [{**d, "friendly": d.get("custom_name") or best_name(d) or d.get("hostname")}
                   for d in db.q("SELECT * FROM devices WHERE first_seen>=? ORDER BY first_seen DESC LIMIT 20", (since,))]
        new_apps = db.q("SELECT name, exe FROM known_apps WHERE first_seen>=? ORDER BY first_seen DESC LIMIT 20", (since,))
        tot = db.q("SELECT SUM(down) d, SUM(up) u FROM history WHERE minute>=?", (int(since // 60),))[0]
        al = [a for a in alerts.since(since) if a["severity"] in ("critical", "warning")][:20]
        if not (new_dev or new_apps or al):
            return None
        return {"since": since, "devices": new_dev, "apps": new_apps, "alerts": al, "down": tot["d"] or 0, "up": tot["u"] or 0}

    @app.get("/api/status")
    def status():
        now = time.time()
        aw = None
        if away["last_poll"] and now - away["last_poll"] > 900:
            aw = away_summary(away["last_poll"])
        away["last_poll"] = now
        if now - away["saved"] > 60:
            db.set_setting("last_ui_seen", now)
            away["saved"] = now
        lk = db.get_setting("lockdown", {}) or {}
        return jsonify({
            "version": __version__, "admin": is_admin(), "windows": IS_WINDOWS, "scapy": HAVE_SCAPY,
            "sniffing": mon.sniffing, "paused": mon.paused, "sniff_error": mon.sniff_error, "iface": mon.iface, "bpf": mon.bpf,
            "geo": mon.enr.geo_available, "unread": alerts.unread_count(), "uptime": now - mon.started,
            "total_down": mon.total_down, "total_up": mon.total_up, "lan_bytes": mon.lan_bytes,
            "wan_bytes": mon.wan_bytes, "net": scanner.net, "packets_buffered": len(mon.packets),
            "data_dir": str(data_dir()), "intel_entries": len(alerts.blacklist), "lockdown": bool(lk.get("on")),
            "lockdown_until": lk.get("until"), "away": aw, "speedtest_running": speed.state["running"],
        })

    # ---------------------------------------------------------------- traffic
    @app.get("/api/timeline")
    def timeline():
        secs = min(int(request.args.get("seconds", 300)), 3600)
        return jsonify(mon.timeline_view(secs, request.args.get("app") or None, top=request.args.get("top") == "1"))

    @app.get("/api/history")
    def history():
        hours = min(int(request.args.get("hours", 24)), 24 * 365)
        return jsonify(mon.history(hours, request.args.get("app") or None))

    @app.get("/api/apps")
    def apps():
        return jsonify(mon.app_list())

    @app.get("/api/hosts")
    def hosts():
        return jsonify(mon.host_list())

    @app.get("/api/countries")
    def countries():
        return jsonify(mon.countries())

    @app.get("/api/connections")
    def connections():
        return jsonify({"connections": mon.connections(listening=request.args.get("listening") == "1"),
                        "sniffing": mon.sniffing})

    @app.get("/api/dns")
    def dns():
        return jsonify(mon.dns_view())

    @app.get("/api/services")
    def services():
        with mon.lock:
            return jsonify({"services": mon.services.most_common(40), "protocols": mon.protocols.most_common()})

    @app.post("/api/favorite")
    def favorite():
        d = body()
        kind, value, on = d.get("kind", "host"), str(d.get("value", ""))[:300], bool(d.get("on", True))
        if on:
            db.x("INSERT OR IGNORE INTO favorites(kind, value) VALUES(?,?)", (kind, value))
        else:
            db.x("DELETE FROM favorites WHERE kind=? AND value=?", (kind, value))
        return jsonify(ok=True)

    # ---------------------------------------------------------------- capture
    @app.get("/api/capture")
    def capture_state():
        return jsonify({"interfaces": mon.interfaces(), "iface": mon.iface, "bpf": mon.bpf, "paused": mon.paused,
                        "sniffing": mon.sniffing, "error": mon.sniff_error, "buffered": len(mon.packets),
                        "vpn_hint": mon.vpn_hint()})

    @app.post("/api/capture")
    def capture_set():
        d = body()
        act = d.get("action")
        if act == "stop":
            mon.pause(True)
        elif act == "resume":
            mon.pause(False)
        else:
            from .monitor import normalize_bpf
            bpf, note = normalize_bpf((d.get("bpf") or "")[:500])
            started = mon.start_capture(d.get("iface") or None, bpf)
            return jsonify(ok=bool(started), sniffing=mon.sniffing, error=mon.sniff_error, note=note, bpf=mon.bpf)
        return jsonify(ok=mon.sniffing, sniffing=mon.sniffing, error=mon.sniff_error)

    @app.get("/api/pcap/export")
    def pcap_export():
        path = Path(tempfile.gettempdir()) / f"netsentry-{time.strftime('%Y%m%d-%H%M%S')}.pcap"
        try:
            mon.export_pcap(str(path))
        except Exception as e:
            return jsonify(error=str(e)), 400
        return send_file(path, as_attachment=True, download_name=path.name, mimetype="application/vnd.tcpdump.pcap")

    @app.post("/api/pcap/import")
    def pcap_import():
        f = request.files.get("file")
        if not f:
            return jsonify(error="no file"), 400
        fd, tmp = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        try:
            f.save(tmp)
            return jsonify(mon.analyze_pcap(tmp))
        except Exception as e:
            return jsonify(error=f"Could not read capture: {e}"), 400
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass

    # ---------------------------------------------------------------- devices
    @app.get("/api/devices")
    def devices():
        return jsonify({"devices": scanner.devices(), "net": scanner.net, "scanning": scanner.scanning,
                        "last_scan": scanner.last_scan, "wifi": wifi_info(),
                        "autoscan_minutes": db.get_setting("autoscan_minutes", 5),
                        "offline_minutes": db.get_setting("offline_minutes", 10)})

    @app.post("/api/scan")
    def scan():
        threading.Thread(target=scanner.scan, daemon=True).start()
        return jsonify(ok=True)

    @app.post("/api/device")
    def device_update():
        d = body()
        mac = str(d.get("mac", "")).upper()
        if d.get("delete"):
            db.x("DELETE FROM devices WHERE mac=?", (mac,))
        else:
            db.x("UPDATE devices SET custom_name=?, trusted=?, notes=?, important=? WHERE mac=?",
                 (str(d.get("custom_name") or "")[:100] or None, 1 if d.get("trusted") else 0,
                  str(d.get("notes") or "")[:500] or None, 1 if d.get("important") else 0, mac))
        return jsonify(ok=True)

    @app.get("/api/device/presence")
    def device_presence():
        mac = request.args.get("mac", "").upper()
        days = max(1, min(int(request.args.get("days", 7)), 35))
        nd = ctx.get("netdns")
        ip = (db.q("SELECT ip FROM devices WHERE mac=?", (mac,)) or [{}])[0].get("ip")
        return jsonify(intervals=scanner.presence(mac, days), days=days, now=time.time(),
                       dns=nd.device_summary(ip) if nd and ip else None)

    @app.get("/api/device/probe")
    def device_probe():
        ip = request.args.get("ip", "")
        known = {r["ip"] for r in db.q("SELECT ip FROM devices")}
        if ip not in known:  # only probe devices discovered on YOUR network
            return jsonify(error="unknown device"), 400
        return jsonify(ports=probe_ports(ip))

    @app.get("/api/wifi")
    def wifi():
        return jsonify({"current": wifi_info(), "networks": visible_networks()})

    # ---------------------------------------------------------------- alerts + intel
    @app.get("/api/alerts")
    def alert_list():
        return jsonify({"alerts": alerts.all(), "monitors": alerts.monitors, "desktop_notify": alerts.desktop_notify,
                        "autostart": alerts.autostart_entries()})

    @app.post("/api/alerts/read")
    def alert_read():
        alerts.mark_read(body().get("ids"))
        return jsonify(ok=True)

    @app.post("/api/monitors")
    def monitors():
        alerts.set_monitors(body())
        return jsonify(alerts.monitors)

    @app.get("/api/blacklist")
    def blacklist_get():
        return jsonify(entries=db.get_setting("blacklist", []))

    @app.post("/api/blacklist")
    def blacklist_set():
        text = body().get("text", "")
        entries = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")][:200000]
        alerts.set_blacklist(entries)
        return jsonify(count=len(entries), total=len(alerts.blacklist))

    @app.get("/api/feeds")
    def feeds():
        return jsonify(feeds=alerts.blacklist.info(), total=len(alerts.blacklist),
                       threatfox_key=_mask(db.get_setting("threatfox_key", "")))

    @app.post("/api/feeds")
    def feeds_set():
        d = body()
        if "threatfox_key" in d:
            db.set_setting("threatfox_key", str(d["threatfox_key"]).strip()[:200])
        if "enabled" in d:
            alerts.blacklist.set_enabled(d["enabled"])
        if d.get("update"):
            threading.Thread(target=alerts.blacklist.update, kwargs={"force": True}, daemon=True).start()
        return jsonify(ok=True)

    # ---------------------------------------------------------------- VirusTotal
    @app.post("/api/vt")
    def vt_action():
        d = body()
        if "key" in d:
            db.set_setting("vt_api_key", str(d["key"]).strip()[:200])
            return jsonify(ok=True)
        sha = str(d.get("sha256", ""))
        if len(sha) != 64:
            return jsonify(ok=False, msg="no hash yet"), 400
        if not vt.key:
            return jsonify(ok=False, msg="Add a free VirusTotal API key in Settings first."), 400
        vt.request(sha, d.get("name", ""), priority=0)
        return jsonify(ok=True, msg="Queued for VirusTotal (free API: ~4 lookups/minute).")

    # ---------------------------------------------------------------- firewall
    @app.get("/api/backup")
    def backup_export():
        from .backup import export_settings
        return jsonify(export_settings(ctx, include_secrets=request.args.get("secrets") == "1"))

    @app.post("/api/backup")
    def backup_import():
        from .backup import import_settings
        res_ = import_settings(ctx, body().get("data"))
        try:
            alerts.reload_settings()
        except AttributeError:
            pass
        return jsonify(res_)

    @app.get("/api/usage")
    def usage_view():
        u = mon.usage
        return jsonify(u.status() if u else {"cap": 0, "used": 0, "days": []})

    @app.get("/api/netdns")
    def netdns_view():
        nd = ctx.get("netdns")
        return jsonify(nd.view(request.args.get("client") or None) if nd else {"source": "none"})

    @app.post("/api/netdns/test")
    def netdns_test():
        nd = ctx.get("netdns")
        try:
            return jsonify(ok=True, msg=nd.test())
        except Exception as e:
            nd.error = str(e)[:200]
            return jsonify(ok=False, msg=f"Could not connect: {e}")

    @app.post("/api/notify/test")
    def notify_test():
        n = ctx.get("notifier")
        if not n:
            return jsonify(ok=False, msg="Notifier not running"), 400
        res_ = n.send("Test alert", "If you can read this, NetSentry alerts will reach you here.", "warning", test=True)
        if not res_:
            return jsonify(ok=False, msg="Turn on at least one channel first.")
        bad = {k: v for k, v in res_.items() if v != "ok"}
        return jsonify(ok=not bad, msg="Sent to " + ", ".join(res_) if not bad else "; ".join(f"{k}: {v}" for k, v in bad.items()), results=res_)

    @app.get("/api/diagnostics")
    def diagnostics():
        from .diagnostics import report_text, run_checks
        checks = run_checks(ctx)
        return jsonify(checks=checks, report=report_text(ctx, checks))

    @app.get("/api/firewall")
    def fw_status():
        return jsonify(fw.status())

    @app.post("/api/firewall")
    def fw_action():
        d = body()
        act = d.get("action")
        minutes = int(d["minutes"]) if d.get("minutes") else None
        if act == "mode":
            fw.set_mode(d.get("mode", "off"))
            return jsonify(ok=True, msg=f"New-app policy: {d.get('mode')}")
        if act == "lockdown":
            ok, msg = fw.lockdown(bool(d.get("on")), minutes)
            return jsonify(ok=ok, msg=msg)
        if act == "remove_all":
            if d.get("confirm") != "REMOVE":
                return jsonify(ok=False, msg="Confirmation missing."), 400
            ok, msg = fw.remove_all()
            return jsonify(ok=ok, msg=msg)
        if act == "remove":
            ok, msg = fw.remove(str(d.get("id", "")))
            return jsonify(ok=ok, msg=msg)
        if act == "extend":
            ok, msg = fw.extend(str(d.get("id", "")), int(d["minutes"]) if d.get("minutes") else None)
            return jsonify(ok=ok, msg=msg)
        if act == "block_ip":
            ok, msg = fw.block_ip(str(d.get("target", "")), minutes)
            return jsonify(ok=ok, msg=msg)
        if act == "block_domain":
            ok, msg = fw.block_domain(str(d.get("target", "")), minutes)
            return jsonify(ok=ok, msg=msg)
        if act == "block_country":
            ok, msg = fw.block_country(str(d.get("target", "")), minutes)
            return jsonify(ok=ok, msg=msg)
        exe = d.get("exe", "")
        known = {a.exe for a in mon.apps.values()} | set(fw.blocked()) | set(fw.trusted())
        if exe not in known:  # only act on apps NetSentry has actually seen
            return jsonify(ok=False, msg="Unknown application"), 400
        key = exe.lower()
        if act == "trust":
            ok, msg = fw.set_trusted(exe, bool(d.get("on", True)))
        elif act == "block":
            ok, msg = fw.block(exe, minutes, scope=d.get("scope", "all"))
        elif act in ("unblock", "allow"):
            ok, msg = fw.unblock(exe)
            if act == "allow" and ok:
                msg = f"{os.path.basename(exe)} is allowed."
        elif act == "ignore":
            ok, msg = fw.set_ignored(key, bool(d.get("on", True)))
        elif act == "watch":
            ok, msg = fw.set_watched(key, bool(d.get("on", True)))
        elif act == "kill":
            ok, msg = _end_process(exe)
        elif act == "reveal":
            ok, msg = _reveal(exe)
        else:
            return jsonify(ok=False, msg="unknown action"), 400
        return jsonify(ok=ok, msg=msg)

    # ---------------------------------------------------------------- speed test
    @app.get("/api/speedtest")
    def speed_state():
        st = {k: v for k, v in speed.state.items() if not k.endswith("_samples")}
        return jsonify(state=st, history=speed.history(), ookla=bool(speed.ookla_path()),
                       ookla_accepted=bool(db.get_setting("ookla_license_accepted", False)),
                       limited_until=speed.limited_until())

    @app.get("/api/passive")
    def passive_view():
        pm = getattr(mon, "passive", None)
        return jsonify(pm.view() if pm else {"capture": False, "days": [], "today": None})

    @app.post("/api/speedtest")
    def speed_start():
        engine = body().get("engine", "cloudflare")
        if engine not in ("cloudflare", "ookla"):
            return jsonify(ok=False), 400
        return jsonify(ok=speed.start(engine))

    # ---------------------------------------------------------------- settings
    # v3 settings: declared once, validated generically. type, default, extra (enum values / (min, max))
    SPEC = {
        "notify_enabled": (bool, False, None), "notify_min_sev": (str, "critical", ("warning", "critical")),
        "notify_details": (bool, False, None),
        "notify_ntfy_on": (bool, False, None), "notify_ntfy_server": ("url", "https://ntfy.sh", None),
        "notify_ntfy_topic": (str, "", r"^[A-Za-z0-9_-]{0,64}$"), "notify_ntfy_token": ("secret", "", None),
        "notify_pushover_on": (bool, False, None), "notify_pushover_user": ("secret", "", None), "notify_pushover_token": ("secret", "", None),
        "notify_email_on": (bool, False, None), "notify_smtp_host": (str, "", r"^[A-Za-z0-9.-]{0,253}$"),
        "notify_smtp_port": (int, 587, (1, 65535)), "notify_smtp_security": (str, "starttls", ("starttls", "ssl", "none")),
        "notify_smtp_user": (str, "", None), "notify_smtp_password": ("secret", "", None), "notify_email_to": (str, "", r"^[^\s<>]{0,200}$"),
        "dns_source": (str, "none", ("none", "pihole", "adguard")), "dns_url": ("url", "", None),
        "dns_user": (str, "", None), "pihole_password": ("secret", "", None), "adguard_password": ("secret", "", None),
        "cap_gb": (float, 0.0, (0, 1_000_000)), "cap_reset_day": (int, 1, (1, 28)), "cap_count": (str, "wan", ("wan", "all")),
        "offline_minutes": (int, 10, (2, 1440)),
        "ui_mode": (str, "window", ("window", "browser")),
    }

    def spec_get():
        out = {}
        for k, (t, dflt, _) in SPEC.items():
            v = db.get_setting(k, dflt)
            if t == "secret":
                out["has_" + k] = bool(v)
            else:
                out[k] = v
        return out

    def spec_set(d):
        import re as _re
        for k, (t, dflt, extra) in SPEC.items():
            if k not in d:
                continue
            v = d[k]
            if t is bool:
                v = bool(v)
            elif t in (int, float):
                v = t(v)
                v = max(extra[0], min(v, extra[1]))
            elif t == "secret":
                v = str(v or "").strip()[:500]
                if not v:
                    continue          # empty = keep the saved value (it is never sent back to the page)
            else:
                v = str(v or "").strip()[:500]
                if t == "url" and v and not _re.match(r"^https?://[A-Za-z0-9.\-:\[\]]+(/[^\s]*)?$", v):
                    raise ValueError(f"{k}: enter a full address starting with http:// or https://")
                if isinstance(extra, tuple) and v not in extra:
                    raise ValueError(f"{k}: invalid choice")
                if isinstance(extra, str) and not _re.match(extra, v):
                    raise ValueError(f"{k}: invalid value")
            db.set_setting(k, v)
        for k in d.get("clear_secrets") or []:
            if SPEC.get(k, (None,))[0] == "secret":
                db.set_setting(k, "")

    @app.get("/api/settings")
    def settings_get():
        return jsonify({**spec_get(),
            "autoscan_minutes": db.get_setting("autoscan_minutes", 5), "history_days": db.get_setting("history_days", 30),
            "desktop_notify": alerts.desktop_notify, "startup": startup_enabled(),
            "speedtest_hours": db.get_setting("speedtest_hours", 0), "speedtest_engine": db.get_setting("speedtest_engine", "cloudflare"),
            "ookla_license_accepted": bool(db.get_setting("ookla_license_accepted", False)),
            "upload_alert_mb": db.get_setting("upload_alert_mb", 20),
            "upload_allow": "\n".join(db.get_setting("upload_allow", UPLOAD_ALLOW_DEFAULT) or []),
            "vt_key": _mask(vt.key), "vt_error": vt.last_error,
            "watch_ports": db.get_setting("watch_ports", "") or "",
        })

    @app.post("/api/settings")
    def settings():
        d = body()
        msg = "Saved"
        try:
            spec_set(d)
        except (ValueError, TypeError) as e:
            return jsonify(ok=False, msg=str(e)), 400
        if any(k in d for k in ("dns_source", "dns_url", "dns_user", "pihole_password", "adguard_password")) and ctx.get("netdns"):
            ctx["netdns"].reset()
        if any(k.startswith("cap_") for k in d) and mon.usage:
            mon.usage.check()
        if d.get("notify_ntfy_on") and not db.get_setting("notify_ntfy_topic"):
            from .notifier import new_topic
            db.set_setting("notify_ntfy_topic", new_topic())
        if "autoscan_minutes" in d:
            db.set_setting("autoscan_minutes", max(0, min(int(d["autoscan_minutes"]), 1440)))
        if "history_days" in d:
            db.set_setting("history_days", max(1, min(int(d["history_days"]), 365)))
        if "desktop_notify" in d:
            alerts.desktop_notify = bool(d["desktop_notify"])
            db.set_setting("desktop_notify", alerts.desktop_notify)
        if "speedtest_hours" in d:
            db.set_setting("speedtest_hours", max(0.0, min(float(d["speedtest_hours"]), 168)))
        if d.get("speedtest_engine") in ("cloudflare", "ookla"):
            db.set_setting("speedtest_engine", d["speedtest_engine"])
        if "ookla_license_accepted" in d:
            db.set_setting("ookla_license_accepted", bool(d["ookla_license_accepted"]))
        if "upload_alert_mb" in d:
            db.set_setting("upload_alert_mb", max(1.0, min(float(d["upload_alert_mb"]), 100000)))
        if "upload_allow" in d:
            db.set_setting("upload_allow", [l.strip().lower() for l in str(d["upload_allow"]).splitlines() if l.strip()][:500])
        if "watch_ports" in d:
            db.set_setting("watch_ports", str(d["watch_ports"])[:20000])
        if "startup" in d:
            ok, msg = set_startup(bool(d["startup"]))
            if not ok:
                return jsonify(ok=False, msg=msg), 400
        return jsonify(ok=True, msg=msg)

    # ---------------------------------------------------------------- exports + report
    @app.get("/api/export/<kind>.csv")
    def export_csv(kind):
        r = export(ctx, kind)
        if not r:
            abort(404)
        text, _ = r
        return Response("﻿" + text, mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=netsentry-{kind}-{time.strftime('%Y%m%d')}.csv"})

    @app.get("/report")
    def report():
        days = max(1, min(int(request.args.get("days", 7)), 365))
        db.set_setting("last_report", time.time())
        return render_report(ctx, days), 200, {"Content-Type": "text/html; charset=utf-8"}

    # ---------------------------------------------------------------- resources
    @app.get("/api/resources")
    def resources():
        secs = min(int(request.args.get("seconds", 300)), 3600)
        return jsonify({**res.snapshot(secs), "top": res.top_processes()})

    return app
