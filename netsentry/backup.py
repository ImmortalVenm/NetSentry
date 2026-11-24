"""Export / import NetSentry's settings so a reinstall or a new PC doesn't start from scratch.

Backed up: settings, firewall blocks (re-created on import), trusted / ignored / watched apps, device names,
notes and flags, known apps (so they don't all re-alert as "new"), favourite hosts.
Not backed up: traffic history, alerts, Lockdown state (never restored automatically, for safety).
A backup file is untrusted input on import: keys and values are validated, nothing is executed."""
from __future__ import annotations

import re
import time

from . import __version__

FORMAT = 1
SECRET_KEYS = ("vt_api_key", "threatfox_key", "notify_pushover_token", "notify_pushover_user", "notify_smtp_password",
               "notify_ntfy_token", "pihole_password", "adguard_password")
SKIP_KEYS = {"fw_rules", "lockdown", "last_ui_seen", "last_report_reminder", "feed_status", "blocked_apps",
             "notify_last", "cap_alerted", "presence_alerted"}
KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
DEVICE_FIELDS = ("custom_name", "trusted", "notes", "important")


def export_settings(ctx, include_secrets=False) -> dict:
    db, fw = ctx["db"], ctx["firewall"]
    settings = {k: v for k, v in db.all_settings().items() if k not in SKIP_KEYS and KEY_RE.match(k)}
    if not include_secrets:
        for k in SECRET_KEYS:
            settings.pop(k, None)
    now = time.time()
    rules = []
    for r in fw.rules():
        if r.get("expires") and r["expires"] <= now:
            continue
        rules.append({"type": r["type"], "target": r["target"], "scope": r.get("scope", "all"),
                      "minutes_left": int((r["expires"] - now) / 60) + 1 if r.get("expires") else None})
    cols = {c["name"] for c in db.q("PRAGMA table_info(devices)")}
    sel = ", ".join(["mac", "vendor"] + [f for f in DEVICE_FIELDS if f in cols])
    devices = [d for d in db.q(f"SELECT {sel} FROM devices")
               if d.get("custom_name") or d.get("notes") or d.get("trusted") or d.get("important")]
    return {"netsentry_backup": FORMAT, "version": __version__, "created": now, "includes_secrets": bool(include_secrets),
            "settings": settings, "rules": rules, "devices": devices,
            "known_apps": [dict(r) for r in db.q("SELECT exe, name, first_seen FROM known_apps")],
            "favorites": [dict(r) for r in db.q("SELECT kind, value FROM favorites")]}


def _clean(v, depth=0):
    """Only plain JSON data, size-limited."""
    if depth > 4:
        raise ValueError("too deeply nested")
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, str):
        return v[:20000]
    if isinstance(v, list):
        return [_clean(x, depth + 1) for x in v[:100000]]
    if isinstance(v, dict):
        return {str(k)[:200]: _clean(x, depth + 1) for k, x in list(v.items())[:5000]}
    raise ValueError("unsupported value")


def import_settings(ctx, data: dict, apply_rules=True) -> dict:
    db, fw = ctx["db"], ctx["firewall"]
    if not isinstance(data, dict) or data.get("netsentry_backup") != FORMAT:
        return {"ok": False, "msg": "That file is not a NetSentry settings backup."}
    n_set = n_dev = n_apps = 0
    for k, v in (data.get("settings") or {}).items():
        if not isinstance(k, str) or not KEY_RE.match(k) or k in SKIP_KEYS:
            continue
        try:
            db.set_setting(k, _clean(v))
            n_set += 1
        except ValueError:
            continue
    # policies held in memory by the firewall object
    fw._ignored = set(db.get_setting("ignored_apps", []) or [])
    fw._watched = set(db.get_setting("watched_apps", []) or [])
    cols = {c["name"] for c in db.q("PRAGMA table_info(devices)")}
    for d in data.get("devices") or []:
        mac = str(d.get("mac", "")).upper()
        if not re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", mac):
            continue
        vals = {f: d.get(f) for f in DEVICE_FIELDS if f in cols and f in d}
        vals = {f: (str(v)[:500] if isinstance(v, str) else (1 if v else 0) if f in ("trusted", "important") else None)
                for f, v in vals.items()}
        if not db.q("SELECT 1 FROM devices WHERE mac=?", (mac,)):
            db.x("INSERT INTO devices(mac, vendor, first_seen, last_seen) VALUES(?,?,?,?)",
                 (mac, str(d.get("vendor") or "")[:120] or None, time.time(), 0))
        if vals:
            db.x(f"UPDATE devices SET {', '.join(f + '=?' for f in vals)} WHERE mac=?", (*vals.values(), mac))
        n_dev += 1
    for a in data.get("known_apps") or []:
        if isinstance(a, dict) and isinstance(a.get("exe"), str):
            db.x("INSERT OR IGNORE INTO known_apps(exe, name, first_seen) VALUES(?,?,?)",
                 (a["exe"][:500], str(a.get("name") or "")[:200], float(a.get("first_seen") or time.time())))
            n_apps += 1
    for f in data.get("favorites") or []:
        if isinstance(f, dict) and f.get("kind") in ("host", "app", "domain") and isinstance(f.get("value"), str):
            db.x("INSERT OR IGNORE INTO favorites(kind, value) VALUES(?,?)", (f["kind"], f["value"][:300]))
    # firewall blocks: re-created through the normal, validated code paths
    made, failed = 0, []
    if apply_rules:
        existing = {(r["type"], r["target"].lower()) for r in fw.rules()}
        for r in data.get("rules") or []:
            t, target = r.get("type"), str(r.get("target") or "")
            if (t, target.lower()) in existing or not target:
                continue
            mins = r.get("minutes_left")
            mins = int(mins) if isinstance(mins, (int, float)) and mins > 0 else None
            if t == "app":
                ok, msg = fw.block(target, mins, scope=r.get("scope") if r.get("scope") in ("all", "internet") else "all")
            elif t == "ip":
                ok, msg = fw.block_ip(target, mins)
            elif t == "domain":
                ok, msg = fw.block_domain(target, mins)
            elif t == "country":
                ok, msg = fw.block_country(target, mins)
            else:
                continue
            made += ok
            if not ok:
                failed.append(f"{target}: {msg}")
    parts = [f"{n_set} settings", f"{n_dev} devices", f"{n_apps} known apps", f"{made} firewall block(s)"]
    msg = "Restored " + ", ".join(parts) + "."
    if failed:
        msg += f" {len(failed)} block(s) could not be re-created (e.g. {failed[0]})."
    if not data.get("includes_secrets"):
        msg += " API keys and passwords were not in this backup - re-enter them in Settings."
    return {"ok": True, "msg": msg, "failed": failed}
