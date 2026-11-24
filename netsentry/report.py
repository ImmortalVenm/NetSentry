"""Weekly (or any period) report as a printable HTML page, plus CSV exports."""
from __future__ import annotations

import csv
import html
import io
import time

from .discovery import best_name
from .util import human_bytes

E = html.escape


def _table(headers, rows):
    if not rows:
        return "<p class='m'>Nothing to report.</p>"
    h = "".join(f"<th>{E(x)}</th>" for x in headers)
    b = "".join("<tr>" + "".join(f"<td>{E(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"


def render_report(ctx, days=7) -> str:
    db, mon, alerts, fw, speed = ctx["db"], ctx["monitor"], ctx["alerts"], ctx["firewall"], ctx["speedtest"]
    since = time.time() - days * 86400
    start_min = int(since // 60)
    tot = db.q("SELECT SUM(down) d, SUM(up) u FROM history WHERE minute>=?", (start_min,))[0]
    names = {a.key: a.name for a in mon.apps.values()}
    top = db.q("SELECT app, SUM(down) d, SUM(up) u FROM history WHERE minute>=? GROUP BY app "
               "ORDER BY SUM(down)+SUM(up) DESC LIMIT 15", (start_min,))
    days_local: dict = {}
    for r in db.q("SELECT minute, SUM(down) d, SUM(up) u FROM history WHERE minute>=? GROUP BY minute", (start_min,)):
        key = time.strftime("%Y-%m-%d", time.localtime(r["minute"] * 60))  # bucket by YOUR local day
        cur = days_local.setdefault(key, {"d": 0, "u": 0})
        cur["d"] += r["d"] or 0
        cur["u"] += r["u"] or 0
    per_day = [{"day": k, **v} for k, v in sorted(days_local.items())]
    al = db.q("SELECT severity, COUNT(*) c FROM alerts WHERE ts>=? GROUP BY severity", (since,))
    crit = db.q("SELECT ts, severity, title FROM alerts WHERE ts>=? AND severity IN ('critical','warning') "
                "ORDER BY ts DESC LIMIT 40", (since,))
    newdev = db.q("SELECT * FROM devices WHERE first_seen>=? ORDER BY first_seen DESC", (since,))
    newapps = db.q("SELECT name, exe, first_seen FROM known_apps WHERE first_seen>=? ORDER BY first_seen DESC LIMIT 50", (since,))
    risky = [a for a in mon.app_list() if a["risk_level"] != "low" and a["exe"]][:20]
    tests = db.q("SELECT ts, engine, down, up, ping, grade FROM speedtests WHERE ts>=? ORDER BY ts", (since,))
    sev = {r["severity"]: r["c"] for r in al}
    max_day = max([(r["d"] or 0) + (r["u"] or 0) for r in per_day] or [1])
    bars = "".join(
        f"<div class='bar'><span>{time.strftime('%a %d %b', time.strptime(r['day'], '%Y-%m-%d'))}</span>"
        f"<i style='width:{100 * ((r['d'] or 0) + (r['u'] or 0)) / max_day:.1f}%'></i>"
        f"<b>{human_bytes((r['d'] or 0) + (r['u'] or 0))}</b></div>" for r in per_day)
    st_summary = ""
    if tests:
        downs = [t["down"] for t in tests if t["down"]]
        st_summary = (f"<p>{len(tests)} tests · download avg {sum(downs) / len(downs):.0f} Mbps "
                      f"(min {min(downs):.0f}, max {max(downs):.0f})</p>") if downs else ""
    lk = (db.get_setting("lockdown", {}) or {}).get("on")
    period = f"{time.strftime('%d %b %Y', time.localtime(since))} – {time.strftime('%d %b %Y')}"
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>NetSentry report</title>
<style>body{{font:14px/1.5 'Segoe UI',system-ui,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;color:#1f2a33}}
h1{{margin-bottom:0}}h2{{margin-top:28px;border-bottom:1px solid #dde5ea;padding-bottom:4px}}.m{{color:#6b7a86}}
table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #eef3f5}}
th{{color:#6b7a86;font-weight:500}}.kpis{{display:flex;gap:12px;flex-wrap:wrap}}.k{{background:#f4f7f8;border-radius:10px;padding:10px 14px}}
.k b{{display:block;font-size:20px}}.bar{{display:flex;align-items:center;gap:8px;margin:3px 0}}.bar span{{width:100px}}
.bar i{{display:block;height:10px;background:linear-gradient(90deg,#f5a623,#f7c531);border-radius:4px}}.bar b{{font-weight:400;color:#6b7a86}}
.crit{{color:#e5484d}}@media print{{button{{display:none}}}}</style></head><body>
<p class="m" style="float:right">Ctrl+P to print or save as PDF</p>
<h1>NetSentry report</h1><p class="m">{E(period)} ({days} days) · generated {E(time.strftime('%Y-%m-%d %H:%M'))}</p>
<div class="kpis"><div class="k">Downloaded<b>{human_bytes(tot['d'] or 0)}</b></div><div class="k">Uploaded<b>{human_bytes(tot['u'] or 0)}</b></div>
<div class="k">Critical alerts<b class="crit">{sev.get('critical', 0)}</b></div><div class="k">Warnings<b>{sev.get('warning', 0)}</b></div>
<div class="k">New devices<b>{len(newdev)}</b></div><div class="k">New apps<b>{len(newapps)}</b></div>
<div class="k">Lockdown<b>{'ON' if lk else 'off'}</b></div></div>
<h2>Traffic per day</h2>{bars or "<p class='m'>No history yet.</p>"}
<h2>Top apps</h2>{_table(["App", "Downloaded", "Uploaded"], [(names.get(r['app'], r['app'].split(chr(92))[-1]), human_bytes(r['d'] or 0), human_bytes(r['u'] or 0)) for r in top])}
<h2>Apps that need a look</h2>{_table(["App", "Risk", "Why"], [(a['name'], a['risk_level'].upper(), "; ".join(a['risk_reasons'])) for a in risky])}
<h2>Critical alerts &amp; warnings</h2>{_table(["When", "Severity", "Alert"], [(time.strftime('%a %H:%M', time.localtime(r['ts'])), r['severity'], r['title']) for r in crit])}
<h2>New devices on your network</h2>{_table(["Name", "Model / vendor", "IP", "MAC", "First seen"], [(r['custom_name'] or best_name(r) or r['hostname'] or '–', r.get('model') or r['vendor'] or '–', r['ip'], r['mac'], time.strftime('%a %d %b %H:%M', time.localtime(r['first_seen']))) for r in newdev])}
<h2>Apps that used the network for the first time</h2>{_table(["App", "Path", "First seen"], [(r['name'], r['exe'], time.strftime('%a %d %b %H:%M', time.localtime(r['first_seen']))) for r in newapps])}
<h2>Speed tests</h2>{st_summary}{_table(["When", "Engine", "Down (Mbps)", "Up (Mbps)", "Ping (ms)", "Bufferbloat"], [(time.strftime('%a %d %b %H:%M', time.localtime(t['ts'])), t['engine'], '–' if t['down'] is None else t['down'], '–' if t['up'] is None else t['up'], t['ping'], t['grade']) for t in tests])}
<h2>Firewall rules</h2>{_table(["Type", "Target", "Expires"], [(r['type'], r['target'], time.strftime('%d %b %H:%M', time.localtime(r['expires'])) if r.get('expires') else 'never') for r in fw.rules()])}
<p class="m">IP geolocation by <a href="https://db-ip.com">DB-IP</a>.</p></body></html>"""


def to_csv(rows: list[dict], columns: list[str]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(columns)
    for r in rows:
        out = []
        for c in columns:
            v = r.get(c, "")
            if isinstance(v, (list, set, tuple)):
                v = "; ".join(str(x) for x in v)
            elif isinstance(v, dict):
                v = "; ".join(f"{k}={x}" for k, x in v.items())
            s = str(v) if v is not None else ""
            if s[:1] in ("=", "+", "-", "@"):  # CSV/formula injection guard for Excel
                s = "'" + s
            out.append(s)
        w.writerow(out)
    return buf.getvalue()


def export(ctx, kind: str) -> tuple[str, list[str]] | None:
    mon, db, alerts = ctx["monitor"], ctx["db"], ctx["alerts"]
    if kind == "apps":
        rows = [{**a, "publisher": (a.get("version") or {}).get("CompanyName"), "signature": (a.get("signature") or {}).get("status"),
                 "hosts": [h.get("name") or h["ip"] for h in a["hosts"]]} for a in mon.app_list()]
        cols = ["name", "exe", "risk_level", "risk_score", "risk_reasons", "publisher", "signature", "sha256", "down", "up", "hosts"]
    elif kind == "hosts":
        rows, cols = mon.host_list(), ["ip", "name", "sni", "country", "cc", "asn", "org", "apps", "services", "down", "up",
                                       "blacklisted", "flags"]
    elif kind == "devices":
        rows, cols = ctx["scanner"].devices(), ["display_name", "dtype", "vendor", "model", "ip", "mac", "online", "trusted",
                                                "first_seen", "last_seen", "services"]
    elif kind == "dns":
        rows, cols = mon.dns_view(5000)["domains"], ["name", "count", "first", "last", "answers", "apps", "flags", "threat"]
    elif kind == "alerts":
        rows, cols = alerts.all(5000), ["ts", "severity", "kind", "title", "detail", "read"]
    elif kind == "connections":
        rows, cols = mon.connections(listening=True), ["app", "pid", "proto", "service", "laddr", "lport", "raddr", "rport", "rname", "country", "status", "bytes_down", "bytes_up"]
    elif kind == "speedtests":
        rows, cols = ctx["speedtest"].history(5000), ["ts", "engine", "down", "up", "ping", "jitter", "loaded_down", "loaded_up",
                                                      "grade", "server", "isp"]
    else:
        return None
    for r in rows:
        for c in ("ts", "first", "last", "first_seen", "last_seen"):
            if isinstance(r.get(c), (int, float)) and r.get(c):
                r[c] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[c]))
    return to_csv(rows, cols), cols
