"""Send important alerts to your phone or inbox while you're away from the PC.

Channels (any combination):
  * ntfy     - free push app (ntfy.sh or your own server). Publishes JSON to the server root.
  * Pushover - one-time purchase push app; needs your user key + an application token.
  * Email    - any SMTP account (e.g. Gmail with an app password).
Privacy: by default only the alert title is sent; tick "include details" to also send IPs / app paths.
Anyone who knows an ntfy topic name can read it, so NetSentry generates a long random one."""
from __future__ import annotations

import json
import logging
import queue
import secrets
import smtplib
import ssl
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage

from .alerts import SEV_ORDER

log = logging.getLogger("netsentry.notify")
MAX_PER_HOUR = 12


def new_topic() -> str:
    return "netsentry-" + "".join(c for c in secrets.token_urlsafe(24).lower() if c.isalnum())[:20]


class RemoteNotifier:
    def __init__(self, db):
        self.db = db
        self.q: queue.Queue = queue.Queue(maxsize=200)
        self.sent: list[float] = []
        self.suppressed = 0
        self.last = db.get_setting("notify_last", {}) or {}   # {"ts":..., "results": {...}}
        threading.Thread(target=self._worker, daemon=True, name="notify").start()

    # ---------------------------------------------------------------- config
    def cfg(self) -> dict:
        g = self.db.get_setting
        return {
            "enabled": bool(g("notify_enabled", False)),
            "min_sev": g("notify_min_sev", "critical"),
            "details": bool(g("notify_details", False)),
            "kinds_off": g("notify_kinds_off", []) or [],
            "ntfy": {"on": bool(g("notify_ntfy_on", False)), "server": g("notify_ntfy_server", "https://ntfy.sh"),
                     "topic": g("notify_ntfy_topic", ""), "token": g("notify_ntfy_token", "")},
            "pushover": {"on": bool(g("notify_pushover_on", False)), "user": g("notify_pushover_user", ""),
                         "token": g("notify_pushover_token", "")},
            "email": {"on": bool(g("notify_email_on", False)), "host": g("notify_smtp_host", ""), "port": int(g("notify_smtp_port", 587) or 587),
                      "security": g("notify_smtp_security", "starttls"), "user": g("notify_smtp_user", ""),
                      "password": g("notify_smtp_password", ""), "to": g("notify_email_to", "")},
        }

    # ---------------------------------------------------------------- queue
    def enqueue(self, kind, severity, title, detail=""):
        c = self.cfg()
        if not c["enabled"] or kind in c["kinds_off"]:
            return
        if SEV_ORDER.get(severity, 0) < SEV_ORDER.get(c["min_sev"], 2):
            return
        try:
            self.q.put_nowait((kind, severity, title, detail))
        except queue.Full:
            pass

    def _worker(self):
        while True:
            kind, sev, title, detail = self.q.get()
            now = time.time()
            self.sent = [t for t in self.sent if now - t < 3600]
            if len(self.sent) >= MAX_PER_HOUR:
                self.suppressed += 1
                continue
            if self.suppressed:
                detail = f"(+{self.suppressed} more alert(s) not sent - hourly limit) " + detail
                self.suppressed = 0
            self.sent.append(now)
            self.send(title, detail, sev)

    # ---------------------------------------------------------------- send
    def send(self, title, detail, severity="warning", test=False) -> dict:
        c = self.cfg()
        body = detail if (c["details"] or test) and detail else "Open NetSentry on your PC for details."
        results = {}
        for name, fn in (("ntfy", self._ntfy), ("pushover", self._pushover), ("email", self._email)):
            if not c[name]["on"]:
                continue
            try:
                fn(c[name], f"NetSentry: {title}", body, severity)
                results[name] = "ok"
            except Exception as e:
                results[name] = f"failed: {e}"
                log.warning("%s notification failed: %s", name, e)
        self.last = {"ts": time.time(), "results": results, "test": test}
        self.db.set_setting("notify_last", self.last)
        return results

    @staticmethod
    def _post(url, data: bytes, headers: dict):
        req = urllib.request.Request(url, data=data, headers={"User-Agent": "NetSentry", **headers}, method="POST")
        with urllib.request.urlopen(req, timeout=15) as r:
            if r.status >= 300:
                raise RuntimeError(f"HTTP {r.status}")

    def _ntfy(self, c, title, body, sev):
        if not c["topic"]:
            raise RuntimeError("no topic set")
        server = (c["server"] or "https://ntfy.sh").rstrip("/")
        if not server.startswith(("https://", "http://")):
            raise RuntimeError("server must start with https://")
        msg = {"topic": c["topic"], "title": title, "message": body,
               "priority": {"critical": 5, "warning": 4}.get(sev, 3), "tags": ["rotating_light" if sev == "critical" else "warning"]}
        headers = {"Content-Type": "application/json"}
        if c.get("token"):
            headers["Authorization"] = f"Bearer {c['token']}"
        self._post(server, json.dumps(msg).encode(), headers)

    def _pushover(self, c, title, body, sev):
        if not (c["user"] and c["token"]):
            raise RuntimeError("user key and application token are both needed")
        data = urllib.parse.urlencode({"token": c["token"], "user": c["user"], "title": title[:250], "message": body[:1024],
                                       "priority": 1 if sev == "critical" else 0}).encode()
        self._post("https://api.pushover.net/1/messages.json", data, {"Content-Type": "application/x-www-form-urlencoded"})

    def _email(self, c, title, body, sev):
        if not (c["host"] and c["to"]):
            raise RuntimeError("SMTP server and recipient are needed")
        m = EmailMessage()
        m["Subject"], m["From"], m["To"] = title, c["user"] or c["to"], c["to"]
        m.set_content(body + "\n\n-- NetSentry on your PC")
        ctx = ssl.create_default_context()
        if c["security"] == "ssl":
            s = smtplib.SMTP_SSL(c["host"], c["port"] or 465, timeout=20, context=ctx)
        else:
            s = smtplib.SMTP(c["host"], c["port"] or 587, timeout=20)
            if c["security"] == "starttls":
                s.starttls(context=ctx)
        try:
            if c["user"]:
                s.login(c["user"], c["password"])
            s.send_message(m)
        finally:
            s.quit()

    # ---------------------------------------------------------------- diagnostics
    def diag(self):
        c = self.cfg()
        if not c["enabled"]:
            return "info", "Off (Settings → Phone & email alerts)"
        chans = [n for n in ("ntfy", "pushover", "email") if c[n]["on"]]
        if not chans:
            return "warn", "Turned on, but no channel is selected"
        res = self.last.get("results") or {}
        bad = {k: v for k, v in res.items() if v != "ok"}
        if bad:
            return "warn", "Last send failed - " + "; ".join(f"{k} {v}" for k, v in bad.items())
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.last["ts"])) if self.last.get("ts") else "never"
        return "ok", f"Channels: {', '.join(chans)} · last sent {when}"
