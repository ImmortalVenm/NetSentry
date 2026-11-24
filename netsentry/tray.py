"""System-tray icon + "Start with Windows" (GlassWire-style background monitoring).

The tray shows live speed in its tooltip and offers: open dashboard, run a
speed test, pause capture, lockdown, start with Windows, quit. Requires the
optional packages pystray + Pillow; without them NetSentry runs as before.

Start-with-Windows uses a Task Scheduler task (runs elevated at logon, no UAC
prompt each time, no 72-hour time limit, also on battery).
"""
from __future__ import annotations

import getpass
import logging
import os
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from .util import FROZEN, IS_WINDOWS, human_bytes, launch_command, run_rc

log = logging.getLogger("netsentry.tray")
TASK = "NetSentry"
ROOT = Path(__file__).resolve().parent.parent


def startup_enabled() -> bool:
    if not IS_WINDOWS:
        return False
    rc, _ = run_rc(["schtasks", "/Query", "/TN", TASK])
    return rc == 0


def set_startup(on: bool) -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "Start-with-Windows is only available on Windows."
    if not on:
        rc, txt = run_rc(["schtasks", "/Delete", "/TN", TASK, "/F"])
        return rc == 0, "NetSentry will no longer start with Windows." if rc == 0 else txt
    cmd = launch_command()
    exe, cmd_args = cmd[0], " ".join(f'"{a}"' for a in cmd[1:])
    workdir = str(Path(exe).parent if FROZEN else ROOT)
    user = os.environ.get("USERDOMAIN", "") + "\\" + getpass.getuser()
    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>NetSentry network monitor (tray)</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{_x(user)}</UserId><Delay>PT20S</Delay></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{_x(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>{_x(exe)}</Command><Arguments>{_x(cmd_args)}</Arguments>
    <WorkingDirectory>{_x(workdir)}</WorkingDirectory></Exec></Actions>
</Task>"""
    fd, path = tempfile.mkstemp(suffix=".xml")
    os.close(fd)
    try:
        Path(path).write_text(xml, encoding="utf-16")
        rc, txt = run_rc(["schtasks", "/Create", "/TN", TASK, "/XML", path, "/F"])
    finally:
        os.remove(path)
    return rc == 0, "NetSentry will start (in the tray) when you sign in." if rc == 0 else txt


def _x(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _icon_image(alert=False):
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    colors = [(247, 197, 49), (239, 143, 191), (59, 125, 221), (47, 179, 109)]
    for i, c in enumerate(colors):
        d.pieslice([4, 4, 60, 60], i * 90, (i + 1) * 90, fill=c)
    d.ellipse([20, 20, 44, 44], fill=(255, 255, 255, 255))
    if alert:
        d.ellipse([40, 2, 62, 24], fill=(229, 72, 77, 255))
    return img


def run_tray(url: str, ctx: dict, on_quit) -> bool:
    """Blocking. Returns False if pystray/Pillow are missing."""
    try:
        import pystray
    except Exception:
        log.info("pystray/Pillow not installed - no tray icon")
        return False
    mon, fw, speed, alerts = ctx["monitor"], ctx["firewall"], ctx["speedtest"], ctx["alerts"]

    def open_ui(icon=None, item=None):
        from .window import open_ui as _open
        _open(url, fw.db.get_setting("ui_mode", "window"))

    def open_browser(icon=None, item=None):
        webbrowser.open(url)

    def toggle_pause(icon, item):
        mon.pause(not mon.paused)

    def toggle_lockdown(icon, item):
        on = not (fw.db.get_setting("lockdown", {}) or {}).get("on")
        ok, msg = fw.lockdown(on)
        icon.notify(msg, "NetSentry")

    def toggle_startup(icon, item):
        ok, msg = set_startup(not startup_enabled())
        icon.notify(msg, "NetSentry")

    def speedtest(icon, item):
        if speed.start(fw.db.get_setting("speedtest_engine", "cloudflare")):
            icon.notify("Speed test started - results in the dashboard.", "NetSentry")

    def quit_(icon, item):
        icon.stop()
        on_quit()

    menu = pystray.Menu(
        pystray.MenuItem("Open NetSentry", open_ui, default=True),
        pystray.MenuItem("Open in web browser", open_browser),
        pystray.MenuItem("Run speed test", speedtest),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Pause capture", toggle_pause, checked=lambda i: mon.paused),
        pystray.MenuItem("Lockdown (trusted apps only)", toggle_lockdown,
                         checked=lambda i: bool((fw.db.get_setting("lockdown", {}) or {}).get("on"))),
        pystray.MenuItem("Start with Windows", toggle_startup, checked=lambda i: startup_enabled(), visible=IS_WINDOWS),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit NetSentry", quit_),
    )
    icon = pystray.Icon("NetSentry", _icon_image(), "NetSentry", menu)
    alerts.notifier = lambda title, msg: icon.notify(msg, title)

    def updater():
        had_alert = False
        while True:
            time.sleep(2)
            try:
                last = mon.timeline[-1] if mon.timeline else {"down": 0, "up": 0}
                unread = alerts.unread_count()
                lk = " · LOCKDOWN" if (fw.db.get_setting("lockdown", {}) or {}).get("on") else ""
                icon.title = f"NetSentry ↓{human_bytes(last['down'])}/s ↑{human_bytes(last['up'])}/s" + \
                             (f" · {unread} alerts" if unread else "") + lk
                if bool(unread) != had_alert:
                    had_alert = bool(unread)
                    icon.icon = _icon_image(had_alert)
            except Exception:
                pass

    threading.Thread(target=updater, daemon=True).start()
    icon.run()
    return True
