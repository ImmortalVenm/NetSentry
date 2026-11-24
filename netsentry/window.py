"""Open the dashboard in its own app window (like GlassWire) instead of a browser tab.

Uses Microsoft Edge's "app mode" (--app=URL), which is built into Windows 10/11: a plain window with
NetSentry's title and icon, no address bar or tabs. It gets its own profile folder inside NetSentry's
data folder, so it never mixes with your normal browser (history, extensions, sign-ins).
Falls back to Chrome's app mode, then to the default browser. Choose "browser" in Settings to always
use a normal tab."""
from __future__ import annotations

import logging
import os
import subprocess
import threading
import webbrowser
from pathlib import Path

from .util import IS_WINDOWS, data_dir

log = logging.getLogger("netsentry.window")
_proc: subprocess.Popen | None = None
_lock = threading.Lock()


def find_app_browser() -> str | None:
    if not IS_WINDOWS:
        return None
    roots = [os.environ.get(v) for v in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    rels = [r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"]
    for rel in rels:                       # Edge first: present on every Windows 10/11 PC
        for root in filter(None, roots):
            p = Path(root) / rel
            if p.is_file():
                return str(p)
    return None


def _focus_existing() -> bool:
    """Bring our app window to the front if it's still open (windows owned by the process we started)."""
    if _proc is None or _proc.poll() is not None or not IS_WINDOWS:
        return False
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        found = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def cb(hwnd, _):
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value == _proc.pid and user32.IsWindowVisible(hwnd) and user32.GetWindowTextLengthW(hwnd) > 0:
                found.append(hwnd)
            return True
        user32.EnumWindows(cb, 0)
        if not found:
            return False
        hwnd = found[0]
        user32.ShowWindow(hwnd, 9)          # SW_RESTORE (un-minimise)
        user32.SetForegroundWindow(hwnd)
        return True
    except Exception as e:
        log.debug("focus failed: %s", e)
        return False


def open_ui(url: str, mode: str = "window"):
    """mode: 'window' (own app window, default) or 'browser' (a tab in the default browser)."""
    global _proc
    with _lock:
        if mode == "window":
            if _focus_existing():
                return "focused"
            exe = find_app_browser()
            if exe:
                profile = data_dir() / "window"
                profile.mkdir(parents=True, exist_ok=True)
                try:
                    _proc = subprocess.Popen(
                        [exe, f"--app={url}", f"--user-data-dir={profile}", "--window-size=1440,900",
                         "--no-first-run", "--no-default-browser-check", "--disable-features=Translate,msEdgeSidebarV2"],
                        creationflags=0x08000000 if IS_WINDOWS else 0)   # CREATE_NO_WINDOW (no console flash)
                    return "window"
                except OSError as e:
                    log.warning("could not open app window (%s); using the browser", e)
        webbrowser.open(url)
        return "browser"
