"""Shared helpers: platform checks, safe subprocess, data directory, logging."""
from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import platform
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = platform.system() == "Windows"
log = logging.getLogger("netsentry")


def data_dir() -> Path:
    """Where NetSentry keeps its database, GeoIP files and exports."""
    if IS_WINDOWS and os.environ.get("LOCALAPPDATA"):
        base = Path(os.environ["LOCALAPPDATA"]) / "NetSentry"
    else:
        base = Path.home() / ".netsentry"
    override = os.environ.get("NETSENTRY_DATA")
    if override:
        base = Path(override)
    base.mkdir(parents=True, exist_ok=True)
    return base


def is_admin() -> bool:
    try:
        if IS_WINDOWS:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def run(cmd, timeout=15) -> str:
    """Run a command (list form, never shell=True) and return stdout text."""
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout, **kwargs)
        raw = out.stdout or b""
        for enc in ("utf-8", "cp437", "latin-1"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")
    except Exception as e:  # missing tool, timeout ...
        log.debug("command failed %s: %s", cmd, e)
        return ""


def run_rc(cmd, timeout=15):
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout, **kwargs)
        txt = (out.stdout or b"").decode("utf-8", "replace") + (out.stderr or b"").decode("utf-8", "replace")
        return out.returncode, txt
    except Exception as e:
        return -1, str(e)


def sha256_file(path: str, limit_mb: int = 256) -> str | None:
    try:
        p = Path(path)
        if not p.is_file() or p.stat().st_size > limit_mb * 1024 * 1024:
            return None
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def file_sha256_text(path: str) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except Exception:
        return None


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} PB"


FROZEN = bool(getattr(sys, "frozen", False))   # running as the installed NetSentry.exe (PyInstaller)


def launch_command(*args) -> list[str]:
    """Command that starts NetSentry windowless (used by Start-with-Windows)."""
    if FROZEN:
        exe = Path(sys.executable).with_name("NetSentry.exe")
        return [str(exe if exe.exists() else sys.executable), *(args or ("--tray", "--no-browser"))]
    root = Path(__file__).resolve().parent.parent
    pyw = Path(sys.executable).with_name("pythonw.exe")
    return [str(pyw if pyw.exists() else sys.executable), str(root / "netsentry_tray.pyw"), *args]


def cli_hint(args: str) -> str:
    """How to run a command-line option, for messages shown to the user."""
    return f"NetSentryCLI.exe {args}" if FROZEN else f".venv\\Scripts\\python -m netsentry {args}"


def setup_logging(verbose=False):
    """Console logging, or a rotating file in the data folder when there is no console (pythonw / tray)."""
    from logging.handlers import RotatingFileHandler
    fmt = "%(asctime)s %(levelname)s %(name)s: %(message)s"
    handlers = []
    if sys.stdout is not None and getattr(sys.stdout, "write", None):
        handlers.append(logging.StreamHandler(sys.stdout))
    handlers.append(RotatingFileHandler(data_dir() / "netsentry.log", maxBytes=2_000_000, backupCount=2, encoding="utf-8"))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, format=fmt, handlers=handlers)
    for noisy in ("werkzeug", "waitress"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
