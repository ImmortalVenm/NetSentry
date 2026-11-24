"""Windowless launcher used by "Start with Windows" (run with pythonw.exe)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.argv = [sys.argv[0], "--tray", "--no-browser"] + sys.argv[1:]

from netsentry.__main__ import main  # noqa: E402

main()
