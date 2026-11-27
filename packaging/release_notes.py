"""Prints the CHANGELOG.md section for one version (used as the GitHub Release description)."""
import re
import sys

version = sys.argv[1].lstrip("v")
text = open("CHANGELOG.md", encoding="utf-8").read()
m = re.search(rf"^## {re.escape(version)}\s*\n(.*?)(?=^## |\Z)", text, re.S | re.M)
body = m.group(1).strip() if m else "See CHANGELOG.md."
print(f"""{body}

### Install
1. Download **NetSentry-Setup-{version}.exe** below and run it. Updating keeps your settings.
2. Windows may say "Windows protected your PC" (the installer isn't code-signed): click **More info → Run anyway**.
3. NetSentry needs the free [Npcap](https://npcap.com/#download) driver for packet capture; the installer reminds you if it's missing.

**NetSentry-portable-{version}.zip** is the same program without installing: unzip it and run NetSentry.exe.""")
