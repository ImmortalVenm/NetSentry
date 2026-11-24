# PyInstaller spec - builds dist\NetSentry\ with two programs sharing one runtime:
#   NetSentry.exe     windowless: tray icon + dashboard (what the shortcuts start)
#   NetSentryCLI.exe  console: --unlock, --remove-rules, --update-geoip, ... and troubleshooting output
# Both ask for Administrator (needed for packet capture and the firewall).
# Build with build_exe.bat (Windows). One folder (not one-file) starts faster and trips antivirus less often.
import os
from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
block_cipher = None

hidden = (collect_submodules("scapy.layers") + collect_submodules("scapy.arch") + collect_submodules("waitress")
          + collect_submodules("pystray") + collect_submodules("plyer.platforms.win"))

a = Analysis(
    [os.path.join(SPECPATH, "netsentry_entry.py")],
    pathex=[ROOT],
    datas=[(os.path.join(ROOT, "netsentry", "static"), os.path.join("netsentry", "static")),
           (os.path.join(ROOT, "LICENSE"), ".")],
    hiddenimports=hidden,
    excludes=["tkinter", "matplotlib", "IPython", "numpy.tests", "pytest"],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
icon = os.path.join(SPECPATH, "netsentry.ico")

gui = EXE(pyz, a.scripts, [], exclude_binaries=True, name="NetSentry", console=False, icon=icon,
          uac_admin=True, version=os.path.join(SPECPATH, "version_info.txt"))
cli = EXE(pyz, a.scripts, [], exclude_binaries=True, name="NetSentryCLI", console=True, icon=icon,
          uac_admin=True, version=os.path.join(SPECPATH, "version_info.txt"))
coll = COLLECT(gui, cli, a.binaries, a.zipfiles, a.datas, strip=False, upx=False, name="NetSentry")
