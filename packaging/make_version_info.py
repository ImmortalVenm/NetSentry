"""Writes version_info.txt (Windows file properties) from netsentry.__version__."""
import os, re, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(here))
from netsentry import __version__ as v
nums = tuple(int(x) for x in re.findall(r"\d+", v)[:3]) + (0,)
open(os.path.join(here, "version_info.txt"), "w", encoding="utf-8").write(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={nums}, prodvers={nums}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
    StringStruct('CompanyName', 'NetSentry (open source)'),
    StringStruct('FileDescription', 'NetSentry network monitor'),
    StringStruct('FileVersion', '{v}'),
    StringStruct('ProductName', 'NetSentry'),
    StringStruct('ProductVersion', '{v}'),
    StringStruct('LegalCopyright', 'MIT License')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])])
""")
iss = os.path.join(here, "installer.iss")
txt = open(iss, encoding="utf-8").read()
txt = re.sub(r'#define MyAppVersion "[^"]*"', f'#define MyAppVersion "{v}"', txt, count=1)
open(iss, "w", encoding="utf-8").write(txt)
print("version_info.txt and installer.iss default for", v)
