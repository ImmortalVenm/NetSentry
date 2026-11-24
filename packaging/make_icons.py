"""Draws NetSentry's icons (the same artwork as the tray icon) so no binary image files need to live in git:
   netsentry/static/icon.png  - window / browser-tab icon
   packaging/netsentry.ico    - NetSentry.exe and installer icon
Run automatically by build_exe.bat and the GitHub build workflow."""
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(here)
sys.path.insert(0, root)
from PIL import Image  # noqa: E402
from netsentry.tray import _icon_image  # noqa: E402

img = _icon_image().resize((256, 256), Image.LANCZOS)
img.save(os.path.join(root, "netsentry", "static", "icon.png"))
img.save(os.path.join(here, "netsentry.ico"), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("icons written")
