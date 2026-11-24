"""Every help link in the UI must point at a section that exists in help.html."""
import os, re
ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "netsentry", "static")
read = lambda n: open(os.path.join(ROOT, n), encoding="utf-8").read()

def test_help_anchors_resolve():
    help_html, index, js = read("help.html"), read("index.html"), read("app.js")
    ids = set(re.findall(r'id="([^"]+)"', help_html))
    linked = set(re.findall(r'data-help="([^"$]+)"', index + help_html))
    tab_map = set(re.findall(r'"(h-[a-z]+)"', js.split("HELP_FOR_TAB = ")[1].split("};")[0]))
    alert_kinds = set(re.findall(r'(\w+): "', js.split("const MON_LABELS = ")[1].split("};")[0]))
    missing = sorted((linked | tab_map | {f"a-{k}" for k in alert_kinds}) - ids)
    assert not missing, f"help links without a target: {missing}"
    assert "help-checklist" in ids

def test_help_is_csp_safe():
    h = read("help.html")
    assert "<script" not in h.lower() and not re.search(r'\son\w+\s*=', h), "help.html must not contain scripts or inline handlers"
    for href in re.findall(r'href="(https?://[^"]+)"', h):
        assert re.search(r'href="%s"[^>]*rel="noopener"' % re.escape(href), h), href

if __name__ == "__main__":
    test_help_anchors_resolve(); test_help_is_csp_safe(); print("PASS")


def test_help_lists_every_suspicious_port():
    import sys
    sys.path.insert(0, os.path.dirname(ROOT.rstrip(os.sep).rsplit(os.sep, 1)[0]))
    from netsentry.detection import SUSPICIOUS_PORTS
    h = read("help.html")
    table = h.split('id="h-ports"')[1].split("</table>")[0]
    missing = [p for p in SUSPICIOUS_PORTS if not re.search(rf"\b{p}\b", table)]
    assert not missing, f"ports missing from help table: {missing}"
