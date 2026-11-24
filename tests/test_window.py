"""Dashboard opens in its own app window (Edge/Chrome --app), with browser fallback; /show is not callable cross-site."""
import os, sys, tempfile, types
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry import window as W


def test_app_window_then_focus_then_fallbacks():
    calls = {"popen": [], "web": []}
    W.webbrowser = types.SimpleNamespace(open=lambda u: calls["web"].append(u))
    class P:
        pid = 4321
        def poll(self): return None
    W.subprocess = types.SimpleNamespace(Popen=lambda args, **k: calls["popen"].append(args) or P())
    os.environ["NETSENTRY_DATA"] = tempfile.mkdtemp()
    W.find_app_browser = lambda: r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    W._proc = None
    W._focus_existing = lambda: False
    assert W.open_ui("http://127.0.0.1:8765/") == "window"
    args = calls["popen"][0]
    assert "--app=http://127.0.0.1:8765/" in args and any(a.startswith("--user-data-dir=") and a.endswith("window") for a in args)
    W._focus_existing = lambda: True                      # already open: bring it forward, don't open a second one
    assert W.open_ui("http://127.0.0.1:8765/") == "focused" and len(calls["popen"]) == 1
    W._focus_existing = lambda: False
    assert W.open_ui("http://127.0.0.1:8765/", "browser") == "browser" and calls["web"] == ["http://127.0.0.1:8765/"]
    W.find_app_browser = lambda: None                     # no Edge/Chrome: default browser
    assert W.open_ui("http://127.0.0.1:8765/") == "browser" and len(calls["web"]) == 2


def test_show_endpoint_requires_custom_header():
    from netsentry.server import create_app
    from netsentry.db import DB
    db = DB(os.path.join(tempfile.mkdtemp(), "t.db"))
    ns = types.SimpleNamespace
    ctx = {"monitor": ns(), "alerts": ns(), "firewall": ns(), "scanner": ns(), "resources": ns(), "db": db,
           "speedtest": ns(), "vt": ns()}
    app = create_app(ctx, 8765)
    opened = []
    W.open_ui = lambda url, mode="window": opened.append((url, mode)) or "window"
    c = app.test_client()
    h = {"Host": "127.0.0.1:8765"}
    assert c.post("/show", headers=h).status_code == 403                       # a plain cross-site form post
    assert c.post("/show", headers={**h, "X-NS-Show": "1", "Host": "evil.example"}).status_code == 403
    r = c.post("/show", headers={**h, "X-NS-Show": "1"})
    assert r.status_code == 200 and opened == [("http://127.0.0.1:8765/", "window")]
