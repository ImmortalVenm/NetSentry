"""Speed-test engine against a local fake server that mimics Cloudflare's limits (no internet needed)."""
import http.client, http.server, os, sys, threading, time, socketserver
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry import speedtest as S

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    refuse_all_downloads = False
    rate_limited = False
    down_requests = 0
    def log_message(self, *a): pass
    def _send(self, code, body=b""):
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/cdn-cgi/trace"):
            return self._send(200, b"ip=203.0.113.9\ncolo=LAX\nloc=US\n")
        n = int(self.path.split("bytes=")[1])
        if n > 0:
            type(self).down_requests += 1
        if self.rate_limited and n > 0:          # late-2026 Cloudflare: non-browser clients get 429 + Retry-After
            self.send_response(429); self.send_header("Retry-After", "3500"); self.send_header("Content-Length", "0"); self.end_headers(); return
        # Real Cloudflare behaviour: >= 100 MB -> 403 with a 1-byte body
        if n >= 100_000_000 or (self.refuse_all_downloads and n > 0):
            return self._send(403, b"x")
        self.send_response(200); self.send_header("Content-Length", str(n)); self.send_header("Server-Timing", "cfRequestDuration;dur=0.5"); self.end_headers()
        chunk = b"x" * 65536; sent = 0
        try:
            while sent < n:
                k = min(len(chunk), n - sent); self.wfile.write(chunk[:k]); sent += k
                time.sleep(0.0005)
        except Exception: pass
    def do_POST(self):
        n = int(self.headers["Content-Length"]); got = 0
        try:
            while got < n:
                b = self.rfile.read(min(65536, n - got))
                if not b: break
                got += len(b)
            self._send(200)
        except Exception: pass

class TS(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads = True

def _engine(port):
    S._conn = lambda: http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    class DB:
        def __init__(self): self.s = {}
        def x(self, *a): pass
        def get_setting(self, k, d=None): return self.s.get(k, d)
        def set_setting(self, k, v): self.s[k] = v
        def q(self, *a): return []
    class A:
        def add(self, *a, **k): pass
    st = S.SpeedTest.__new__(S.SpeedTest); st.db, st.alerts, st.enr = DB(), A(), None
    st.state = {"running": True, "phase": "", "live_mbps": 0, "progress": 0, "warnings": []}
    return st

def _server(refuse=False, limited=False):
    handler = type("H2", (H,), {"refuse_all_downloads": refuse, "rate_limited": limited, "down_requests": 0})
    srv = TS(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

def test_cloudflare_engine_measures_download_and_upload():
    srv = _server(); st = _engine(srv.server_address[1])
    r = st._cloudflare(streams=4, seconds=3.0)
    print(f"  down {r['down']} Mbps, up {r['up']} Mbps, ping {r['ping']} ms, bufferbloat {r['grade']}")
    assert r["down"] and r["down"] > 1, "download must be measured (regression: 100 MB request was refused)"
    assert r["up"] and r["up"] > 1 and r["grade"] and not st.state["warnings"]
    srv.shutdown()

def test_refused_download_is_reported_not_zero():
    srv = _server(refuse=True); st = _engine(srv.server_address[1])
    r = st._cloudflare(streams=2, seconds=2.0)
    assert r["down"] is None, "a refused download must be 'not measured', never 0"
    assert r["up"] and r["up"] > 1
    assert any("HTTP 403" in w for w in st.state["warnings"]), st.state["warnings"]
    print("  warning shown:", st.state["warnings"][0])
    srv.shutdown()

def test_rate_limit_stops_at_once_is_remembered_and_explained():
    srv = _server(limited=True); st = _engine(srv.server_address[1]); h = srv.RequestHandlerClass
    t0 = time.time()
    r = st._cloudflare(streams=4, seconds=6.0)
    assert r["down"] is None and r["up"] and r["up"] > 1
    assert h.down_requests <= 4, f"must not keep retrying a 429 ({h.down_requests} requests)"
    assert time.time() - t0 < 6.0 + 4.0, "download phase should end early when refused"
    until = st.db.get_setting(S.LIMIT_KEY)
    assert until and 3400 < until - time.time() < 3600
    assert "limiting downloads" in st.state["down_note"] and any("limiting" in w for w in st.state["warnings"])
    # next test: the download phase is skipped without touching the server
    h.down_requests = 0
    st.state = {"running": True, "phase": "", "live_mbps": 0, "progress": 0, "warnings": []}
    r2 = st._cloudflare(streams=2, seconds=1.5)
    assert r2["down"] is None and h.down_requests == 0 and "skipped" in st.state["warnings"][0]
    # with Ookla installed and accepted, NetSentry switches engines instead
    st.ookla_ready = lambda: True
    st._ookla = lambda: {"down": 480.0, "up": 40.0, "ping": 12, "jitter": 1, "server": "Ookla"}
    st._compare = lambda res: None
    st.state = {"running": True, "warnings": []}
    st._run("cloudflare")
    assert st.state["result"]["engine"] == "ookla" and st.state["result"]["down"] == 480.0
    assert "Used Ookla" in st.state["warnings"][0]
    srv.shutdown()

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("PASS", n)
