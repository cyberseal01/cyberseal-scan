import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from cyberseal_scan import checks
from cyberseal_scan.cli import main
from cyberseal_scan.scanner import grade_for, normalise, scan

GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=()",
}


def test_hsts():
    assert checks.check_hsts(GOOD, True).status == checks.PASS
    assert checks.check_hsts({}, True).status == checks.FAIL
    assert checks.check_hsts({"strict-transport-security": "max-age=300"}, True).status == checks.WARN
    assert checks.check_hsts(GOOD, False).status == checks.FAIL


def test_csp():
    assert checks.check_csp(GOOD).status == checks.PASS
    assert checks.check_csp({}).status == checks.FAIL
    weak = {"content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'"}
    f = checks.check_csp(weak)
    assert f.status == checks.WARN and "unsafe-eval" in f.message
    nonce = {"content-security-policy": "script-src 'nonce-abc' 'unsafe-inline'"}
    assert checks.check_csp(nonce).status == checks.PASS
    only_img = {"content-security-policy": "img-src 'self'"}
    assert checks.check_csp(only_img).status == checks.WARN


def test_frame_options_via_csp():
    assert checks.check_frame_options(GOOD).status == checks.PASS
    assert checks.check_frame_options({}).status == checks.FAIL
    assert checks.check_frame_options({"x-frame-options": "deny"}).status == checks.PASS


def test_cookies():
    ok = ["sid=1; Path=/; Secure; HttpOnly; SameSite=Lax"]
    assert checks.check_cookies(ok, True).status == checks.PASS
    bad = checks.check_cookies(["sid=1; Path=/"], True)
    assert bad.status == checks.WARN and "Secure" in bad.message
    assert checks.check_cookies([], True).status == checks.INFO


def test_info_leak():
    f = checks.check_info_leak({"server": "nginx/1.18.0", "x-powered-by": "PHP/8.1"})
    assert len(f) == 2


def test_grade_and_normalise():
    assert grade_for(100) == "A+" and grade_for(0) == "F" and grade_for(72) == "B"
    assert normalise("example.com") == "https://example.com"
    with pytest.raises(ValueError):
        normalise("ftp://example.com")


# ---------------------------------------------------------------- live local server

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(301)
            self.send_header("Location", "/")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Powered-By", "Express")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.end_headers()
        self.wfile.write(b"<html>ok</html>")

    def log_message(self, *a):
        pass


@pytest.fixture()
def server():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_scan_local(server):
    r = scan(server + "/redirect", timeout=3)
    assert r.final_url.endswith("/")
    assert len(r.redirect_chain) == 2
    names = {f.check: f.status for f in r.findings}
    assert names["X-Content-Type-Options"] == checks.PASS
    assert names["Content-Security-Policy"] == checks.FAIL
    assert names["X-Powered-By"] == checks.WARN
    assert r.grade in ("D", "F")


def test_cli_json(server, capsys):
    code = main([server, "--json", "--fail-under", "90"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1
    assert data["score"] < 90
    assert any(f["check"] == "Cookie flags" for f in data["findings"])


def test_cli_text(server, capsys):
    assert main([server, "--fix", "nginx"]) == 0
    out = capsys.readouterr().out
    assert "Grade:" in out and "add_header" in out and "thecyberseal.com" in out


def test_nextjs_fix_is_valid_js_string():
    fix = checks.check_csp({}).fix["nextjs"]
    assert fix.startswith('{ key: "Content-Security-Policy", value: "default-src \'self\'')
