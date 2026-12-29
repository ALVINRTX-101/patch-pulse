import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.live_check import (check_target, exit_code_for, parse_target,
                            render_check_json, render_check_markdown,
                            render_check_table)
from app.main import main

NOW = datetime(2026, 12, 29, tzinfo=timezone.utc)
GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=()",
    "set-cookie": "sid=1; Secure; HttpOnly; SameSite=Lax",
}


def fake_http(headers=None, status=200, files=True):
    def get(url, timeout):
        if url.endswith(("robots.txt", "security.txt")):
            return {"status": 200 if files else 404, "final_url": url,
                    "headers": {}, "body_preview": ""}
        return {"status": status, "final_url": url,
                "headers": dict(headers or {}), "body_preview": ""}
    return get


def fake_tls(days="Jan 01 00:00:00 2028 GMT", protocol="TLSv1.3"):
    return lambda host, port, timeout: {
        "protocol": protocol, "cipher": "TLS_AES_256_GCM_SHA384",
        "not_after": days, "issuer": "CN=Test CA", "subject": "CN=example.com"}


def run(target="https://example.com", **kw):
    kw.setdefault("resolve", lambda host: ["93.184.216.34"])
    kw.setdefault("http_get", fake_http(GOOD_HEADERS))
    kw.setdefault("tls_get", fake_tls())
    kw.setdefault("now", NOW)
    return check_target(target, **kw)


def test_parse_target_variants():
    assert parse_target("example.com").url == "https://example.com/"
    assert parse_target("example.com:80").scheme == "http"
    ip = parse_target("192.168.1.10:8080")
    assert ip.is_ip and ip.port == 8080 and ip.scheme == "https"
    assert parse_target("http://127.0.0.1:8000/x").port == 8000
    for bad in ["", "ftp://example.com", "https://user:pass@example.com",
                "exa mple.com"]:
        with pytest.raises(ValueError):
            parse_target(bad)


def test_good_site_passes_exit_0():
    result = run()
    assert exit_code_for(result) == 0
    ids = {f.check_id: f for f in result.findings}
    assert ids["dns-resolves"].status == "pass"
    assert ids["tls-expiry"].status == "pass"
    assert result.tls["days_remaining"] > 30
    assert result.files["security.txt"]["present"] is True
    data = json.loads(render_check_json(result))
    assert data["summary"]["medium"] == 0
    assert "Target:" in render_check_table(result)
    assert render_check_markdown(result).startswith("# Patch Pulse live check")


def test_missing_headers_and_cookie_flags_flagged():
    result = run(http_get=fake_http({"server": "Apache/2.4",
                                     "set-cookie": "sid=1"}))
    assert exit_code_for(result) == 2
    titles = " ".join(f.title for f in result.findings if f.status == "fail")
    for expected in ["HSTS", "Content-Security-Policy", "clickjacking",
                     "Cookie missing"]:
        assert expected in titles
    assert any(f.check_id == "header-server-disclosure"
               for f in result.findings)


def test_http_and_expiring_tls_and_dns_failure():
    http_result = run("http://example.com")
    assert any(f.check_id == "tls-http" and f.severity == "medium"
               for f in http_result.findings)

    soon = run(tls_get=fake_tls("Jan 05 00:00:00 2027 GMT"))
    expiry = [f for f in soon.findings if f.check_id == "tls-expiry"][0]
    assert expiry.severity == "high" and soon.tls["days_remaining"] == 7

    def boom(host):
        raise OSError("no such host")
    dns_result = run(resolve=boom)
    assert any(f.check_id == "dns-resolves" and f.status == "fail"
               for f in dns_result.findings)
    assert exit_code_for(dns_result) == 2


def test_ports_only_when_requested_and_risky_flagged():
    calls = []
    result = run(ports=False, port_open=lambda h, p, t: calls.append(p) or True)
    assert calls == [] and result.ports == []

    open_ports = {22, 23, 443, 3306}
    result = run(ports=True,
                 port_open=lambda h, p, t: p in open_ports)
    assert [p["port"] for p in result.ports if p["open"]] == [22, 23, 443, 3306]
    risky = {f.check_id: f.severity for f in result.findings
             if f.check_id.startswith("port-")}
    assert risky["port-23"] == "high" and risky["port-3306"] == "high"
    assert risky["port-22"] == "info"
    assert exit_code_for(result) == 2


def test_timeout_validation():
    with pytest.raises(ValueError):
        run(timeout=99)


def test_cli_requires_authorisation(capsys):
    assert main(["check", "example.com"]) == 1
    assert "--i-own-this" in capsys.readouterr().err


def test_cli_check_localhost_real_http(capsys):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        # SSRF protection: localhost needs explicit --allow-private.
        assert main(["check", f"http://127.0.0.1:{port}", "--i-own-this",
                     "--format", "json", "--timeout", "2"]) == 1
        code = main(["check", f"http://127.0.0.1:{port}", "--i-own-this",
                     "--allow-private", "--format", "json", "--timeout", "2"])
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["target"]["host"] == "127.0.0.1"
        assert data["http"]["status"] == 200
        assert data["dns"]["addresses"] == ["127.0.0.1"]
        # Plain HTTP + missing headers = medium findings = exit 2.
        assert code == 2
    finally:
        server.shutdown()
        thread.join(timeout=5)
