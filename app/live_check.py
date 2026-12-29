"""Safe live web/IP checks for Patch Pulse v2 (Linux-only CLI).

Defensive, non-intrusive checks for targets you own or are authorised
to test: DNS resolution, HTTP response + security headers, TLS
certificate expiry, robots.txt / security.txt presence, and (only with
``--ports``) TCP connect checks to a small list of common ports.

No exploitation, no brute force, no payloads, no crawling: a handful of
ordinary GET requests and, optionally, bare TCP connects with a short
timeout. The CLI requires ``--i-own-this`` before running any of this.

SSRF protection (v2.1 hardening): private / loopback / link-local /
reserved / multicast and cloud-metadata destinations are blocked by
default, whether given directly, returned by DNS, or reached via an
HTTP redirect. Checking your own LAN/localhost requires the explicit
``--allow-private`` opt-in. (DNS-rebinding TOCTOU cannot be fully
eliminated with urllib; resolution is checked immediately before use.)
"""
from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

USER_AGENT = "PatchPulse/2.1 (+safe authorised check)"
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                3306, 3389, 5432, 6379, 8080, 8443, 27017]
# Open ports that deserve more than an "info" note.
RISKY_PORTS = {
    21: ("medium", "FTP is often plaintext; prefer SFTP/FTPS and restrict access."),
    23: ("high", "Telnet is plaintext and legacy; disable it, use SSH."),
    445: ("high", "SMB exposed; restrict to trusted networks only."),
    3306: ("high", "MySQL exposed; bind to localhost/private network only."),
    3389: ("high", "RDP exposed; put behind VPN/bastion, never public."),
    5432: ("high", "PostgreSQL exposed; bind to localhost/private network only."),
    6379: ("high", "Redis exposed; require auth and bind to private network only."),
    27017: ("high", "MongoDB exposed; require auth and bind to private network only."),
}
SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "HSTS",
        "Add Strict-Transport-Security (e.g. max-age=31536000; includeSubDomains)."),
    "content-security-policy": ("medium", "Content-Security-Policy",
        "Add a Content-Security-Policy to limit XSS/data injection."),
    "x-content-type-options": ("low", "X-Content-Type-Options",
        "Add 'X-Content-Type-Options: nosniff'."),
    "referrer-policy": ("low", "Referrer-Policy",
        "Add a Referrer-Policy (e.g. strict-origin-when-cross-origin)."),
    "permissions-policy": ("low", "Permissions-Policy",
        "Add a Permissions-Policy to disable unused browser features."),
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    check_id: str
    severity: str  # critical|high|medium|low|info
    status: str    # fail|warn|pass|info
    title: str
    detail: str = ""
    recommendation: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Target:
    raw: str
    scheme: str
    host: str
    port: int
    url: str
    is_ip: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CheckResult:
    target: Target
    dns: dict = field(default_factory=dict)
    http: dict = field(default_factory=dict)
    tls: dict = field(default_factory=dict)
    ports: list = field(default_factory=list)
    files: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        ordered = sorted(self.findings,
                           key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        summary = {sev: sum(1 for f in ordered if f.severity == sev)
                   for sev in SEVERITY_ORDER}
        return {
            "target": self.target.to_dict(),
            "dns": self.dns, "http": self.http, "tls": self.tls,
            "ports": self.ports, "files": self.files,
            "findings": [f.to_dict() for f in ordered],
            "summary": summary,
        }


def parse_target(raw: str) -> Target:
    """Parse a URL, host, host:port, or IP into a Target. Raises ValueError."""
    text = (raw or "").strip()
    if not text or any(c.isspace() for c in text):
        raise ValueError(f"invalid target {raw!r}: expected a URL, host, or IP")
    if "://" not in text:
        # Bare IP / host: default https, except an explicit :80 means http.
        scheme = "http" if text.rsplit(":", 1)[-1] == "80" else "https"
        text = f"{scheme}://{text}"
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme {parsed.scheme!r}: use http or https")
    if not parsed.hostname:
        raise ValueError(f"invalid target {raw!r}: no host found")
    if parsed.username or parsed.password:
        raise ValueError("do not put credentials in the target URL")
    host = parsed.hostname.lower()
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError(f"invalid port in target {raw!r}") from exc
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    url = f"{parsed.scheme}://{host}"
    if parsed.port:
        url += f":{parsed.port}"
    url += parsed.path or "/"
    return Target(raw=raw, scheme=parsed.scheme, host=host, port=port,
                  url=url, is_ip=is_ip)



# --- SSRF protection ---------------------------------------------------------

METADATA_IPS = frozenset({"169.254.169.254", "169.254.170.2",
                          "100.100.100.200", "fd00:ec2::254"})
METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata"})


class SsrfBlockedError(ValueError):
    """Target resolves to a blocked (private/metadata) destination."""


def classify_ip(ip: str) -> str | None:
    """Return why an IP is blocked, or None if it is a public address."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return f"unparseable IP address {ip!r}"
    if str(addr) in METADATA_IPS or ip in METADATA_IPS:
        return "cloud metadata address"
    # IPv4-mapped / 6to4 / Teredo embeddings of private IPv4.
    embedded = getattr(addr, "ipv4_mapped", None) or getattr(addr, "sixtofour", None)
    if embedded is not None:
        reason = classify_ip(str(embedded))
        if reason:
            return f"embedded IPv4 {embedded}: {reason}"
    if addr.is_loopback:
        return "loopback address"
    if addr.is_link_local:
        return "link-local address"
    if addr.is_multicast:
        return "multicast address"
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_reserved:
        return "reserved address"
    if addr.is_private or not addr.is_global:
        return "private/non-global address"
    return None


def assert_public_target(host: str, addresses, *,
                         allow_private: bool = False) -> None:
    """Raise SsrfBlockedError for private/metadata destinations."""
    if allow_private:
        return
    if host.lower() in METADATA_HOSTS or host.lower() == "localhost" \
            or host.lower().endswith(".local"):
        raise SsrfBlockedError(
            f"SSRF protection: host {host!r} is local/metadata and blocked. "
            "Fix: use --allow-private only for your own authorised "
            "LAN/localhost target.")
    for ip in addresses or []:
        reason = classify_ip(ip)
        if reason:
            raise SsrfBlockedError(
                f"SSRF protection: {host} resolves to {ip} ({reason}); "
                "blocked before any request. Fix: use --allow-private "
                "only for your own authorised LAN/localhost target.")


# --- default network primitives (injectable for tests) ----------------------

def _resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


class _SsrfRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects to private/metadata hosts (SSRF via redirect)."""

    def __init__(self, allow_private: bool = False):
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = (urlparse(newurl).hostname or "").lower()
        if not self.allow_private:
            addresses = [host] if _is_ip(host) else _resolve(host)
            assert_public_target(host, addresses)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _http_get(url: str, timeout: float, allow_private: bool = False) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT},
                                 method="GET")
    opener = urllib.request.build_opener(_SsrfRedirectHandler(allow_private))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(65536)
            return {"status": resp.status, "final_url": resp.geturl(),
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body_preview": body[:512].decode("utf-8", "replace")}
    except urllib.error.HTTPError as exc:  # 4xx/5xx still proves reachability
        return {"status": exc.code, "final_url": exc.geturl(),
                "headers": {k.lower(): v for k, v in (exc.headers or {}).items()},
                "body_preview": ""}
    except Exception as exc:  # URLError, timeout, TLS error, ...
        return {"status": None, "error": f"{type(exc).__name__}: {exc}",
                "headers": {}, "body_preview": ""}


def _tls_info(host: str, port: int, timeout: float) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert() or {}
            return {"protocol": tls.version(), "cipher": tls.cipher()[0],
                    "not_after": cert.get("notAfter"),
                    "not_before": cert.get("notBefore"),
                    "issuer": _name(cert.get("issuer")),
                    "subject": _name(cert.get("subject"))}


def _name(rdns) -> str:
    try:
        return ", ".join(f"{k}={v}" for part in (rdns or ()) for k, v in part)
    except Exception:
        return ""


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False



def _call_http_get(http_get, url, timeout, allow_private):
    if http_get is _http_get:
        return http_get(url, timeout, allow_private=allow_private)
    return http_get(url, timeout)


# --- checks -----------------------------------------------------------------

def _check_headers(result: CheckResult, headers: dict) -> None:
    add = result.findings.append
    for header, (severity, label, fix) in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and result.target.scheme != "https":
            continue
        if header in headers:
            add(Finding(f"header-{header}", "info", "pass",
                        f"{label} present", headers[header][:120]))
        else:
            add(Finding(f"header-{header}", severity, "fail",
                        f"Missing {label} header", "", fix))
    # Clickjacking: X-Frame-Options or CSP frame-ancestors.
    csp = headers.get("content-security-policy", "")
    if "x-frame-options" in headers or "frame-ancestors" in csp:
        add(Finding("header-clickjacking", "info", "pass",
                    "Clickjacking protection present",
                    headers.get("x-frame-options", "CSP frame-ancestors")))
    else:
        add(Finding("header-clickjacking", "medium", "fail",
                    "Missing clickjacking protection",
                    "No X-Frame-Options and no CSP frame-ancestors.",
                    "Add 'X-Frame-Options: DENY' (or SAMEORIGIN) or CSP frame-ancestors."))
    if "x-content-type-options" in headers and \
            headers["x-content-type-options"].strip().lower() != "nosniff":
        add(Finding("header-xcto-value", "low", "warn",
                    "X-Content-Type-Options is not 'nosniff'",
                    headers["x-content-type-options"],
                    "Set 'X-Content-Type-Options: nosniff'."))
    for leak in ("server", "x-powered-by"):
        if leak in headers:
            add(Finding(f"header-{leak}-disclosure", "low", "warn",
                        f"Version disclosure via {leak} header",
                        headers[leak][:120],
                        f"Remove or genericise the {leak} header."))
    cookie = headers.get("set-cookie", "")
    if cookie:
        low = cookie.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite")
                   if flag not in low]
        if missing:
            add(Finding("cookie-flags", "medium", "fail",
                        "Cookie missing security flags",
                        "Missing: " + ", ".join(missing),
                        "Set Secure, HttpOnly and SameSite on cookies."))
        else:
            add(Finding("cookie-flags", "info", "pass",
                        "Cookie security flags present"))


def _check_tls(result: CheckResult, tls_get, timeout: float, now=None) -> None:
    if result.target.scheme != "https":
        result.tls = {"checked": False, "reason": "target is http"}
        result.findings.append(Finding(
            "tls-http", "medium", "fail", "Site served over plain HTTP",
            "Traffic is not encrypted.",
            "Serve over HTTPS and redirect HTTP to HTTPS."))
        return
    try:
        info = tls_get(result.target.host, result.target.port, timeout)
    except Exception as exc:
        result.tls = {"checked": True, "error": f"{type(exc).__name__}: {exc}"}
        result.findings.append(Finding(
            "tls-error", "high", "fail", "TLS handshake/certificate problem",
            str(exc), "Fix the certificate chain/hostname and TLS config."))
        return
    result.tls = {"checked": True, **info}
    protocol = (info.get("protocol") or "")
    if protocol in ("SSLv3", "TLSv1", "TLSv1.1"):
        result.findings.append(Finding(
            "tls-old-protocol", "high", "fail",
            f"Outdated TLS protocol negotiated: {protocol}", "",
            "Disable TLS < 1.2; prefer TLS 1.2+."))
    not_after = info.get("not_after")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z") \
                .replace(tzinfo=timezone.utc)
            days = (expiry - (now or datetime.now(timezone.utc))).days
            result.tls["days_remaining"] = days
            result.tls["expires"] = expiry.date().isoformat()
            if days < 0:
                sev, status, title = "critical", "fail", "TLS certificate expired"
            elif days <= 14:
                sev, status, title = "high", "fail", "TLS certificate expires soon"
            elif days <= 30:
                sev, status, title = "medium", "warn", "TLS certificate expiring"
            else:
                sev, status, title = "info", "pass", "TLS certificate valid"
            result.findings.append(Finding(
                "tls-expiry", sev, status, title,
                f"Expires {expiry.date().isoformat()} ({days} days remaining)",
                "Renew the certificate before expiry (automate it)." if days <= 30 else ""))
        except ValueError:
            result.findings.append(Finding(
                "tls-expiry", "low", "warn",
                "Could not parse certificate expiry", str(not_after)))


def check_target(raw: str, *, ports: bool = False, timeout: float = 5.0,
                 allow_private: bool = False,
                 resolve=_resolve, http_get=_http_get, tls_get=_tls_info,
                 port_open=_port_open, now=None) -> CheckResult:
    """Run safe live checks. Network primitives are injectable for tests."""
    if not (0.1 <= timeout <= 30):
        raise ValueError("timeout must be between 0.1 and 30 seconds")
    target = parse_target(raw)
    result = CheckResult(target=target)
    add = result.findings.append

    # DNS + SSRF gate: resolve first, block private/metadata before
    # any HTTP/TLS/port request is sent.
    if target.is_ip:
        assert_public_target(target.host, [target.host],
                             allow_private=allow_private)
        result.dns = {"host": target.host, "addresses": [target.host],
                      "note": "IP target, no DNS lookup"}
    else:
        try:
            addresses = resolve(target.host)
        except Exception as exc:
            result.dns = {"host": target.host, "addresses": [],
                          "error": f"{type(exc).__name__}: {exc}"}
            add(Finding("dns-resolves", "high", "fail", "DNS lookup failed",
                        str(exc), "Check the hostname and DNS records."))
            addresses = None
        if addresses is not None:
            assert_public_target(target.host, addresses,
                                 allow_private=allow_private)
            result.dns = {"host": target.host, "addresses": addresses}
            if addresses:
                add(Finding("dns-resolves", "info", "pass", "DNS resolves",
                            ", ".join(addresses)))
            else:
                add(Finding("dns-resolves", "high", "fail",
                            "DNS returned no addresses", target.host))

    # HTTP + headers
    http = _call_http_get(http_get, target.url, timeout, allow_private)
    final_host = (urlparse(http.get("final_url") or "").hostname or "").lower()
    if final_host and final_host != target.host and not allow_private:
        final_addrs = [final_host] if _is_ip(final_host) else None
        if final_addrs is None:
            try:
                final_addrs = resolve(final_host)
            except Exception:
                final_addrs = []
        try:
            assert_public_target(final_host, final_addrs)
        except SsrfBlockedError as exc:
            add(Finding("ssrf-redirect", "critical", "fail",
                        "Redirect to blocked private/metadata destination",
                        str(exc),
                        "Do not follow redirects to internal addresses."))
    result.http = {k: v for k, v in http.items() if k != "body_preview"}
    if http.get("status") is None:
        add(Finding("http-reachable", "high", "fail", "HTTP request failed",
                    http.get("error", ""), "Check the service is up and reachable."))
    else:
        add(Finding("http-reachable", "info", "pass",
                    f"HTTP {http['status']}", http.get("final_url", target.url)))
        if http["status"] >= 500:
            add(Finding("http-5xx", "medium", "warn",
                        f"Server error HTTP {http['status']}", "",
                        "Investigate the server error."))
        final = http.get("final_url") or ""
        if target.scheme == "http" and final.startswith("https://"):
            add(Finding("http-redirect-https", "info", "pass",
                        "HTTP redirects to HTTPS", final))
        _check_headers(result, http.get("headers") or {})

    # TLS
    _check_tls(result, tls_get, timeout, now=now)

    # robots.txt / security.txt (single GET each, no crawling)
    base = f"{target.scheme}://{target.host}"
    if target.port not in (80, 443):
        base += f":{target.port}"
    for name, paths in (("robots.txt", ["/robots.txt"]),
                        ("security.txt", ["/.well-known/security.txt",
                                          "/security.txt"])):
        found = None
        for path in paths:
            resp = _call_http_get(http_get, base + path, timeout, allow_private)
            if resp.get("status") == 200:
                found = path
                break
        result.files[name] = {"present": bool(found), "path": found}
        if found:
            add(Finding(f"file-{name}", "info", "pass", f"{name} present", found))
        elif name == "security.txt":
            add(Finding("file-security.txt", "low", "warn",
                        "No security.txt found", "",
                        "Publish /.well-known/security.txt with a contact "
                        "for vulnerability reports."))
        else:
            add(Finding("file-robots.txt", "info", "info",
                        "No robots.txt found", "",
                        "Optional; add one to guide crawlers."))

    # Optional common-port connect check
    if ports:
        for port in COMMON_PORTS:
            is_open = bool(port_open(target.host, port, min(timeout, 3.0)))
            result.ports.append({"port": port, "open": is_open})
            if not is_open:
                continue
            if port in RISKY_PORTS:
                severity, fix = RISKY_PORTS[port]
                add(Finding(f"port-{port}", severity, "fail",
                            f"Risky port {port} open", "", fix))
            else:
                add(Finding(f"port-{port}", "info", "info",
                            f"Port {port} open"))
    return result


def exit_code_for(result: CheckResult) -> int:
    """2 if any medium/high/critical finding (CI-friendly), else 0."""
    return 2 if any(f.severity in ("critical", "high", "medium")
                    and f.status in ("fail", "warn")
                    for f in result.findings) else 0


# --- rendering ---------------------------------------------------------------

def render_check_table(result: CheckResult) -> str:
    data = result.to_dict()
    t = data["target"]
    lines = [f"Target: {t['url']}  (host {t['host']}, port {t['port']})",
             f"DNS: {', '.join(data['dns'].get('addresses') or []) or 'none'}",
             f"HTTP: {data['http'].get('status') or data['http'].get('error', 'n/a')}"
             f"  {data['http'].get('final_url', '')}"]
    if data["tls"].get("checked"):
        lines.append(f"TLS: {data['tls'].get('protocol', data['tls'].get('error', 'n/a'))}"
                     f"  expires {data['tls'].get('expires', 'n/a')}"
                     f" ({data['tls'].get('days_remaining', '?')} days)")
    if data["ports"]:
        open_ports = [str(p["port"]) for p in data["ports"] if p["open"]]
        lines.append(f"Open ports: {', '.join(open_ports) or 'none of the common list'}")
    lines.append("")
    for f in data["findings"]:
        mark = {"fail": "✗", "warn": "!", "pass": "✓", "info": "·"}[f["status"]]
        lines.append(f"{mark} [{f['severity']}] {f['title']}"
                     + (f" — {f['detail']}" if f["detail"] else ""))
        if f["recommendation"] and f["status"] in ("fail", "warn"):
            lines.append(f"    Fix: {f['recommendation']}")
    s = data["summary"]
    lines.append(f"\nSummary: critical {s['critical']}, high {s['high']}, "
                 f"medium {s['medium']}, low {s['low']}, info {s['info']}")
    return "\n".join(lines) + "\n"


def render_check_markdown(result: CheckResult) -> str:
    data = result.to_dict()
    lines = [f"# Patch Pulse live check: {data['target']['url']}", "",
             f"- DNS: {', '.join(data['dns'].get('addresses') or []) or 'none'}",
             f"- HTTP: {data['http'].get('status') or data['http'].get('error', 'n/a')}",
             f"- TLS expires: {data['tls'].get('expires', 'n/a')} "
             f"({data['tls'].get('days_remaining', '?')} days)", ""]
    if data["ports"]:
        open_ports = [str(p["port"]) for p in data["ports"] if p["open"]]
        lines.append(f"- Open ports: {', '.join(open_ports) or 'none'}")
        lines.append("")
    lines += ["| Severity | Status | Finding | Detail | Fix |",
              "|---|---|---|---|---|"]
    for f in data["findings"]:
        clean = lambda s: str(s).replace("|", "\\|")  # noqa: E731
        lines.append(f"| {f['severity']} | {f['status']} | {clean(f['title'])} "
                     f"| {clean(f['detail'])} | {clean(f['recommendation'])} |")
    return "\n".join(lines) + "\n"


def render_check_json(result: CheckResult) -> str:
    return json.dumps(result.to_dict(), indent=2) + "\n"
