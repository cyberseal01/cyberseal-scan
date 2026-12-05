"""Fetches a URL, follows redirects and runs every check."""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from . import checks
from .checks import Finding

USER_AGENT = "cyberseal-scan/0.1 (+https://www.thecyberseal.com)"
MAX_REDIRECTS = 8


@dataclass
class Response:
    url: str
    status: int
    headers: dict  # lower-cased name -> last value
    set_cookies: list = field(default_factory=list)
    chain: list = field(default_factory=list)  # [(status, url), ...]


@dataclass
class ScanResult:
    target: str
    final_url: str
    status: int
    score: int
    grade: str
    findings: list
    redirect_chain: list

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "status": self.status,
            "score": self.score,
            "grade": self.grade,
            "redirect_chain": [{"status": s, "url": u} for s, u in self.redirect_chain],
            "findings": [f.to_dict() for f in self.findings],
            "scanner": USER_AGENT,
        }


def normalise(target: str) -> str:
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"Not a valid http(s) URL: {target}")
    return target


def _request(url: str, timeout: float, verify: bool) -> tuple[int, list, str]:
    parts = urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    if parts.scheme == "https":
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"})
        resp = conn.getresponse()
        resp.read(65536)  # we only need headers; read a little so the socket closes cleanly
        return resp.status, resp.getheaders(), resp.getheader("Location", "")
    finally:
        conn.close()


def fetch(url: str, timeout: float = 10, verify: bool = True) -> Response:
    chain = []
    for _ in range(MAX_REDIRECTS + 1):
        status, raw_headers, location = _request(url, timeout, verify)
        chain.append((status, url))
        if status in (301, 302, 303, 307, 308) and location:
            url = urljoin(url, location)
            continue
        headers, cookies = {}, []
        for name, value in raw_headers:
            lname = name.lower()
            if lname == "set-cookie":
                cookies.append(value)
            else:
                headers[lname] = value
        return Response(url, status, headers, cookies, chain)
    raise RuntimeError(f"Too many redirects (>{MAX_REDIRECTS})")


def tls_info(host: str, port: int = 443, timeout: float = 10) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return {"error": exc.verify_message or str(exc)}
    except (ssl.SSLError, OSError) as exc:
        return {"error": str(exc)}
    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    return {
        "version": version,
        "not_after": not_after,
        "days_left": days_left,
        "issuer": issuer.get("organizationName") or issuer.get("commonName", "unknown"),
    }


def grade_for(score: int) -> str:
    for threshold, grade in ((95, "A+"), (85, "A"), (70, "B"), (55, "C"), (40, "D")):
        if score >= threshold:
            return grade
    return "F"


def scan(target: str, timeout: float = 10, check_tls: bool = True) -> ScanResult:
    """Scan one website and return a scored ScanResult."""
    url = normalise(target)
    resp = fetch(url, timeout=timeout)
    final = urlsplit(resp.url)
    is_https = final.scheme == "https"

    # Does plain HTTP upgrade to HTTPS?
    http_final, http_error = None, None
    host = final.hostname
    try:
        http_final = fetch(f"http://{host}/", timeout=timeout, verify=False).url
    except Exception as exc:  # noqa: BLE001 - any failure just means "could not test"
        http_error = type(exc).__name__

    h = resp.headers
    findings: list[Finding] = [
        checks.check_hsts(h, is_https),
        checks.check_csp(h),
        checks.check_frame_options(h),
        checks.check_content_type_options(h),
        checks.check_referrer_policy(h),
        checks.check_permissions_policy(h),
        checks.check_cookies(resp.set_cookies, is_https),
        checks.check_https_redirect(http_final, http_error),
    ]
    if check_tls and is_https:
        findings += checks.check_tls(tls_info(host, final.port or 443, timeout), True)
    elif not is_https:
        findings += checks.check_tls(None, False)
    findings += checks.check_info_leak(h)

    total = sum(f.weight for f in findings)
    earned = sum(f.score for f in findings)
    score = round(100 * earned / total) if total else 0
    # An expired/invalid certificate or no HTTPS caps the grade.
    if any(f.check == "TLS certificate" and f.status == checks.FAIL for f in findings):
        score = min(score, 39)
    return ScanResult(target, resp.url, resp.status, score, grade_for(score), findings, resp.chain)
