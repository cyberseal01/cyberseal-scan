"""Individual security checks. Each check returns one or more Finding objects.

Only the Python standard library is used, so the tool installs anywhere.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PASS = "pass"
WARN = "warn"
FAIL = "fail"
INFO = "info"


@dataclass
class Finding:
    check: str
    status: str  # pass | warn | fail | info
    message: str
    weight: int = 0  # points this check is worth out of 100
    score: float = 0  # points earned
    fix: dict = field(default_factory=dict)  # server -> config snippet

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "status": self.status,
            "message": self.message,
            "weight": self.weight,
            "score": round(self.score, 1),
            "fix": self.fix,
        }


def _fixes(header: str, value: str) -> dict:
    return {
        "nginx": f'add_header {header} "{value}" always;',
        "apache": f'Header always set {header} "{value}"',
        "iis": f'<add name="{header}" value="{value}" />  (inside <customHeaders>)',
                "nextjs": f'{{ key: "{header}", value: "{value}" }}  (in next.config.js headers())',
    }


# ---------------------------------------------------------------- headers

def check_hsts(headers: dict, is_https: bool) -> Finding:
    name, weight = "Strict-Transport-Security", 20
    fix = _fixes(name, "max-age=31536000; includeSubDomains")
    value = headers.get("strict-transport-security")
    if not is_https:
        return Finding(name, FAIL, "Site is not served over HTTPS, so HSTS cannot apply.", weight, 0, fix)
    if not value:
        return Finding(name, FAIL, "Missing. Browsers may be downgraded to plain HTTP.", weight, 0, fix)
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    max_age = int(m.group(1)) if m else 0
    if max_age < 15552000:  # 180 days
        return Finding(name, WARN, f"Present but max-age={max_age} is short (recommend >= 31536000).", weight, weight * 0.5, fix)
    extra = " includeSubDomains set." if "includesubdomains" in value.lower() else " Consider adding includeSubDomains."
    return Finding(name, PASS, f"max-age={max_age}.{extra}", weight, weight)


def check_csp(headers: dict) -> Finding:
    name, weight = "Content-Security-Policy", 20
    fix = _fixes(name, "default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'")
    value = headers.get("content-security-policy")
    if not value:
        ro = headers.get("content-security-policy-report-only")
        if ro:
            return Finding(name, WARN, "Only a Report-Only policy is set; it does not block anything yet.", weight, weight * 0.25, fix)
        return Finding(name, FAIL, "Missing. No browser-level protection against XSS and injected scripts.", weight, 0, fix)
    directives = {}
    for part in value.lower().split(";"):
        tokens = part.split()
        if tokens:
            directives.setdefault(tokens[0], tokens[1:])
    script = directives.get("script-src", directives.get("default-src"))
    issues = []
    if script is None:
        issues.append("no script-src or default-src, so scripts are unrestricted")
    else:
        has_nonce_or_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in script)
        if "'unsafe-inline'" in script and not has_nonce_or_hash:
            issues.append("'unsafe-inline' scripts allowed")
        if "'unsafe-eval'" in script:
            issues.append("'unsafe-eval' allowed")
        if "*" in script or "https:" in script or "http:" in script:
            issues.append("overly broad script source (*, https: or http:)")
    if issues:
        return Finding(name, WARN, "Present but weak: " + ", ".join(issues) + ".", weight, weight * 0.6, fix)
    return Finding(name, PASS, "Present with no obvious unsafe directives.", weight, weight)


def check_frame_options(headers: dict) -> Finding:
    name, weight = "X-Frame-Options", 10
    fix = _fixes(name, "SAMEORIGIN")
    value = (headers.get("x-frame-options") or "").strip().upper()
    csp = (headers.get("content-security-policy") or "").lower()
    if "frame-ancestors" in csp:
        return Finding(name, PASS, "Clickjacking protection provided by CSP frame-ancestors.", weight, weight)
    if value in ("DENY", "SAMEORIGIN"):
        return Finding(name, PASS, f"Set to {value}.", weight, weight)
    if value:
        return Finding(name, WARN, f"Unrecognised value '{value}'. Use DENY or SAMEORIGIN.", weight, weight * 0.5, fix)
    return Finding(name, FAIL, "Missing. The site can be framed (clickjacking risk).", weight, 0, fix)


def check_content_type_options(headers: dict) -> Finding:
    name, weight = "X-Content-Type-Options", 10
    fix = _fixes(name, "nosniff")
    value = (headers.get("x-content-type-options") or "").strip().lower()
    if value == "nosniff":
        return Finding(name, PASS, "Set to nosniff.", weight, weight)
    return Finding(name, FAIL, "Missing or invalid. Browsers may MIME-sniff responses.", weight, 0, fix)


def check_referrer_policy(headers: dict) -> Finding:
    name, weight = "Referrer-Policy", 5
    fix = _fixes(name, "strict-origin-when-cross-origin")
    good = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin"}
    value = (headers.get("referrer-policy") or "").strip().lower()
    last = value.split(",")[-1].strip() if value else ""
    if last == "unsafe-url":
        return Finding(name, WARN, "Set to unsafe-url; full URLs leak to other sites.", weight, 0, fix)
    if last in good:
        return Finding(name, PASS, f"Set to {last}.", weight, weight)
    return Finding(name, WARN, "Missing. Browser default applies.", weight, weight * 0.4, fix)


def check_permissions_policy(headers: dict) -> Finding:
    name, weight = "Permissions-Policy", 5
    fix = _fixes(name, "camera=(), microphone=(), geolocation=()")
    if headers.get("permissions-policy"):
        return Finding(name, PASS, "Present.", weight, weight)
    return Finding(name, WARN, "Missing. Browser features (camera, mic, location) are not restricted.", weight, 0, fix)


def check_info_leak(headers: dict) -> list[Finding]:
    out = []
    server = headers.get("server", "")
    if server and re.search(r"\d", server):
        out.append(Finding("Server banner", WARN, f"Discloses version: '{server}'. Hide version numbers.", 0, 0, {
            "nginx": "server_tokens off;",
            "apache": "ServerTokens Prod\nServerSignature Off",
        }))
    powered = headers.get("x-powered-by")
    if powered:
        out.append(Finding("X-Powered-By", WARN, f"Discloses technology: '{powered}'. Remove this header.", 0, 0, {
            "nginx": "proxy_hide_header X-Powered-By;",
            "apache": "Header unset X-Powered-By",
            "nextjs": "poweredByHeader: false  (in next.config.js)",
            "php": "expose_php = Off  (php.ini)",
        }))
    return out


# ---------------------------------------------------------------- cookies

def check_cookies(set_cookie_headers: list[str], is_https: bool) -> Finding:
    name, weight = "Cookie flags", 10
    if not set_cookie_headers:
        return Finding(name, INFO, "No cookies set on this page.", weight, weight)
    problems = []
    for raw in set_cookie_headers:
        cookie_name = raw.split("=", 1)[0].strip()
        lower = raw.lower()
        missing = []
        if is_https and "secure" not in [p.strip() for p in lower.split(";")]:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            problems.append(f"{cookie_name} (missing {', '.join(missing)})")
    if not problems:
        return Finding(name, PASS, f"All {len(set_cookie_headers)} cookie(s) have Secure, HttpOnly and SameSite.", weight, weight)
    ratio = 1 - len(problems) / len(set_cookie_headers)
    return Finding(name, WARN, "; ".join(problems) + ". (HttpOnly is fine to skip only for cookies JavaScript must read.)",
                   weight, weight * ratio, {"generic": "Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax; Path=/"})


# ---------------------------------------------------------------- transport

def check_https_redirect(http_final_url: str | None, http_error: str | None) -> Finding:
    name, weight = "HTTP to HTTPS redirect", 10
    fix = {
        "nginx": "server { listen 80; return 301 https://$host$request_uri; }",
        "apache": "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
    }
    if http_error:
        return Finding(name, INFO, f"Could not test plain HTTP ({http_error}).", weight, weight * 0.5)
    if http_final_url and http_final_url.startswith("https://"):
        return Finding(name, PASS, "Plain HTTP redirects to HTTPS.", weight, weight)
    return Finding(name, FAIL, "Plain HTTP does not redirect to HTTPS.", weight, 0, fix)


def check_tls(tls: dict | None, is_https: bool) -> list[Finding]:
    if not is_https:
        return [Finding("TLS certificate", FAIL, "No HTTPS.", 0, 0)]
    if not tls:
        return [Finding("TLS certificate", INFO, "TLS details unavailable.", 0, 0)]
    if tls.get("error"):
        return [Finding("TLS certificate", FAIL, f"Certificate problem: {tls['error']}", 0, 0)]
    out = []
    days = tls.get("days_left")
    if days is not None:
        if days < 0:
            out.append(Finding("TLS certificate", FAIL, f"Expired {abs(days)} days ago.", 0, 0))
        elif days < 14:
            out.append(Finding("TLS certificate", WARN, f"Expires in {days} days ({tls.get('not_after')}). Renew now.", 0, 0))
        else:
            out.append(Finding("TLS certificate", PASS, f"Valid, expires in {days} days. Issuer: {tls.get('issuer', 'unknown')}.", 0, 0))
    version = tls.get("version", "")
    if version in ("TLSv1.3", "TLSv1.2"):
        out.append(Finding("TLS version", PASS, f"Negotiated {version}.", 0, 0))
    elif version:
        out.append(Finding("TLS version", FAIL, f"Negotiated {version}; disable anything older than TLS 1.2.", 0, 0))
    return out
