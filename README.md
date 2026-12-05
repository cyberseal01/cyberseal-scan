# cyberseal-scan

**Free website security checker for the command line.** Scan any site for missing security headers, TLS certificate problems, insecure cookies and a missing HTTPS redirect, and get a grade from A+ to F with ready-to-paste fixes for Nginx, Apache, IIS and Next.js.

Built and maintained by [Cyber Seal Infosec Solutions](https://www.thecyberseal.com), a pure-play cybersecurity company offering Managed SOC, vCISO, Vulnerability Management and Penetration Testing.

- Zero dependencies: pure Python standard library
- Works on Python 3.8+ on Linux, macOS and Windows
- JSON output and `--fail-under` for CI/CD pipelines

## Install

```bash
pip install cyberseal-scan
```

## Usage

```bash
cyberseal-scan example.com
cyberseal-scan https://example.com/login --fix nginx
cyberseal-scan site1.com site2.com --json
```

Example output:

```
  cyberseal-scan 0.1.0  https://example.com/

  Grade:  C    Score: 58/100

  [PASS] Strict-Transport-Security  max-age=31536000. includeSubDomains set.
  [FAIL] Content-Security-Policy    Missing. No browser-level protection against XSS and injected scripts.
         fix: add_header Content-Security-Policy "default-src 'self'; object-src 'none'; ..." always;
  [FAIL] X-Frame-Options            Missing. The site can be framed (clickjacking risk).
         fix: add_header X-Frame-Options "SAMEORIGIN" always;
  [PASS] X-Content-Type-Options     Set to nosniff.
  [WARN] Cookie flags               sid (missing HttpOnly, SameSite).
  [PASS] HTTP to HTTPS redirect     Plain HTTP redirects to HTTPS.
  [PASS] TLS certificate            Valid, expires in 74 days. Issuer: Let's Encrypt.
  [PASS] TLS version                Negotiated TLSv1.3.
  [WARN] X-Powered-By               Discloses technology: 'Express'. Remove this header.
```

### Options

| Option | What it does |
|---|---|
| `--fix [SERVER]` | Show config fixes for failing checks: `nginx` (default), `apache`, `iis`, `nextjs` or `all` |
| `--json` | Machine-readable JSON output |
| `--fail-under SCORE` | Exit with code 1 if the score is below `SCORE` |
| `--timeout SECONDS` | Network timeout (default 10) |
| `--no-tls` | Skip the TLS certificate check |

Exit codes: `0` success, `1` score below `--fail-under`, `2` a target could not be scanned.

## What it checks

| Check | Points | Why it matters |
|---|---|---|
| Strict-Transport-Security | 20 | Stops protocol downgrade and cookie hijacking over plain HTTP |
| Content-Security-Policy | 20 | Main browser defence against cross-site scripting (XSS) |
| X-Frame-Options / frame-ancestors | 10 | Prevents clickjacking |
| X-Content-Type-Options | 10 | Stops MIME-type sniffing |
| Cookie flags (Secure, HttpOnly, SameSite) | 10 | Protects session cookies from theft and CSRF |
| HTTP to HTTPS redirect | 10 | Makes sure visitors always land on the encrypted site |
| Referrer-Policy | 5 | Limits URL data leaking to other sites |
| Permissions-Policy | 5 | Restricts camera, microphone and location access |
| TLS certificate and version | grade cap | An expired or invalid certificate caps the grade at F |
| Server / X-Powered-By banners | advisory | Version disclosure helps attackers pick exploits |

Grades: A+ 95+, A 85+, B 70+, C 55+, D 40+, F below 40.

## Use in CI/CD

```yaml
# GitHub Actions
- run: pip install cyberseal-scan
- run: cyberseal-scan https://staging.example.com --fail-under 85
```

## Use as a library

```python
from cyberseal_scan import scan

result = scan("example.com")
print(result.grade, result.score)
for f in result.findings:
    print(f.check, f.status, f.message)
```

## Limitations

This tool checks the HTTP response of a single page. It does not test for vulnerabilities in your application code, server configuration beyond headers, or your network. Only scan sites you own or are authorised to test.

For a complete picture (vulnerability management, penetration testing, compliance audits), see [Cyber Seal's security services](https://www.thecyberseal.com/services/vmaas).

## Contributing

Issues and pull requests are welcome. Run the tests with:

```bash
pip install -e . pytest
pytest
```

## License

MIT. See [LICENSE](LICENSE).

---

Made with care by [Cyber Seal Infosec Solutions](https://www.thecyberseal.com), Hyderabad, India. Security articles and free checklists: [thecyberseal.com/resources](https://www.thecyberseal.com/resources/articles).
