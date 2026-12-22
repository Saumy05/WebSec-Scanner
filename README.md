# WebSec-Scanner

A lightweight web vulnerability scanner in Python, organised around the **OWASP Top 10**. It crawls a site, finds the places where user input reaches the server, and tests them for SQL injection, reflected XSS, missing CSRF protection, insecure configuration and exposed sensitive files. Built with `requests`, `BeautifulSoup` and `socket`.

> **Legal and ethical use.** Only scan systems you own or have **written permission** to test. Unauthorised scanning is illegal in many places. The tool enforces this by design: local targets work freely, and any other host needs an explicit `--authorized` flag.

## What it checks

| Check | Finds | OWASP 2021 |
|---|---|---|
| `sqli` | **Error-based** SQL injection (database error signatures for MySQL, PostgreSQL, SQLite, Oracle, SQL Server) and **boolean-based** injection (always-true vs always-false conditions) | A03 Injection |
| `xss` | **Reflected XSS**: an inert marker tag is echoed back unescaped (nothing is executed) | A03 Injection |
| `csrf` | State-changing `POST` forms with no anti-CSRF token; passwords sent via `GET` | A01 / A02 |
| `headers` | Missing or weak CSP, clickjacking protection, `nosniff`, Referrer-Policy, HSTS; plain-HTTP sites; version disclosure in `Server` / `X-Powered-By`; cookies missing `HttpOnly` / `Secure` / `SameSite` | A05 Misconfiguration |
| `exposure` | Readable `.git`, `.env`, `.svn`, `.DS_Store`, `phpinfo()`, `server-status`, database dumps, directory listings | A05 Misconfiguration |
| `ports` *(opt-in)* | Risky services reachable on the target host: Telnet, FTP, MySQL, PostgreSQL, Redis, MongoDB, Memcached, Elasticsearch, RDP | A05 Misconfiguration |

## Install and run

```bash
git clone https://github.com/Saumy05/WebSec-Scanner.git
cd WebSec-Scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

websec-scan http://localhost:8000/ --html report.html --json report.json
websec-scan https://staging.example.com/ --authorized --max-pages 50
```

| Flag | Meaning |
|---|---|
| `--authorized` | Required for any non-local target: confirms you have permission |
| `--checks sqli,xss` | Run only some checks (default: all) |
| `--include-post` | Also test POST forms for XSS/SQLi. **Submits test data**, so it is off by default |
| `--ports` | Also check risky TCP ports on the target host |
| `--max-pages N` / `--max-requests N` | Crawl size and a hard cap on total requests (defaults 30 / 500) |
| `--delay S` | Seconds between requests (default 0.2) |
| `--html FILE` / `--json FILE` | Write a report |
| `--fail-on LEVEL` | Exit status 1 if a finding at or above this severity exists. Default `high`, handy for CI |
| `--insecure` | Skip TLS certificate verification |

## Safe by design

- **Inert probes only.** XSS uses a harmless marker tag, SQLi uses syntax-breaking quotes and always-true/false conditions. No data is read, changed or deleted, and there are **no time-delay payloads**.
- **POST forms are never submitted unless you pass `--include-post`**, since a submission could create records. CSRF checks are passive and submit nothing.
- **Same-origin crawling** with a request budget, delay between requests and an identifying `User-Agent`.
- **Authorization gate** for non-local targets.
- **Low false positives by design**: exposed-file hits are validated by *content* and compared against a "soft 404" baseline, so single-page apps that return 200 for every URL are not flagged. Boolean SQLi requires an identical-on-repeat baseline, an exact match for the true condition and a change for the false one, so pages that echo input or contain dynamic content never match.

## Example output

Scanning the bundled intentionally vulnerable test app:

```
WebSec-Scanner report for http://127.0.0.1:52451/
======================================================================
Pages crawled: 5   Input points: 4   Requests: 46
Findings: 17 (4 critical, 4 high, 6 medium, 3 low)
----------------------------------------------------------------------
[CRITICAL] SQL injection (error-based)
  Where:    http://127.0.0.1:52451/user  [param: id]
  Evidence: Parameter 'id' (GET): injecting "'" produced a database error ('sqlite3.OperationalError').
  Fix:      Use parameterized queries / prepared statements; never build SQL by string concatenation. ...
  OWASP:    A03:2021 Injection

[HIGH] Reflected cross-site scripting (XSS)
  Where:    http://127.0.0.1:52451/search  [param: q]
  ...
```

Every finding includes the location, the evidence, a concrete fix and the OWASP category. The HTML report is self-contained and escapes all content from the scanned site.

## Project structure

```
websec_scanner/
  cli.py          Command line and exit codes
  scanner.py      Orchestrates crawl + checks, de-duplicates and sorts findings
  crawler.py      Same-origin crawler: pages, forms, injection points
  http.py         Rate-limited client with a request budget; authorization gate
  models.py       Finding, Form, InjectionPoint
  report.py       Text / JSON / HTML reports
  checks/         sqli.py  xss.py  csrf.py  headers.py  exposure.py  ports.py
tests/
  vulnerable_app.py   Intentionally vulnerable fixture (127.0.0.1 only; never deploy)
  test_scanner.py
```

## Tests

```bash
pip install -e '.[dev]'
pytest
```

The 17 tests run the scanner against `tests/vulnerable_app.py`, a small server with known-bad endpoints and known-good twins: unescaped vs escaped output, concatenated vs parameterized SQL, forms with and without CSRF tokens. They check that vulnerable endpoints are flagged and safe ones are **not**, that POST forms are not submitted by default, that the request budget stops a scan, and that the authorization gate and CLI exit codes work. The fixture only listens on `127.0.0.1`.

## Limitations

- It is a **starting point, not a replacement** for Burp Suite, OWASP ZAP or a manual penetration test. A clean report does not prove a site is secure.
- Static HTML only: pages rendered by JavaScript are not crawled. No authenticated scanning yet.
- Blind SQLi without a visible response difference, stored XSS, DOM-based XSS and logic flaws are not detected.
- Boolean-based SQLi findings are labelled *possible*: verify them manually.

## Roadmap

- Authenticated scans (session cookie / login flow)
- Stored XSS and DOM XSS checks, SSRF and open-redirect checks
- JavaScript-rendered crawling with a headless browser
- SARIF output for GitHub code scanning

## License

MIT, see [LICENSE](LICENSE).
