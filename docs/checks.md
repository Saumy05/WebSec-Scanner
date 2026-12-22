# Checks

All checks live in `backend/src/websec_scanner/checks/`. Each module exposes `run(ctx) -> list[Finding]`.

| Check | Sends | Flags when | False-positive guard |
|---|---|---|---|
| `sqli` | `'`, `"`, `\` appended to a parameter; then `' AND '1'='1` vs `' AND '1'='2` (and numeric forms) | A database error signature appears that the normal page lacks (error-based, **critical**); or the always-true page equals the baseline and the always-false page differs (boolean-based, **high**, labelled "possible") | Boolean needs a baseline that is identical on repeat, so dynamic pages are skipped; pages that echo input differ in both cases and never match |
| `xss` | An inert marker tag `"<wsxXXXXXXXX>'` (never a script) | The tag comes back unescaped in an HTML response | Unique random marker per probe; only HTML content types |
| `csrf` | Nothing (passive) | A POST form has no token-like field; a password is submitted via GET | Recognises `csrf`, `xsrf`, `authenticity`, `_token`, `nonce`, anti-forgery names |
| `headers` | Nothing (reads the first response) | Missing/weak CSP, clickjacking protection, `nosniff`, Referrer-Policy, HSTS; HTTP; version disclosure; cookies lacking `HttpOnly`/`Secure`/`SameSite` | HSTS/`Secure` only required on HTTPS |
| `exposure` | `GET` on `/.git/HEAD`, `/.env`, `/.svn/entries`, `/.DS_Store`, `/phpinfo.php`, `/server-status`, `/backup.sql` | The response body matches the file's real format | Compared with a random non-existent URL, so apps that return 200 for everything are not flagged |
| `ports` *(opt-in)* | TCP connect to a short list of risky ports on the target host | A connection succeeds | Connect only, no payload |

## Adding a check

1. Create `checks/my_check.py` with `run(ctx)` returning `Finding` objects (see `xss.py` for the smallest example).
2. Register it in `scanner.py`'s `CHECKS` dictionary.
3. Add a vulnerable and a safe endpoint to `tests/fixtures/vulnerable_app.py` and assert the first is flagged and the second is not.
