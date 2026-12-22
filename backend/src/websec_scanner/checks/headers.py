"""Security headers, cookie flags and technology disclosure (OWASP A05)."""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlparse

from ..models import Finding

OWASP = "A05:2021 Security Misconfiguration"


def _set_cookie_headers(resp) -> List[str]:
    try:
        return resp.raw.headers.getlist("Set-Cookie")  # one entry per cookie
    except AttributeError:
        value = resp.headers.get("Set-Cookie")
        return [value] if value else []


def run(ctx) -> List[Finding]:
    findings: List[Finding] = []
    start = ctx.start_url
    resp = ctx.crawl.pages.get(start) or next(iter(ctx.crawl.pages.values()), None)
    if resp is None:
        return findings
    h = resp.headers
    https = urlparse(resp.url).scheme == "https"

    def add(title, sev, evidence, rec):
        findings.append(Finding("headers", title, sev, resp.url, evidence, rec, OWASP))

    csp = h.get("Content-Security-Policy", "")
    if not csp:
        add("Missing Content-Security-Policy", "medium", "No CSP header returned.",
            "Add a Content-Security-Policy that restricts script and frame sources; it limits the impact of XSS.")
    elif "unsafe-inline" in csp and "script-src" in csp:
        add("Weak Content-Security-Policy", "low", f"CSP allows unsafe-inline scripts: {csp[:120]}",
            "Remove 'unsafe-inline' from script-src; use nonces or hashes.")
    if not h.get("X-Frame-Options") and "frame-ancestors" not in csp:
        add("Missing clickjacking protection", "medium", "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "Send X-Frame-Options: DENY (or CSP frame-ancestors 'none').")
    if h.get("X-Content-Type-Options", "").lower() != "nosniff":
        add("Missing X-Content-Type-Options", "low", "Header absent or not 'nosniff'.",
            "Send X-Content-Type-Options: nosniff.")
    if not h.get("Referrer-Policy"):
        add("Missing Referrer-Policy", "low", "No Referrer-Policy header returned.",
            "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).")
    if https and not h.get("Strict-Transport-Security"):
        add("Missing HSTS", "medium", "HTTPS site without Strict-Transport-Security.",
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.")
    if not https:
        add("Site served over HTTP", "medium", f"{resp.url} is not encrypted.",
            "Serve the site over HTTPS and redirect HTTP to HTTPS.")

    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        value = h.get(name, "")
        if re.search(r"\d+\.\d+", value):
            add(f"Technology version disclosed ({name})", "low", f"{name}: {value}",
                "Remove or genericize version details so attackers cannot target known CVEs.")

    seen = set()
    for page in ctx.crawl.pages.values():
        for raw in _set_cookie_headers(page):
            name = raw.split("=", 1)[0].strip()
            if name in seen:
                continue
            seen.add(name)
            flags = raw.lower()
            missing = []
            if "httponly" not in flags:
                missing.append("HttpOnly")
            if urlparse(page.url).scheme == "https" and "secure" not in flags:
                missing.append("Secure")
            if "samesite" not in flags:
                missing.append("SameSite")
            if missing:
                findings.append(Finding(
                    "cookies", f"Cookie '{name}' missing {', '.join(missing)}", "medium" if "HttpOnly" in missing else "low",
                    page.url, f"Set-Cookie: {raw[:100]}",
                    "Set HttpOnly, Secure and SameSite=Lax (or Strict) on session cookies.",
                    "A05:2021 Security Misconfiguration", param=name))
    return findings
