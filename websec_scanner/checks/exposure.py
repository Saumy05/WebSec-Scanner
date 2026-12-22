"""Exposed sensitive files and directory listings (OWASP A05).

Every hit is validated by file *content*, and compared with a soft-404
baseline, so single-page apps that return 200 for everything don't trigger.
"""
from __future__ import annotations

import re
import uuid
from typing import Callable, List, Tuple
from urllib.parse import urljoin, urlparse

from ..models import Finding

OWASP = "A05:2021 Security Misconfiguration"

# path -> (title, severity, validator(text, bytes))
_PROBES: List[Tuple[str, str, str, Callable[[str, bytes], bool]]] = [
    ("/.git/HEAD", "Exposed .git repository", "critical", lambda t, b: t.startswith("ref:")),
    ("/.env", "Exposed .env file", "critical", lambda t, b: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}=.+", t, re.M)) and "<html" not in t.lower()),
    ("/.DS_Store", "Exposed .DS_Store file", "low", lambda t, b: b.startswith(b"\x00\x00\x00\x01Bud1")),
    ("/phpinfo.php", "Exposed phpinfo() page", "medium", lambda t, b: "PHP Version" in t and "phpinfo" in t.lower()),
    ("/server-status", "Exposed Apache server-status", "medium", lambda t, b: "Apache Server Status" in t),
    ("/backup.sql", "Exposed database dump", "critical", lambda t, b: bool(re.search(r"CREATE TABLE|INSERT INTO", t))),
    ("/.svn/entries", "Exposed .svn metadata", "high", lambda t, b: bool(re.match(r"\d+\s", t))),
]


def run(ctx) -> List[Finding]:
    findings: List[Finding] = []
    origin = urljoin(ctx.start_url, "/")
    soft = ctx.client.get(urljoin(origin, f"/websec-missing-{uuid.uuid4().hex[:8]}"))
    soft_ok = soft is not None and soft.status_code == 200
    for path, title, sev, valid in _PROBES:
        r = ctx.client.get(urljoin(origin, path))
        if r is None or r.status_code != 200:
            continue
        if soft_ok and abs(len(r.content) - len(soft.content)) < 20:
            continue  # same body as a made-up URL: the app serves 200 for everything
        if valid(r.text, r.content):
            findings.append(Finding(
                "exposure", title, sev, r.url, f"GET {path} returned readable sensitive content.",
                "Remove the file from the web root, or block it in the web server config, and rotate any secrets it held.",
                OWASP))
    for url, page in ctx.crawl.pages.items():
        if "html" in page.headers.get("Content-Type", "").lower() and re.search(r"<title>\s*Index of /", page.text, re.I):
            findings.append(Finding(
                "exposure", "Directory listing enabled", "medium", url, "Page title is 'Index of /...'.",
                "Disable directory indexing (e.g. Options -Indexes in Apache, autoindex off in nginx).", OWASP))
    return findings
