"""CSRF token presence on state-changing forms (OWASP A01). Passive: nothing is submitted."""
from __future__ import annotations

import re
from typing import List

from ..models import Finding

_TOKEN_NAME = re.compile(r"csrf|xsrf|authenticity|_token|nonce|anti.?forgery|__requestverificationtoken", re.I)


def run(ctx) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()
    for form in ctx.crawl.forms:
        if form.method != "POST":
            continue
        if any(_TOKEN_NAME.search(i.name) for i in form.inputs):
            continue
        key = (form.action, tuple(sorted(i.name for i in form.inputs)))
        if key in seen:
            continue
        seen.add(key)
        names = ", ".join(i.name for i in form.inputs) or "no fields"
        findings.append(Finding(
            "csrf", "POST form without an anti-CSRF token", "medium", form.action,
            f"Form on {form.page_url} (fields: {names}) has no token field.",
            "Add a per-session CSRF token to every state-changing form and verify it server-side; "
            "also set SameSite cookies.",
            "A01:2021 Broken Access Control"))
    for form in ctx.crawl.forms:
        if form.method == "GET" and any(i.type == "password" for i in form.inputs):
            findings.append(Finding(
                "csrf", "Password submitted with GET", "high", form.action,
                f"Form on {form.page_url} sends a password field in the URL.",
                "Use POST for credentials; URLs end up in logs, history and Referer headers.",
                "A02:2021 Cryptographic Failures"))
    return findings
