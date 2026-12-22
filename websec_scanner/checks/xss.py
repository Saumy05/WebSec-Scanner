"""Reflected XSS detection (OWASP A03).

Sends an inert marker tag (never a script) and checks whether the server
echoes it back unescaped. Nothing is executed.
"""
from __future__ import annotations

import uuid
from typing import List

from ..models import Finding
from . import inject


def run(ctx) -> List[Finding]:
    findings: List[Finding] = []
    for point in ctx.points:
        for param in point.params:
            rid = uuid.uuid4().hex[:8]
            marker = f"<wsx{rid}>"
            resp = inject(ctx.client, point, param, f'"{marker}\'')
            if resp is None or "html" not in resp.headers.get("Content-Type", "").lower():
                continue
            if marker in resp.text:
                findings.append(Finding(
                    "xss", "Reflected cross-site scripting (XSS)", "high", point.url,
                    f"Parameter '{param}' ({point.method}) echoed an injected HTML tag without encoding.",
                    "HTML-encode all user input on output (use your template engine's auto-escaping) "
                    "and add a Content-Security-Policy.",
                    "A03:2021 Injection", param=param))
    return findings
