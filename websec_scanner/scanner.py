"""Runs the crawl and every enabled check."""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from .checks import Context, csrf, exposure, headers, ports, sqli, xss
from .crawler import crawl
from .http import BudgetExceeded, Client
from .models import Finding, severity_rank

CHECKS = {
    "headers": headers, "csrf": csrf, "exposure": exposure,
    "xss": xss, "sqli": sqli, "ports": ports,
}


class ScanResult:
    def __init__(self, target: str):
        self.target = target
        self.findings: List[Finding] = []
        self.pages = 0
        self.points = 0
        self.requests = 0
        self.notes: List[str] = []

    def by_severity(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out


def scan(target: str, client: Optional[Client] = None, checks: Optional[Sequence[str]] = None,
         max_pages: int = 30, include_post: bool = False, scan_ports: bool = False) -> ScanResult:
    client = client or Client()
    result = ScanResult(target)
    names = list(checks) if checks else list(CHECKS)
    try:
        cr = crawl(client, target, max_pages=max_pages)
        result.pages = len(cr.pages)
        if not cr.pages:
            result.notes.append("Target did not respond; nothing was scanned.")
            return result
        ctx = Context(client=client, start_url=target, crawl=cr,
                      include_post=include_post, scan_ports=scan_ports)
        ctx.points = cr.injection_points(include_post=include_post)
        result.points = len(ctx.points)
        for name in names:
            result.findings.extend(CHECKS[name].run(ctx))
    except BudgetExceeded as exc:
        result.notes.append(f"Scan stopped early: {exc}.")
    seen = set()
    unique = []
    for f in result.findings:
        if f.key not in seen:
            seen.add(f.key)
            unique.append(f)
    result.findings = sorted(unique, key=lambda f: (-severity_rank(f.severity), f.check, f.url))
    result.requests = client.requests_made
    return result
