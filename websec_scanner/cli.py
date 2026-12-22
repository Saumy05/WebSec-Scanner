"""Command line: ``websec-scan URL``."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional
from urllib.parse import urlparse

from . import __version__
from .http import Client, require_authorization
from .models import SEVERITIES, severity_rank
from .report import to_html, to_json, to_text
from .scanner import CHECKS, scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="websec-scan",
        description="Lightweight web vulnerability scanner (OWASP Top 10 oriented). "
                    "Scan only systems you own or have written permission to test.")
    p.add_argument("url", help="start URL, e.g. http://localhost:8000/")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you have permission to test a non-local target (required for those)")
    p.add_argument("--checks", default=",".join(CHECKS), help=f"comma list from: {', '.join(CHECKS)}")
    p.add_argument("--max-pages", type=int, default=30)
    p.add_argument("--max-requests", type=int, default=500, help="hard cap on total requests")
    p.add_argument("--delay", type=float, default=0.2, help="seconds between requests")
    p.add_argument("--include-post", action="store_true",
                   help="also test POST forms for XSS/SQLi (submits test data; may create records)")
    p.add_argument("--ports", action="store_true", help="also check risky TCP ports on the target host")
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    p.add_argument("--json", metavar="FILE")
    p.add_argument("--html", metavar="FILE")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high",
                   help="exit with status 1 if a finding at or above this severity exists (default: high)")
    p.add_argument("--version", action="version", version=f"websec-scan {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    parsed = urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("error: URL must start with http:// or https://", file=sys.stderr)
        return 2
    checks = [c.strip() for c in args.checks.split(",") if c.strip()]
    unknown = [c for c in checks if c not in CHECKS]
    if unknown:
        print(f"error: unknown check(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    try:
        require_authorization(args.url, args.authorized)
    except PermissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    client = Client(delay=args.delay, max_requests=args.max_requests, verify=not args.insecure)
    result = scan(args.url, client=client, checks=checks, max_pages=args.max_pages,
                  include_post=args.include_post, scan_ports=args.ports)
    print(to_text(result))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(result))
        print(f"JSON report: {args.json}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(to_html(result))
        print(f"HTML report: {args.html}")
    worst = max((severity_rank(f.severity) for f in result.findings), default=-1)
    return 1 if worst >= severity_rank(args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
