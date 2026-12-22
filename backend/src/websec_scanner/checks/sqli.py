"""SQL injection detection (OWASP A03): error-based and boolean-based.

Only syntax-breaking quotes and always-true / always-false conditions are
sent. No data is read or modified, and there are no time-delay payloads.
"""
from __future__ import annotations

import re
from typing import List, Optional

from ..models import Finding
from . import inject

ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning: mysql",
    r"mysql_fetch",
    r"sqlstate\[",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"ora-\d{5}",
    r"pg_query\(\)|postgresql.*error|syntax error at or near",
    r"sqlite3?\.operationalerror|sqlite error|unrecognized token",
    r"near \".{0,20}\": syntax error",
    r"microsoft ole db provider for sql server|odbc sql server driver",
]
_ERR_RE = re.compile("|".join(ERROR_SIGNATURES), re.I)
OWASP = "A03:2021 Injection"


def error_signature(text: str) -> Optional[str]:
    m = _ERR_RE.search(text)
    return m.group(0) if m else None


def run(ctx) -> List[Finding]:
    findings: List[Finding] = []
    for point in ctx.points:
        for param, original in point.params.items():
            base = inject(ctx.client, point, param, original)
            if base is None:
                continue
            baseline_error = error_signature(base.text)
            found = False
            for payload in ("'", '"', "\\"):
                r = inject(ctx.client, point, param, original + payload)
                if r is None:
                    continue
                sig = error_signature(r.text)
                if sig and not baseline_error:
                    findings.append(Finding(
                        "sqli", "SQL injection (error-based)", "critical", point.url,
                        f"Parameter '{param}' ({point.method}): injecting {payload!r} produced a database error ({sig!r}).",
                        "Use parameterized queries / prepared statements; never build SQL by string concatenation. "
                        "Disable verbose database errors in production.",
                        OWASP, param=param))
                    found = True
                    break
            if found:
                continue
            # Boolean-based: needs a stable baseline, otherwise dynamic pages cause false positives.
            base2 = inject(ctx.client, point, param, original)
            if base2 is None or base.text != base2.text or base.status_code != base2.status_code:
                continue  # unstable page (timestamps, tokens): comparisons would be unreliable
            for true_p, false_p in (("' AND '1'='1", "' AND '1'='2"), (" AND 1=1", " AND 1=2")):
                t = inject(ctx.client, point, param, original + true_p)
                f = inject(ctx.client, point, param, original + false_p)
                if t is None or f is None:
                    continue
                # True condition must reproduce the normal page exactly; false condition must change it.
                # Pages that merely echo the input differ in both cases and so never match.
                if (t.status_code == base.status_code and t.text == base.text
                        and (f.status_code != base.status_code or f.text != base.text)):
                    findings.append(Finding(
                        "sqli", "Possible SQL injection (boolean-based)", "high", point.url,
                        f"Parameter '{param}' ({point.method}): an always-true condition matched the normal page "
                        "while an always-false condition changed the response.",
                        "Use parameterized queries / prepared statements. Verify manually before reporting.",
                        OWASP, param=param))
                    break
    return findings
