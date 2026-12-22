"""Text, JSON and HTML reports."""
from __future__ import annotations

import html
import json
from typing import List

from .scanner import ScanResult

_COLORS = {"critical": "#b91c1c", "high": "#c2410c", "medium": "#a16207", "low": "#1d4ed8", "info": "#555"}


def _summary_line(r: ScanResult) -> str:
    counts = r.by_severity()
    order = ["critical", "high", "medium", "low", "info"]
    return ", ".join(f"{counts[s]} {s}" for s in order if s in counts) or "no findings"


def to_text(r: ScanResult) -> str:
    lines: List[str] = [
        f"WebSec-Scanner report for {r.target}",
        "=" * 70,
        f"Pages crawled: {r.pages}   Input points: {r.points}   Requests: {r.requests}",
        f"Findings: {len(r.findings)} ({_summary_line(r)})",
    ]
    lines += [f"NOTE: {n}" for n in r.notes]
    lines.append("-" * 70)
    for f in r.findings:
        loc = f"{f.url}" + (f"  [param: {f.param}]" if f.param else "")
        lines += [f"[{f.severity.upper()}] {f.title}", f"  Where:    {loc}", f"  Evidence: {f.evidence}",
                  f"  Fix:      {f.recommendation}", f"  OWASP:    {f.owasp}", ""]
    if not r.findings:
        lines.append("No issues found by the enabled checks. This is not proof the site is secure.")
    return "\n".join(lines)


def to_dict(r: ScanResult) -> dict:
    return {
        "target": r.target, "pages": r.pages, "input_points": r.points, "requests": r.requests,
        "summary": r.by_severity(), "notes": r.notes, "findings": [f.to_dict() for f in r.findings],
    }


def to_json(r: ScanResult) -> str:
    return json.dumps(to_dict(r), indent=2)


def to_html(r: ScanResult) -> str:
    e = html.escape
    cards = "".join(
        f'<div class="card"><b style="color:{_COLORS[s]}">{n}</b>{s}</div>' for s, n in r.by_severity().items())
    rows = "".join(
        f'<article class="f"><h3><span class="sev" style="background:{_COLORS[f.severity]}">{e(f.severity)}</span> '
        f"{e(f.title)}</h3><p><b>Where:</b> {e(f.url)}{' &middot; param <code>' + e(f.param) + '</code>' if f.param else ''}</p>"
        f"<p><b>Evidence:</b> {e(f.evidence)}</p><p><b>Fix:</b> {e(f.recommendation)}</p>"
        f'<p class="o">{e(f.owasp)}</p></article>'
        for f in r.findings) or "<p>No issues found by the enabled checks.</p>"
    notes = "".join(f"<p><i>{e(n)}</i></p>" for n in r.notes)
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>WebSec-Scanner report</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#111}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap}}.card{{border:1px solid #ddd;border-radius:8px;padding:.6rem 1.1rem}}
.card b{{display:block;font-size:1.5rem}}.f{{border:1px solid #e5e5e5;border-radius:8px;padding:.2rem 1rem;margin:1rem 0}}
.sev{{color:#fff;border-radius:4px;padding:1px 8px;font-size:.8rem;text-transform:uppercase}}.o{{color:#666;font-size:.85rem}}
h3{{margin:.7rem 0 .3rem}}code{{background:#f3f3f3;padding:0 4px}}</style></head><body>
<h1>WebSec-Scanner report</h1><p>Target: <b>{e(r.target)}</b><br>{r.pages} pages, {r.points} input points, {r.requests} requests</p>
<div class="cards">{cards or '<div class="card"><b>0</b>findings</div>'}</div>{notes}<h2>Findings</h2>{rows}</body></html>"""
