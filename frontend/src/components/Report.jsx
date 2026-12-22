import { useState } from 'react';
import { SEVERITIES, SEVERITY_COLORS, countBySeverity, filterFindings, sortFindings } from '../lib/severity.js';

export function FindingCard({ finding: f }) {
  return (
    <article className="finding">
      <h3>
        <span className="sev" style={{ background: SEVERITY_COLORS[f.severity] }}>{f.severity}</span> {f.title}
      </h3>
      <p><strong>Where:</strong> {f.url}{f.param && <> · parameter <code>{f.param}</code></>}</p>
      <p><strong>Evidence:</strong> {f.evidence}</p>
      <p><strong>Fix:</strong> {f.recommendation}</p>
      <p className="muted">{f.owasp}</p>
    </article>
  );
}

export default function Report({ result }) {
  const [active, setActive] = useState(() => new Set());
  const counts = countBySeverity(result.findings);
  const shown = filterFindings(sortFindings(result.findings), active);

  const toggle = (sev) => setActive((prev) => {
    const next = new Set(prev);
    next.has(sev) ? next.delete(sev) : next.add(sev);
    return next;
  });

  function download() {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'websec-report.json';
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <section className="card" aria-live="polite">
      <h2>Results</h2>
      <p className="muted">
        {result.target} · {result.pages} pages · {result.input_points} input points · {result.requests} requests
      </p>
      {result.notes.map((n) => <p className="warning" key={n}>{n}</p>)}
      <div className="chips" role="group" aria-label="Filter by severity">
        {SEVERITIES.filter((s) => counts[s]).map((s) => (
          <button
            key={s} type="button" aria-pressed={active.has(s)}
            className={`chip ${active.has(s) ? 'on' : ''}`} style={{ borderColor: SEVERITY_COLORS[s] }}
            onClick={() => toggle(s)}
          >
            <b style={{ color: SEVERITY_COLORS[s] }}>{counts[s]}</b> {s}
          </button>
        ))}
        {result.findings.length > 0 && <button type="button" className="ghost" onClick={download}>Download JSON</button>}
      </div>
      {result.findings.length === 0 && (
        <p>No issues found by the enabled checks. This is not proof the site is secure.</p>
      )}
      {shown.map((f, i) => <FindingCard key={`${f.check}-${f.url}-${f.param}-${i}`} finding={f} />)}
    </section>
  );
}
