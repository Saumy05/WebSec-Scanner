import { useState } from 'react';
import { isLocalUrl } from '../lib/severity.js';

const CHECK_LABELS = {
  headers: 'Headers & cookies', csrf: 'CSRF tokens', exposure: 'Exposed files',
  xss: 'Reflected XSS', sqli: 'SQL injection', ports: 'Risky open ports',
};

export default function ScanForm({ health, running, onStart }) {
  const allChecks = health?.checks ?? Object.keys(CHECK_LABELS);
  const [url, setUrl] = useState('http://localhost:8080/');
  const [checks, setChecks] = useState(() => new Set(allChecks.filter((c) => c !== 'ports')));
  const [maxPages, setMaxPages] = useState(30);
  const [includePost, setIncludePost] = useState(false);
  const [authorized, setAuthorized] = useState(false);

  const local = isLocalUrl(url);
  const remoteBlocked = !local && health && !health.remote_scanning;
  const canStart = url.trim() && !running && !remoteBlocked && (local || authorized);

  const toggle = (c) => setChecks((prev) => {
    const next = new Set(prev);
    next.has(c) ? next.delete(c) : next.add(c);
    return next;
  });

  function submit(e) {
    e.preventDefault();
    const selected = allChecks.filter((c) => checks.has(c));
    onStart({
      url: url.trim(), authorized: local ? false : authorized, checks: selected.filter((c) => c !== 'ports'),
      max_pages: Number(maxPages), include_post: includePost, ports: checks.has('ports'),
    });
  }

  return (
    <form className="card" onSubmit={submit}>
      <h2>New scan</h2>
      <label htmlFor="url">Target URL</label>
      <input id="url" type="url" required value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://staging.example.com/" />

      <fieldset>
        <legend>Checks</legend>
        <div className="checks">
          {allChecks.map((c) => (
            <label key={c} className="inline">
              <input type="checkbox" checked={checks.has(c)} onChange={() => toggle(c)} /> {CHECK_LABELS[c] ?? c}
            </label>
          ))}
        </div>
      </fieldset>

      <label htmlFor="pages">Max pages to crawl</label>
      <input id="pages" type="number" min="1" max="100" value={maxPages} onChange={(e) => setMaxPages(e.target.value)} />

      <label className="inline">
        <input type="checkbox" checked={includePost} onChange={(e) => setIncludePost(e.target.checked)} />
        Also test POST forms
      </label>
      {includePost && <p className="warning">This submits test data to the target's forms and may create records.</p>}

      {remoteBlocked && (
        <p className="error" role="alert">
          This server only scans localhost. The operator can enable remote scanning with <code>WEBSEC_ALLOW_REMOTE=1</code>.
        </p>
      )}
      {!local && !remoteBlocked && (
        <label className="inline confirm">
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          I own this system or have written permission to test it.
        </label>
      )}
      <button className="primary" type="submit" disabled={!canStart}>{running ? 'Scanning…' : 'Start scan'}</button>
    </form>
  );
}
