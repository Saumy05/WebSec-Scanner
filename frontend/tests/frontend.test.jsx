import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderToString } from 'react-dom/server';
import { ApiError, getHealth, pollScan, startScan } from '../src/lib/api.js';
import { FindingCard } from '../src/components/Report.jsx';
import Report from '../src/components/Report.jsx';
import ScanForm from '../src/components/ScanForm.jsx';
import { countBySeverity, filterFindings, isLocalUrl, rank, sortFindings } from '../src/lib/severity.js';

// React's server renderer separates adjacent text nodes with <!-- --> markers.
const render = (el) => renderToString(el).replaceAll('<!-- -->', '');

const F = (severity, title = severity) => ({ check: 'x', title, severity, url: 'http://t/', evidence: 'e', recommendation: 'r', owasp: 'A03', param: null });

describe('severity helpers', () => {
  it('ranks and sorts most severe first', () => {
    expect(rank('critical')).toBeLessThan(rank('low'));
    expect(sortFindings([F('low'), F('critical'), F('medium')]).map((f) => f.severity)).toEqual(['critical', 'medium', 'low']);
  });
  it('filters by an active set and shows everything when empty', () => {
    const all = [F('high'), F('low')];
    expect(filterFindings(all, new Set(['high']))).toHaveLength(1);
    expect(filterFindings(all, new Set())).toHaveLength(2);
  });
  it('counts by severity', () => {
    expect(countBySeverity([F('high'), F('high'), F('low')])).toEqual({ high: 2, low: 1 });
  });
  it('recognises local URLs only', () => {
    ['http://localhost:3000/', 'http://127.0.0.1:8080', 'http://[::1]:80/', 'http://app.localhost/'].forEach((u) => expect(isLocalUrl(u)).toBe(true));
    ['https://example.com', 'http://203.0.113.5/', 'http://localhost.evil.com/', 'nonsense'].forEach((u) => expect(isLocalUrl(u)).toBe(false));
  });
});

describe('api client', () => {
  afterEach(() => vi.unstubAllGlobals());
  const ok = (body) => ({ ok: true, json: async () => body });

  it('polls until the scan is no longer running', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(ok({ status: 'running' }))
      .mockResolvedValueOnce(ok({ status: 'running' }))
      .mockResolvedValueOnce(ok({ status: 'done', result: { findings: [] } }));
    vi.stubGlobal('fetch', fetchMock);
    const job = await pollScan('abc', { sleep: async () => {} });
    expect(job.status).toBe('done');
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
  it('stops polling when aborted', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(ok({ status: 'running' })));
    const c = new AbortController();
    c.abort();
    await expect(pollScan('abc', { signal: c.signal, sleep: async () => {} })).rejects.toThrow(/Cancelled/);
  });
  it('gives up after the timeout', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(ok({ status: 'running' })));
    await expect(pollScan('abc', { timeoutMs: -1, sleep: async () => {} })).rejects.toThrow(/too long/);
  });
  it('surfaces backend errors and unreachable servers', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 403, statusText: 'Forbidden', json: async () => ({ detail: 'only scans localhost' }) }));
    await expect(startScan({ url: 'http://x' })).rejects.toMatchObject({ message: 'only scans localhost', status: 403 });
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('fail')));
    const err = await getHealth().catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toMatch(/Cannot reach/);
  });
});

describe('components', () => {
  it('renders a finding and escapes hostile content from the scanned site', () => {
    const html = render(<FindingCard finding={{ ...F('high', '<img src=x onerror=alert(1)>'), param: 'q' }} />);
    expect(html).toMatch(/high/);
    expect(html).not.toMatch(/<img src=x/);
    expect(html).toMatch(/parameter <code>q<\/code>/);
  });
  it('renders the report with severity counts and notes', () => {
    const html = render(<Report result={{ target: 'http://t/', pages: 3, input_points: 2, requests: 40, notes: ['Scan stopped early'], findings: [F('critical'), F('low')] }} />);
    expect(html).toMatch(/3 pages/);
    expect(html).toMatch(/Scan stopped early/);
    expect(html).toMatch(/Download JSON/);
  });
  it('says so when nothing is found, without claiming the site is secure', () => {
    const html = render(<Report result={{ target: 't', pages: 1, input_points: 0, requests: 5, notes: [], findings: [] }} />);
    expect(html).toMatch(/not proof the site is secure/);
  });
  it('enables Start for the default local target', () => {
    const html = render(<ScanForm health={{ checks: ['headers', 'xss'], remote_scanning: false }} running={false} onStart={() => {}} />);
    expect(html).toMatch(/<button[^>]*type="submit"[^>]*>Start scan<\/button>/);
    expect(html).not.toMatch(/disabled/);
    expect(html).not.toMatch(/written permission to test it/); // no confirmation needed for localhost
  });
  it('disables the button and says Scanning while a scan runs', () => {
    const html = render(<ScanForm health={{ checks: ['headers'], remote_scanning: false }} running onStart={() => {}} />);
    expect(html).toMatch(/disabled=""[^>]*>Scanning…/);
  });
});
