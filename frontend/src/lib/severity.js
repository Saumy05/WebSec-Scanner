// Severity ordering, colours and helpers (must match backend/src/websec_scanner/models.py).
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_COLORS = {
  critical: '#b91c1c', high: '#c2410c', medium: '#a16207', low: '#1d4ed8', info: '#52525b',
};

export const rank = (sev) => {
  const i = SEVERITIES.indexOf(sev);
  return i === -1 ? SEVERITIES.length : i;
};

/** Most severe first; ties keep the backend's order. */
export const sortFindings = (findings = []) => [...findings].sort((a, b) => rank(a.severity) - rank(b.severity));

/** Findings whose severity is in `active` (a Set). An empty set means "show everything". */
export const filterFindings = (findings = [], active = new Set()) =>
  active.size === 0 ? findings : findings.filter((f) => active.has(f.severity));

export const countBySeverity = (findings = []) =>
  findings.reduce((acc, f) => ({ ...acc, [f.severity]: (acc[f.severity] ?? 0) + 1 }), {});

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/** True when the URL points at this machine, so no authorization confirmation is needed. */
export function isLocalUrl(value) {
  try {
    const host = new URL(value).hostname;
    return LOCAL_HOSTS.has(host) || host.endsWith('.localhost') || /^127\./.test(host);
  } catch {
    return false;
  }
}
