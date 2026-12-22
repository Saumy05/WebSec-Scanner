// Client for the FastAPI backend. In dev, Vite proxies /api to localhost:8000;
// in production set VITE_API_URL to the backend's origin.
const BASE = import.meta.env?.VITE_API_URL ?? '';

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function request(path, options) {
  let res;
  try {
    res = await fetch(BASE + path, options);
  } catch {
    throw new ApiError('Cannot reach the backend. Is it running on port 8000?', 0);
  }
  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = await res.json();
      message = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch { /* keep statusText */ }
    throw new ApiError(message, res.status);
  }
  return res.json();
}

export const getHealth = () => request('/api/health');

export const startScan = (body) =>
  request('/api/scans', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

export const getScan = (id) => request(`/api/scans/${id}`);

/**
 * Poll a scan until it finishes. Resolves with the final job, or rejects on timeout / abort.
 * `sleep` is injectable so tests don't wait.
 */
export async function pollScan(id, { intervalMs = 1000, timeoutMs = 300000, signal, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (signal?.aborted) throw new ApiError('Cancelled.', 0);
    const job = await getScan(id);
    if (job.status !== 'running') return job;
    if (Date.now() > deadline) throw new ApiError('The scan took too long to finish.', 0);
    await sleep(intervalMs);
  }
}
