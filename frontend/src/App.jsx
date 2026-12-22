import { useEffect, useRef, useState } from 'react';
import Report from './components/Report.jsx';
import ScanForm from './components/ScanForm.jsx';
import { getHealth, pollScan, startScan } from './lib/api.js';

export default function App() {
  const [health, setHealth] = useState(null);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const abort = useRef(null);

  useEffect(() => {
    getHealth().then(setHealth).catch((e) => { setHealth({ status: 'down' }); setError(e.message); });
    return () => abort.current?.abort();
  }, []);

  async function run(request) {
    abort.current?.abort();
    abort.current = new AbortController();
    setRunning(true);
    setError('');
    setResult(null);
    try {
      const { id } = await startScan(request);
      const job = await pollScan(id, { signal: abort.current.signal });
      if (job.status === 'failed') setError(job.error || 'The scan failed.');
      else setResult(job.result);
    } catch (e) {
      setError(e.message);
    } finally {
      setRunning(false);
    }
  }

  return (
    <main>
      <header>
        <h1>WebSec-Scanner</h1>
        <p className="tagline">OWASP-oriented web vulnerability scanner. Scan only systems you own or have written permission to test.</p>
      </header>
      <div className="grid">
        <ScanForm health={health?.status === 'ok' ? health : null} running={running} onStart={run} />
        <div className="col">
          {running && <div className="card"><p>Scanning… this can take a minute.</p><div className="progress" /></div>}
          {error && <p className="error card" role="alert">{error}</p>}
          {result && <Report result={result} />}
          {!result && !running && !error && <div className="card muted">Results will appear here.</div>}
        </div>
      </div>
    </main>
  );
}
