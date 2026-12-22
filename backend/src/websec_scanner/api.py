"""HTTP API: start scans and poll for results.   uvicorn websec_scanner.api:app --port 8000

Safety: this API only scans localhost unless the operator sets WEBSEC_ALLOW_REMOTE=1, and
even then every request must confirm authorization. Otherwise anyone who could reach the
API could use the server to probe third-party sites. One scan runs at a time.
"""
from __future__ import annotations

import os
import threading
import time
import uuid
from typing import Dict, List, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from . import __version__
from .http import Client, is_loopback
from .report import to_dict
from .scanner import CHECKS, scan

MAX_STORED_JOBS = 25
CORS_ORIGINS = [o.strip() for o in os.getenv(
    "WEBSEC_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]

app = FastAPI(title="WebSec-Scanner API", version=__version__)
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["GET", "POST"], allow_headers=["*"])


class ScanRequest(BaseModel):
    url: str = Field(max_length=2048)
    authorized: bool = False
    checks: Optional[List[str]] = None
    max_pages: int = Field(30, ge=1, le=100)
    include_post: bool = False
    ports: bool = False


class JobStore:
    def __init__(self) -> None:
        self._jobs: Dict[str, dict] = {}
        self._lock = threading.Lock()

    def running(self) -> bool:
        with self._lock:
            return any(j["status"] == "running" for j in self._jobs.values())

    def create(self, target: str) -> str:
        job_id = uuid.uuid4().hex[:12]
        with self._lock:
            if len(self._jobs) >= MAX_STORED_JOBS:  # evict the oldest finished job
                done = sorted((j["created"], i) for i, j in self._jobs.items() if j["status"] != "running")
                if done:
                    del self._jobs[done[0][1]]
            self._jobs[job_id] = {"id": job_id, "status": "running", "target": target,
                                  "created": time.time(), "result": None, "error": None}
        return job_id

    def update(self, job_id: str, **fields) -> None:
        with self._lock:
            self._jobs[job_id].update(fields)

    def get(self, job_id: str) -> Optional[dict]:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None


jobs = JobStore()


def _validate_target(req: ScanRequest) -> None:
    parsed = urlparse(req.url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(422, "URL must start with http:// or https://")
    if is_loopback(parsed.hostname):
        return
    if os.getenv("WEBSEC_ALLOW_REMOTE") != "1":
        raise HTTPException(403, "This server only scans localhost. The operator can enable remote "
                                 "scanning with WEBSEC_ALLOW_REMOTE=1.")
    if not req.authorized:
        raise HTTPException(403, "Confirm you have permission to test this target (authorized=true).")


def _run(job_id: str, req: ScanRequest, checks: List[str]) -> None:
    try:
        result = scan(req.url, client=Client(delay=0.2), checks=checks, max_pages=req.max_pages,
                      include_post=req.include_post, scan_ports=req.ports)
        jobs.update(job_id, status="done", result=to_dict(result))
    except Exception as exc:  # report any failure to the client instead of losing the job
        jobs.update(job_id, status="failed", error=f"{type(exc).__name__}: {exc}")


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "checks": list(CHECKS),
            "remote_scanning": os.getenv("WEBSEC_ALLOW_REMOTE") == "1"}


@app.post("/api/scans", status_code=202)
def start_scan(req: ScanRequest):
    _validate_target(req)
    checks = req.checks or list(CHECKS)
    unknown = [c for c in checks if c not in CHECKS]
    if unknown:
        raise HTTPException(422, f"Unknown check(s): {', '.join(unknown)}")
    if jobs.running():
        raise HTTPException(429, "A scan is already running. Wait for it to finish.")
    job_id = jobs.create(req.url)
    threading.Thread(target=_run, args=(job_id, req, checks), daemon=True).start()
    return {"id": job_id, "status": "running"}


@app.get("/api/scans/{job_id}")
def get_scan(job_id: str):
    job = jobs.get(job_id)
    if job is None:
        raise HTTPException(404, "Unknown scan id.")
    return job
