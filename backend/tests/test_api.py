import time

import pytest
from fastapi.testclient import TestClient

from tests.fixtures.vulnerable_app import VulnerableServer
from websec_scanner import api

client = TestClient(api.app)


@pytest.fixture(scope="module")
def server():
    with VulnerableServer() as s:
        yield s


def wait_done(job_id, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        job = client.get(f"/api/scans/{job_id}").json()
        if job["status"] != "running":
            return job
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def test_health_lists_checks_and_remote_flag(monkeypatch):
    monkeypatch.delenv("WEBSEC_ALLOW_REMOTE", raising=False)
    body = client.get("/api/health").json()
    assert body["status"] == "ok" and "sqli" in body["checks"] and body["remote_scanning"] is False


def test_scan_roundtrip_finds_vulnerabilities(server):
    r = client.post("/api/scans", json={"url": server.url, "max_pages": 10})
    assert r.status_code == 202
    job = wait_done(r.json()["id"])
    assert job["status"] == "done" and job["error"] is None
    kinds = {f["check"] for f in job["result"]["findings"]}
    assert {"sqli", "xss", "csrf", "headers", "exposure"} <= kinds
    assert job["result"]["summary"]["critical"] >= 1


def test_single_check_selection(server):
    job = wait_done(client.post("/api/scans", json={"url": server.url, "checks": ["headers"]}).json()["id"])
    assert {f["check"] for f in job["result"]["findings"]} <= {"headers", "cookies"}


def test_remote_targets_refused_by_default(monkeypatch):
    monkeypatch.delenv("WEBSEC_ALLOW_REMOTE", raising=False)
    r = client.post("/api/scans", json={"url": "http://203.0.113.5/", "authorized": True})
    assert r.status_code == 403 and "localhost" in r.json()["detail"]


def test_remote_needs_operator_flag_and_confirmation(monkeypatch):
    monkeypatch.setenv("WEBSEC_ALLOW_REMOTE", "1")
    r = client.post("/api/scans", json={"url": "http://203.0.113.5/"})
    assert r.status_code == 403 and "permission" in r.json()["detail"]


@pytest.mark.parametrize("payload,code", [
    ({"url": "ftp://x"}, 422), ({"url": "not a url"}, 422),
    ({"url": "http://127.0.0.1/", "checks": ["nope"]}, 422),
    ({"url": "http://127.0.0.1/", "max_pages": 0}, 422), ({}, 422),
])
def test_validation(payload, code):
    assert client.post("/api/scans", json=payload).status_code == code


def test_unknown_job_is_404():
    assert client.get("/api/scans/doesnotexist").status_code == 404


def test_only_one_scan_at_a_time(server):
    job_id = api.jobs.create("http://127.0.0.1:1/")  # simulate a running scan
    try:
        assert client.post("/api/scans", json={"url": server.url}).status_code == 429
    finally:
        api.jobs.update(job_id, status="done")


def test_unreachable_target_completes_with_a_note():
    r = client.post("/api/scans", json={"url": "http://127.0.0.1:9/"})
    job = wait_done(r.json()["id"])
    assert job["status"] == "done" and job["result"]["pages"] == 0 and job["result"]["notes"]
