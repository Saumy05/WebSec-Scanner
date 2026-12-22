import json

import pytest

from tests.fixtures.vulnerable_app import Handler, VulnerableServer
from websec_scanner.checks.sqli import error_signature
from websec_scanner.cli import main
from websec_scanner.http import Client, is_loopback, require_authorization
from websec_scanner.report import to_html, to_json, to_text
from websec_scanner.scanner import scan


@pytest.fixture(scope="module")
def server():
    with VulnerableServer() as s:
        yield s


@pytest.fixture(scope="module")
def result(server):
    return scan(server.url, client=Client(delay=0))


def find(result, check, title_part=None):
    return [f for f in result.findings if f.check == check and (not title_part or title_part in f.title)]


def test_detects_reflected_xss_only_on_vulnerable_endpoints(result):
    xss = find(result, "xss")
    # /search reflects q directly; /user reflects input inside its verbose SQL error message.
    assert sorted(f.url.rsplit("/", 1)[1] for f in xss) == ["search", "user"]
    assert all(f.severity == "high" for f in xss)


def test_detects_error_based_sqli_only_on_vulnerable_endpoint(result):
    sqli = find(result, "sqli", "error-based")
    assert [f.url.rsplit("/", 1)[1] for f in sqli] == ["user"]
    assert sqli[0].severity == "critical"


def test_detects_boolean_based_sqli_when_errors_are_hidden(result):
    boolean = find(result, "sqli", "boolean-based")
    assert [f.url.rsplit("/", 1)[1] for f in boolean] == ["lookup"]
    assert boolean[0].param == "id"


def test_parameterized_endpoint_has_no_sqli_or_xss(result):
    assert not [f for f in result.findings if f.check in ("sqli", "xss") and "safe-" in f.url]


def test_csrf_flags_only_the_form_without_a_token(result):
    csrf = find(result, "csrf")
    assert sorted(f.url.rsplit("/", 1)[1] for f in csrf) == ["feedback", "login"]
    assert not any(f.url.endswith("/comment") for f in csrf)


def test_exposed_files_detected_and_soft_404_not_flagged(result):
    titles = {f.title for f in find(result, "exposure")}
    assert titles == {"Exposed .git repository", "Exposed .env file"}


def test_headers_and_cookies(result):
    titles = {f.title for f in find(result, "headers")}
    assert "Missing Content-Security-Policy" in titles
    assert "Technology version disclosed (Server)" in titles
    cookie = find(result, "cookies")
    assert cookie and cookie[0].param == "session" and "HttpOnly" in cookie[0].title


def test_post_forms_are_not_submitted_by_default(server):
    Handler.posts_received.clear()
    scan(server.url, client=Client(delay=0))
    assert Handler.posts_received == [], "scanner submitted a POST form without --include-post"


def test_include_post_finds_xss_in_post_form(server):
    r = scan(server.url, client=Client(delay=0), include_post=True, checks=["xss"])
    assert any(f.url.endswith("/feedback") and f.param == "msg" for f in r.findings)


def test_request_budget_stops_the_scan(server):
    r = scan(server.url, client=Client(delay=0, max_requests=5))
    assert r.requests == 5
    assert any("budget" in n for n in r.notes)


def test_findings_sorted_by_severity_and_deduplicated(result):
    ranks = ["info", "low", "medium", "high", "critical"]
    order = [ranks.index(f.severity) for f in result.findings]
    assert order == sorted(order, reverse=True)
    assert len({f.key for f in result.findings}) == len(result.findings)


def test_reports_render_and_html_escapes(result):
    assert "Findings:" in to_text(result)
    assert json.loads(to_json(result))["findings"]
    result.findings[0].evidence = "<script>alert(1)</script>"
    assert "<script>alert" not in to_html(result)


def test_sql_error_signatures():
    assert error_signature('near "\'": syntax error')
    assert error_signature("You have an error in your SQL syntax near")
    assert error_signature("ORA-00933: SQL command not properly ended")
    assert not error_signature("Welcome back, alice")


def test_authorization_gate():
    assert is_loopback("localhost") and is_loopback("127.0.0.1")
    require_authorization("http://127.0.0.1:8000/", authorized=False)  # local is always fine
    with pytest.raises(PermissionError):
        require_authorization("http://203.0.113.5/", authorized=False)
    require_authorization("http://203.0.113.5/", authorized=True)


def test_cli_refuses_remote_target_without_flag(capsys):
    assert main(["http://203.0.113.5/"]) == 2
    assert "--authorized" in capsys.readouterr().err


def test_cli_rejects_bad_url_and_unknown_check(capsys):
    assert main(["ftp://x"]) == 2
    assert main(["http://127.0.0.1/", "--checks", "nope"]) == 2


def test_cli_exit_code_and_reports(server, tmp_path, capsys):
    out = tmp_path / "r.html"
    js = tmp_path / "r.json"
    code = main([server.url, "--delay", "0", "--html", str(out), "--json", str(js)])
    assert code == 1  # critical/high findings present
    assert out.exists() and json.loads(js.read_text())["summary"]
    assert main([server.url, "--delay", "0", "--checks", "headers", "--fail-on", "critical"]) == 0
