"""INTENTIONALLY VULNERABLE test fixture. Binds to 127.0.0.1 only. Never deploy this.

It gives the scanner known-bad and known-good endpoints to be tested against:

  /search?q=      reflects input unescaped              -> XSS
  /safe-search    reflects input HTML-escaped           -> no finding
  /user?id=       string-concatenated SQL, shows errors -> SQLi, plus XSS (the error text echoes input)
  /lookup?id=     concatenated SQL, errors hidden       -> SQLi (boolean-based only)
  /safe-user?id=  parameterized SQL, generic errors     -> no finding
  /feedback (POST) reflects input unescaped             -> XSS (only with include_post)
  /login (form)   POST without CSRF token               -> CSRF finding
  /comment (form) POST with CSRF token                  -> no CSRF finding
  /.git/HEAD /.env  readable                            -> exposure
"""
from __future__ import annotations

import html
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = """<!DOCTYPE html><html><head><title>Test Shop</title></head><body>
<h1>Test Shop</h1>
<a href="/search?q=shoes">search</a> <a href="/safe-search?q=shoes">safe search</a>
<a href="/user?id=1">user</a> <a href="/lookup?id=1">lookup</a> <a href="/safe-user?id=1">safe user</a>
<form method="POST" action="/login"><input name="username"><input type="password" name="password"><input type="submit"></form>
<form method="POST" action="/comment"><input type="hidden" name="csrf_token" value="abc123"><input name="text"><input type="submit"></form>
<form method="POST" action="/feedback"><input name="msg"><input type="submit"></form>
</body></html>"""


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE users (id TEXT, name TEXT)")
    db.executemany("INSERT INTO users VALUES (?, ?)", [("1", "alice"), ("2", "bob")])
    return db


class Handler(BaseHTTPRequestHandler):
    db = make_db()
    lock = threading.Lock()
    posts_received = []  # lets tests assert what was (not) submitted

    def log_message(self, *args):
        pass

    def _send(self, body: str, status: int = 200, ctype: str = "text/html; charset=utf-8", headers=None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/":
            return self._send(PAGE, headers={"Set-Cookie": "session=abc123; Path=/", "Server": "TestServer/2.4.1"})
        if url.path == "/search":
            return self._send(f"<html><body>Results for: {q.get('q', [''])[0]}</body></html>")
        if url.path == "/safe-search":
            return self._send(f"<html><body>Results for: {html.escape(q.get('q', [''])[0])}</body></html>")
        if url.path == "/user":
            uid = q.get("id", [""])[0]
            try:
                with self.lock:
                    rows = self.db.execute(f"SELECT name FROM users WHERE id = '{uid}'").fetchall()
            except sqlite3.Error as exc:
                return self._send(f"<html><body>Database error: sqlite3.OperationalError: {exc}</body></html>", 500)
            return self._send(f"<html><body>User: {rows[0][0] if rows else 'not found'}</body></html>")
        if url.path == "/lookup":
            uid = q.get("id", [""])[0]
            try:
                with self.lock:
                    rows = self.db.execute(f"SELECT name FROM users WHERE id = '{uid}'").fetchall()
            except sqlite3.Error:
                rows = []  # errors swallowed: no signature for the error-based check to see
            return self._send(f"<html><body>User: {'found ' + rows[0][0] if rows else 'not found'}</body></html>")
        if url.path == "/safe-user":
            uid = q.get("id", [""])[0]
            with self.lock:
                rows = self.db.execute("SELECT name FROM users WHERE id = ?", (uid,)).fetchall()
            return self._send(f"<html><body>User: {html.escape(rows[0][0]) if rows else 'not found'}</body></html>")
        if url.path == "/.git/HEAD":
            return self._send("ref: refs/heads/main\n", ctype="text/plain")
        if url.path == "/.env":
            return self._send("DB_PASSWORD=hunter2\nSECRET_KEY=abc\n", ctype="text/plain")
        return self._send("<html><body>Not found</body></html>", 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = parse_qs(self.rfile.read(length).decode())
        Handler.posts_received.append((self.path, body))
        if self.path == "/feedback":
            return self._send(f"<html><body>Thanks: {body.get('msg', [''])[0]}</body></html>")
        return self._send("<html><body>OK</body></html>")


class VulnerableServer:
    def __init__(self, port: int = 0):
        """``port=0`` picks a free port (used by the tests); pass a number for a stable URL."""
        self.httpd = HTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/"

    def __enter__(self):
        Handler.posts_received.clear()
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
