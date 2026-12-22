"""HTTP client with a rate limit and a hard request budget."""
from __future__ import annotations

import ipaddress
import socket
import time
from typing import Optional
from urllib.parse import urlparse

import requests

USER_AGENT = "WebSec-Scanner/1.0 (authorized security testing)"


class BudgetExceeded(Exception):
    """The scan used up its request budget."""


class Client:
    def __init__(self, delay: float = 0.1, timeout: float = 8.0,
                 max_requests: int = 500, verify: bool = True):
        self.delay, self.timeout, self.max_requests = delay, timeout, max_requests
        self.requests_made = 0
        self._last = 0.0
        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT
        self.session.verify = verify

    def request(self, method: str, url: str, **kwargs) -> Optional[requests.Response]:
        """Send one request; returns None on network errors."""
        if self.requests_made >= self.max_requests:
            raise BudgetExceeded(f"request budget of {self.max_requests} reached")
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self.requests_made += 1
        self._last = time.monotonic()
        try:
            return self.session.request(method, url, timeout=self.timeout, **kwargs)
        except requests.RequestException:
            return None

    def get(self, url: str, **kw):
        return self.request("GET", url, **kw)


def is_loopback(host: str) -> bool:
    """True only if every address the host resolves to is loopback."""
    if host in ("localhost", ""):
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    try:
        return all(ipaddress.ip_address(i[4][0]).is_loopback for i in infos)
    except ValueError:
        return False


def require_authorization(url: str, authorized: bool) -> None:
    """Refuse non-local targets unless the user explicitly confirmed permission."""
    host = urlparse(url).hostname or ""
    if not is_loopback(host) and not authorized:
        raise PermissionError(
            f"{host} is not a local address. Only scan systems you own or have written "
            "permission to test; re-run with --authorized to confirm."
        )
