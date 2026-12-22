"""Same-origin crawler that collects pages, forms and injection points."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple
from urllib.parse import parse_qsl, urldefrag, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .http import Client
from .models import Form, FormInput, InjectionPoint

_SKIP_INPUT_TYPES = {"submit", "button", "image", "reset", "file"}


@dataclass
class CrawlResult:
    pages: Dict[str, requests.Response] = field(default_factory=dict)
    forms: List[Form] = field(default_factory=list)

    def injection_points(self, include_post: bool = False) -> List[InjectionPoint]:
        """Distinct places input reaches the server. POST forms only on request."""
        seen: Set[Tuple] = set()
        points: List[InjectionPoint] = []

        def add(p: InjectionPoint) -> None:
            key = (p.method, p.url, tuple(sorted(p.params)))
            if p.params and key not in seen:
                seen.add(key)
                points.append(p)

        for url in self.pages:
            parsed = urlparse(url)
            params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            add(InjectionPoint("query", parsed._replace(query="", fragment="").geturl(), "GET", params))
        for f in self.forms:
            if f.method == "POST" and not include_post:
                continue
            params = {i.name: i.value for i in f.inputs if i.type not in _SKIP_INPUT_TYPES and i.name}
            add(InjectionPoint("form", urldefrag(f.action)[0].split("?")[0], f.method, params))
        return points


def _extract_forms(page_url: str, soup: BeautifulSoup) -> List[Form]:
    forms = []
    for el in soup.find_all("form"):
        method = (el.get("method") or "GET").upper()
        action = urljoin(page_url, el.get("action") or page_url)
        inputs = []
        for inp in el.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            itype = (inp.get("type") or ("textarea" if inp.name == "textarea" else "text")).lower()
            value = inp.get("value") or ("test" if itype in ("text", "textarea", "search", "") else "")
            if itype == "password":
                value = "Passw0rd!"
            elif itype == "email":
                value = "test@example.com"
            elif itype in ("number", "range"):
                value = inp.get("value") or "1"
            inputs.append(FormInput(name=name, type=itype, value=value))
        forms.append(Form(page_url=page_url, action=action, method=method if method in ("GET", "POST") else "GET", inputs=inputs))
    return forms


def crawl(client: Client, start_url: str, max_pages: int = 30, max_depth: int = 3) -> CrawlResult:
    origin = urlparse(start_url).netloc
    result = CrawlResult()
    queue = deque([(start_url, 0)])
    visited: Set[str] = set()
    while queue and len(result.pages) < max_pages:
        url, depth = queue.popleft()
        url = urldefrag(url)[0]
        if url in visited:
            continue
        visited.add(url)
        resp = client.get(url)
        if resp is None:
            continue
        result.pages[resp.url if urlparse(resp.url).netloc == origin else url] = resp
        if "html" not in resp.headers.get("Content-Type", "").lower():
            continue
        soup = BeautifulSoup(resp.text, "html.parser")
        result.forms.extend(_extract_forms(resp.url, soup))
        if depth >= max_depth:
            continue
        for a in soup.find_all("a", href=True):
            link = urldefrag(urljoin(resp.url, a["href"]))[0]
            p = urlparse(link)
            if p.scheme in ("http", "https") and p.netloc == origin and link not in visited:
                queue.append((link, depth + 1))
    return result
