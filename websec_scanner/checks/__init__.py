"""Security checks. Each module exposes ``run(ctx) -> list[Finding]``."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlencode

import requests

from ..crawler import CrawlResult
from ..http import Client
from ..models import InjectionPoint


@dataclass
class Context:
    client: Client
    start_url: str
    crawl: CrawlResult
    include_post: bool = False
    scan_ports: bool = False
    points: List[InjectionPoint] = field(default_factory=list)


def inject(client: Client, point: InjectionPoint, param: str, value: str) -> Optional[requests.Response]:
    """Send ``value`` in ``param`` while keeping the point's other defaults."""
    data: Dict[str, str] = dict(point.params)
    data[param] = value
    if point.method == "POST":
        return client.request("POST", point.url, data=data)
    return client.get(point.url + "?" + urlencode(data))
