"""Opt-in TCP connect check for risky services exposed on the target host (OWASP A05).

Connects only to the target's own hostname, on a short fixed list of ports.
"""
from __future__ import annotations

import socket
from typing import List
from urllib.parse import urlparse

from ..models import Finding

RISKY_PORTS = {
    21: ("FTP", "high"), 23: ("Telnet", "critical"), 3306: ("MySQL", "high"),
    5432: ("PostgreSQL", "high"), 6379: ("Redis", "critical"), 27017: ("MongoDB", "critical"),
    11211: ("Memcached", "high"), 9200: ("Elasticsearch", "high"), 3389: ("RDP", "high"),
}


def port_open(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def run(ctx) -> List[Finding]:
    if not ctx.scan_ports:
        return []
    host = urlparse(ctx.start_url).hostname
    findings: List[Finding] = []
    for port, (name, sev) in RISKY_PORTS.items():
        if port_open(host, port):
            findings.append(Finding(
                "ports", f"{name} port {port} reachable", sev, f"{host}:{port}",
                f"TCP connection to {host}:{port} succeeded.",
                f"Do not expose {name} to untrusted networks; bind it to localhost or restrict it with a firewall.",
                "A05:2021 Security Misconfiguration"))
    return findings
