"""Shared data models."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    url: str
    evidence: str
    recommendation: str
    owasp: str
    param: Optional[str] = None

    @property
    def key(self):
        return (self.check, self.title, self.url, self.param)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FormInput:
    name: str
    type: str = "text"
    value: str = ""


@dataclass
class Form:
    page_url: str
    action: str
    method: str  # GET or POST
    inputs: List[FormInput] = field(default_factory=list)


@dataclass
class InjectionPoint:
    """A place user input reaches the server: a query string or a form."""

    kind: str  # "query" or "form"
    url: str  # URL without query string (for forms: the action URL)
    method: str  # GET or POST
    params: Dict[str, str]  # parameter name -> default value

    @property
    def label(self) -> str:
        return f"{self.method} {self.url}"
