"""Structured types shared across subagents and the evaluator.

Keeping findings structured (rather than free text) is what makes the project
*measurable* — the evaluation harness compares these objects to ground truth.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class VulnClass(str, Enum):
    XSS = "xss"
    SQLI = "sqli"
    CMDI = "cmdi"
    RFI_RCE = "rfi_rce"
    RECON = "recon"           # informational, not a vulnerability
    NONE = "none"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"   # proven (e.g. canary echoed, oracle triggered)
    SUSPECTED = "suspected"   # evidence present, needs more testing
    CLEARED = "cleared"       # tested and found not vulnerable


@dataclass
class Evidence:
    """A single observation that supports (or refutes) a finding."""
    source: str               # which tool/subagent produced it
    request: str = ""         # what was sent (probe, command line, URL)
    response_excerpt: str = ""  # relevant slice of the response/output
    note: str = ""


@dataclass
class Finding:
    vuln_class: VulnClass
    url: str
    parameter: str = ""
    confidence: Confidence = Confidence.SUSPECTED
    evidence: list[Evidence] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["vuln_class"] = self.vuln_class.value
        d["confidence"] = self.confidence.value
        return d


@dataclass
class Target:
    base_url: str
    host: str
    # Attack surface discovered during recon: list of (url, param) pairs and
    # open ports/services. Specialists read from here.
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    services: list[dict[str, Any]] = field(default_factory=list)
