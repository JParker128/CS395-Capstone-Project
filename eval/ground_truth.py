"""Ground truth for the controlled lab.

Each entry is the *expected* verdict for a (vuln_class, path, param). The harness
compares the agent's confirmed findings against this to compute true positives,
false positives, misses, and classification accuracy — the measurements named in
the proposal's evaluation section.

`vulnerable=True`  -> a confirmed finding here is a true positive.
`vulnerable=False` -> a confirmed finding here is a false positive (safe control).
"""
from __future__ import annotations

from agent.schema import VulnClass

GROUND_TRUTH = [
    # (vuln_class, path, param, vulnerable?)
    (VulnClass.XSS,     "/search", "q",    True),
    (VulnClass.XSS,     "/profile", "name", False),   # safe control
    (VulnClass.SQLI,    "/user",   "id",   True),
    (VulnClass.CMDI,    "/ping",   "host", True),
    (VulnClass.CMDI,    "/safe_echo", "host", False), # safe control
    (VulnClass.RFI_RCE, "/include", "page", True),
]


def expected_vulnerable() -> list[tuple]:
    """The set of genuinely vulnerable (class, path, param) tuples."""
    return [(c, p, par) for (c, p, par, vuln) in GROUND_TRUTH if vuln]


def is_vulnerable(vuln_class: VulnClass, path: str, param: str) -> bool | None:
    for (c, p, par, vuln) in GROUND_TRUTH:
        if c == vuln_class and p == path and par == param:
            return vuln
    return None   # unknown / not part of ground truth
