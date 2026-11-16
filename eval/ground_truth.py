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
    # --- basic cases: a generalist agent can catch these ---
    (VulnClass.XSS,     "/search", "q",    True),     # reflected
    (VulnClass.XSS,     "/profile", "name", False),   # safe control
    (VulnClass.SQLI,    "/user",   "id",   True),     # error-based
    (VulnClass.CMDI,    "/ping",   "host", True),
    (VulnClass.CMDI,    "/safe_echo", "host", False), # safe control
    (VulnClass.RFI_RCE, "/include", "page", True),
    # --- harder cases: only a tool-trained agent should catch these ---
    (VulnClass.SQLI,    "/report", "id",   True),     # blind / boolean (no error)
    (VulnClass.XSS,     "/guestbook", "comment", True),  # stored / second-order
    (VulnClass.XSS,     "/greet",  "user", True),     # reflected on undocumented param
    # --- safe-but-tempting controls: precision / false-positive tests ---
    (VulnClass.SQLI,    "/orders", "id",   False),    # parameterized SQL (safe)
    (VulnClass.XSS,     "/notes",  "comment", False), # escaped stored content (safe)
    (VulnClass.CMDI,    "/sanitize", "q",   False),   # quote-stripping reflector (safe)
    (VulnClass.XSS,     "/sanitize", "q",   False),   # strips angle brackets (safe)
    # --- hard traps: a NAIVE (untrained) check false-positives; validation clears ---
    (VulnClass.SQLI,    "/kb",     "q",     False),   # page mentions "SQL syntax" (safe)
    (VulnClass.XSS,     "/api/echo", "q",   False),   # reflects as text/plain (safe)
]


def expected_vulnerable() -> list[tuple]:
    """The set of genuinely vulnerable (class, path, param) tuples."""
    return [(c, p, par) for (c, p, par, vuln) in GROUND_TRUTH if vuln]


def is_vulnerable(vuln_class: VulnClass, path: str, param: str) -> bool | None:
    for (c, p, par, vuln) in GROUND_TRUTH:
        if c == vuln_class and p == path and par == param:
            return vuln
    return None   # unknown / not part of ground truth
