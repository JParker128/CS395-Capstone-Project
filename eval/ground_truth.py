"""Ground truth for the controlled lab.

Each entry is the expected verdict for a (vuln_class, path, param). The harness
scores confirmed findings against this: true/false positives, misses, and
classification accuracy.

20 planted vulnerabilities + safe controls. 10 of the vulnerabilities are
"basic" (a generalist catches them); 10 are "advanced" (stored XSS, hidden
parameters, blind SQLi) and need a tool-augmented agent. Several safe endpoints
are engineered to tempt a naive check into a false positive.
"""
from __future__ import annotations

from agent.schema import VulnClass

GROUND_TRUTH = [
    # ===== 20 PLANTED VULNERABILITIES =====
    # --- basic: both untrained and tool-augmented catch these (10) ---
    (VulnClass.XSS,     "/search",  "q",    True),   # reflected
    (VulnClass.XSS,     "/comment", "text", True),   # reflected
    (VulnClass.SQLI,    "/user",    "id",   True),   # error-based
    (VulnClass.SQLI,    "/lookup",  "id",   True),   # error-based
    (VulnClass.CMDI,    "/ping",    "host", True),
    (VulnClass.CMDI,    "/exec",    "cmd",  True),
    (VulnClass.CMDI,    "/dns",     "host", True),
    (VulnClass.CMDI,    "/backup",  "name", True),
    (VulnClass.RFI_RCE, "/include", "page", True),
    (VulnClass.RFI_RCE, "/load",    "page", True),
    # --- advanced: only a tool-augmented agent catches these (10) ---
    (VulnClass.XSS,     "/guestbook", "comment", True),  # stored
    (VulnClass.XSS,     "/feedback",  "msg",     True),  # stored
    (VulnClass.XSS,     "/journal",   "entry",   True),  # stored
    (VulnClass.XSS,     "/greet",   "user",   True),  # reflected, undocumented param
    (VulnClass.XSS,     "/welcome", "name",   True),  # reflected, undocumented param
    (VulnClass.XSS,     "/hello",   "search", True),  # reflected, undocumented param
    (VulnClass.SQLI,    "/report",  "id",    True),   # blind / boolean
    (VulnClass.SQLI,    "/account", "id",    True),   # blind / boolean
    (VulnClass.SQLI,    "/stats",   "id",    True),   # blind / boolean
    (VulnClass.SQLI,    "/metrics", "id",    True),   # blind / boolean

    # ===== SAFE CONTROLS =====
    # --- traps: a NAIVE (untrained) check false-positives; validation clears ---
    (VulnClass.XSS,     "/api/echo",    "q", False),  # reflects as text/plain
    (VulnClass.XSS,     "/api/status",  "q", False),  # reflects as text/plain
    (VulnClass.XSS,     "/api/version", "q", False),  # reflects as text/plain
    (VulnClass.SQLI,    "/kb",   "q", False),         # mentions "SQL syntax"
    (VulnClass.SQLI,    "/docs", "q", False),         # mentions "SQL syntax"
    (VulnClass.SQLI,    "/help", "q", False),         # mentions "SQL syntax"
    (VulnClass.CMDI,    "/sanitize", "q", False),     # strips metacharacters
    (VulnClass.CMDI,    "/filter",   "q", False),     # strips metacharacters
    # --- genuinely safe (both agents clear) ---
    (VulnClass.XSS,     "/profile",  "name",    False),  # escaped reflection
    (VulnClass.SQLI,    "/orders",   "id",      False),  # parameterized
    (VulnClass.XSS,     "/notes",    "comment", False),  # escaped stored
    (VulnClass.CMDI,    "/safe_echo", "host",   False),  # no shell
]


def expected_vulnerable() -> list[tuple]:
    """The genuinely vulnerable (class, path, param) tuples."""
    return [(c, p, par) for (c, p, par, vuln) in GROUND_TRUTH if vuln]


def is_vulnerable(vuln_class: VulnClass, path: str, param: str) -> bool | None:
    for (c, p, par, vuln) in GROUND_TRUTH:
        if c == vuln_class and p == path and par == param:
            return vuln
    return None   # unknown / not part of ground truth
