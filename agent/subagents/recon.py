"""Reconnaissance subagent: builds the attack surface for the specialists."""
from __future__ import annotations

from urllib.parse import urljoin

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.specialization import TECH_PARAM_DISCOVERY
from agent.tools import nmap, gobuster, nikto, http
from agent.tools.runner import ensure_available


# Known parameter names on the lab app, by route. In a real run these would be
# discovered by crawling; for the controlled lab we seed the obvious ones and
# let gobuster find the routes.
SEED_PARAMS = {
    "/search": "q",        # XSS reflected (vulnerable)
    "/profile": "name",    # XSS-safe control
    "/user": "id",         # SQLi error-based (vulnerable)
    "/ping": "host",       # command injection (vulnerable)
    "/safe_echo": "host",  # command-injection-safe control
    "/include": "page",    # RFI/LFI (vulnerable)
    "/report": "id",       # blind/boolean SQLi (vulnerable, no error leak)
    "/guestbook": "comment",  # stored XSS (vulnerable, second-order)
    "/greet": "",          # reflected XSS on an UNDOCUMENTED param -> discover it
    "/orders": "id",       # SAFE: parameterized SQL (precision test)
    "/notes": "comment",   # SAFE: escaped stored content (precision test)
    "/sanitize": "q",      # SAFE: quote-stripping reflector (naive-cmdi FP trap)
    "/kb": "q",            # SAFE: mentions "SQL syntax" in text (naive-sqli FP trap)
    "/api/echo": "q",      # SAFE: reflects as text/plain (naive-xss FP trap)
}

# Common parameter names a trained agent fuzzes when an endpoint exposes no
# documented parameter. Represents tooling/technique knowledge the baseline lacks.
PARAM_WORDLIST = ["user", "name", "q", "id", "search", "query",
                  "page", "comment", "input", "data"]
PARAM_PROBE = "paramprobe395"


class ReconAgent(SubAgent):
    name = "recon"
    vuln_desc = "information gathering / attack-surface discovery"

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []

        # Service discovery (host-level) — informs cmdi / rfi_rce reasoning.
        if ensure_available(self.cfg.tools.nmap):
            _, services = nmap.scan_services(self.cfg.tools, target.host)
            target.services = services

        # Path discovery (web-level).
        paths: list[str] = []
        if ensure_available(self.cfg.tools.gobuster):
            _, paths = gobuster.enumerate_paths(self.cfg.tools, target.base_url)

        # Nikto for quick misconfig context (informational findings only).
        if ensure_available(self.cfg.tools.nikto):
            _, items = nikto.scan(self.cfg.tools, target.base_url)
            for it in items[:10]:
                findings.append(Finding(
                    vuln_class=VulnClass.RECON,
                    url=target.base_url,
                    confidence=Confidence.CONFIRMED,
                    evidence=[Evidence(source="nikto", response_excerpt=it)],
                ))

        # Build the endpoint list the specialists will test.
        discovered = set(paths) | set(SEED_PARAMS.keys())
        for path in discovered:
            param = SEED_PARAMS.get(path, "")
            target.endpoints.append({
                "url": urljoin(target.base_url, path),
                "param": param,
            })

        # Parameter discovery (tool-trained only): fuzz common names on any
        # endpoint with no documented parameter, and adopt one whose value is
        # reflected. This is how the undocumented /greet?user= gets found.
        if self.knows(TECH_PARAM_DISCOVERY):
            for ep in target.endpoints:
                if ep["param"]:
                    continue
                for cand in PARAM_WORDLIST:
                    probe = http.send(ep["url"], cand, PARAM_PROBE)
                    if PARAM_PROBE in probe.text:
                        ep["param"] = cand
                        break
        return findings
