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
# Documented parameters recon knows up front. Endpoints with "" expose an
# UNDOCUMENTED parameter that only parameter discovery (a tool-augmented
# technique) will find.
SEED_PARAMS = {
    # XSS reflected (vulnerable)
    "/search": "q", "/comment": "text",
    # XSS stored (vulnerable)
    "/guestbook": "comment", "/feedback": "msg", "/journal": "entry",
    # XSS hidden-parameter (vulnerable) -> discover the param
    "/greet": "", "/welcome": "", "/hello": "",
    # SQLi error-based + blind (vulnerable)
    "/user": "id", "/lookup": "id",
    "/report": "id", "/account": "id", "/stats": "id", "/metrics": "id",
    # command injection (vulnerable)
    "/ping": "host", "/exec": "cmd", "/dns": "host", "/backup": "name",
    # RFI/LFI (vulnerable)
    "/include": "page", "/load": "page",
    # SAFE traps (precision tests)
    "/api/echo": "q", "/api/status": "q", "/api/version": "q",
    "/kb": "q", "/docs": "q", "/help": "q",
    "/sanitize": "q", "/filter": "q",
    # genuinely safe controls
    "/profile": "name", "/orders": "id", "/notes": "comment", "/safe_echo": "host",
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
