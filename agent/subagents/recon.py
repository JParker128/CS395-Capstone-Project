"""Reconnaissance subagent: builds the attack surface for the specialists."""
from __future__ import annotations

from urllib.parse import urljoin

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.tools import nmap, gobuster, nikto
from agent.tools.runner import ensure_available


# Known parameter names on the lab app, by route. In a real run these would be
# discovered by crawling; for the controlled lab we seed the obvious ones and
# let gobuster find the routes.
SEED_PARAMS = {
    "/search": "q",       # XSS (vulnerable)
    "/profile": "name",   # XSS-safe control
    "/user": "id",        # SQLi (vulnerable)
    "/ping": "host",      # command injection (vulnerable)
    "/safe_echo": "host", # command-injection-safe control
    "/include": "page",   # RFI/LFI (vulnerable)
}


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
        return findings
