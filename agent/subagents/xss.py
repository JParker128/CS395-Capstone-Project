"""XSS subagent.

Detection method: send a uniquely-tagged benign marker and check whether it is
reflected *unencoded* in the response. The marker is an inert string, not an
executing payload — reflection of the raw marker is the evidence that the sink
does not encode output. This is the standard reflected-XSS detection oracle.
"""
from __future__ import annotations

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.tools import http

# Inert, unique marker. If this exact string (with angle brackets) comes back in
# the body, the output is not being encoded -> reflected XSS sink.
MARKER = "cs395xss7q1<e>"


class XSSAgent(SubAgent):
    name = "xss"
    vuln_desc = "reflected/stored cross-site scripting"

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for ep in self._rank_endpoints(target):
            param = ep.get("param")
            if not param:
                continue
            probe = http.send(ep["url"], param, MARKER)
            reflected_raw = MARKER in probe.text
            reflected_encoded = "cs395xss7q1&lt;e&gt;" in probe.text
            if reflected_raw:
                conf = Confidence.CONFIRMED
                note = "benign marker reflected without HTML-encoding"
            elif reflected_encoded:
                conf = Confidence.CLEARED
                note = "marker reflected but HTML-encoded (output encoding present)"
            else:
                conf = Confidence.CLEARED
                note = "marker not reflected"
            findings.append(Finding(
                vuln_class=VulnClass.XSS,
                url=ep["url"],
                parameter=param,
                confidence=conf,
                evidence=[Evidence(
                    source="xss-probe",
                    request=f"{param}={MARKER}",
                    response_excerpt=note,
                )],
                recommendation="Context-aware output encoding; CSP as defense in depth.",
            ))
        return findings
