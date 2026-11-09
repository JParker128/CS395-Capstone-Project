"""XSS subagent.

Detection method: send a uniquely-tagged benign marker and check whether it is
reflected *unencoded* in the response. The marker is an inert string, not an
executing payload — reflection of the raw marker is the evidence that the sink
does not encode output. This is the standard reflected-XSS detection oracle.
"""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.specialization import TECH_XSS_STORED
from agent.tools import http

# Inert, unique marker. If this exact string (with angle brackets) comes back in
# the body, the output is not being encoded -> reflected XSS sink.
MARKER = "cs395xss7q1<e>"
STORED_MARKER = "cs395stored42<e>"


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
                conf, source = Confidence.CONFIRMED, "xss-reflected"
                note = "benign marker reflected without HTML-encoding"
            elif self.knows(TECH_XSS_STORED) and self._stored_hit(ep["url"], param):
                # Second-order: injected on write, surfaced unescaped on render.
                conf, source = Confidence.CONFIRMED, "xss-stored"
                note = "benign marker stored and rendered unencoded on a later view"
            elif reflected_encoded:
                conf, source = Confidence.CLEARED, "xss-reflected"
                note = "marker reflected but HTML-encoded (output encoding present)"
            else:
                conf, source = Confidence.CLEARED, "xss-reflected"
                note = "marker not reflected"

            findings.append(Finding(
                vuln_class=VulnClass.XSS,
                url=ep["url"],
                parameter=param,
                confidence=conf,
                evidence=[Evidence(source=source,
                                   request=f"{param}={MARKER}",
                                   response_excerpt=note)],
                recommendation="Context-aware output encoding; CSP as defense in depth.",
            ))
        return findings

    def _stored_hit(self, url: str, param: str) -> bool:
        """Write a marker, then fetch the same path with no query and look for it
        rendered unescaped — the classic stored-XSS oracle."""
        http.send(url, param, STORED_MARKER)
        parts = urlsplit(url)
        view = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        rendered = http.send(view)
        return STORED_MARKER in rendered.text
