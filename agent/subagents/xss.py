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
from agent.specialization import TECH_XSS_STORED, TECH_XSS_CONTEXT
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
            request, excerpt = probe.url, http.window(probe.text, MARKER)

            # Context validation (advanced): a raw reflection is only XSS if it
            # lands in an executable HTML context. A text/plain or JSON response
            # renders the marker as inert text. The naive check skips this and
            # false-positives on non-HTML reflectors.
            non_html = "html" not in (probe.content_type or "text/html").lower()
            if reflected_raw and self.knows(TECH_XSS_CONTEXT) and non_html:
                conf, source = Confidence.CLEARED, "xss-context"
                note = (f"marker reflected but response is {probe.content_type!r}, "
                        "not HTML — not an executable script context")
            elif reflected_raw:
                conf, source = Confidence.CONFIRMED, "xss-reflected"
                note = (f"marker returned unencoded in the body: {excerpt} "
                        "— the <> are intact, so injected script would execute")
            else:
                stored = self.knows(TECH_XSS_STORED) and self._stored_hit(ep["url"], param)
                if stored:
                    conf, source = Confidence.CONFIRMED, "xss-stored"
                    request, note = stored["request"], (
                        f"marker stored, then rendered unencoded on {stored['view']}: "
                        f"{stored['excerpt']} — second-order (stored) XSS")
                elif reflected_encoded:
                    conf, source = Confidence.CLEARED, "xss-reflected"
                    note = (f"marker reflected but HTML-encoded ({excerpt}); "
                            "output encoding neutralizes it")
                else:
                    conf, source = Confidence.CLEARED, "xss-reflected"
                    note = "marker not present in the response; not reflected"

            findings.append(Finding(
                vuln_class=VulnClass.XSS,
                url=ep["url"],
                parameter=param,
                confidence=conf,
                evidence=[Evidence(source=source, request=request,
                                   response_excerpt=note)],
                recommendation="Context-aware output encoding; CSP as defense in depth.",
            ))
        return findings

    def _stored_hit(self, url: str, param: str):
        """Write a marker, then fetch the same path with no query and look for it
        rendered unescaped — the classic stored-XSS oracle. Returns evidence
        (request, view URL, response window) on a hit, else None."""
        write = http.send(url, param, STORED_MARKER)
        parts = urlsplit(url)
        view = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        rendered = http.send(view)
        if STORED_MARKER in rendered.text:
            return {"request": write.url, "view": view,
                    "excerpt": http.window(rendered.text, STORED_MARKER)}
        return None
