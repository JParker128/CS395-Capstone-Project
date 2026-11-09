"""Command injection subagent.

Detection method: a **benign canary**. We append a harmless command whose only
effect is to echo a unique, pre-agreed token (from config.safety.canary). If the
token appears in the response, user input is reaching a command interpreter —
proven without running anything destructive. No file writes, no network calls,
no persistence.
"""
from __future__ import annotations

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.tools import http


class CmdInjectionAgent(SubAgent):
    name = "cmdi"
    vuln_desc = "OS command injection via user-controlled input"

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        canary = self.cfg.safety.canary
        # To tell *execution* apart from mere *reflection*, we split the canary
        # with a shell metacharacter the shell removes but a reflecting endpoint
        # keeps verbatim. Only the executed echo yields the clean canary.
        #
        # POSIX shells (sh/bash) collapse an empty-quote pair ''.
        # Windows cmd.exe keeps '' but removes a caret ^ (its escape char).
        # We send both styles so the oracle works whatever shell the target uses
        # (subprocess shell=True is /bin/sh on POSIX, cmd.exe on Windows).
        posix_split = canary[:6] + "''" + canary[6:]
        win_split = canary[:9] + "^" + canary[9:]
        payloads = [
            # POSIX: ; | & separators, plus backtick / $() substitution.
            f"; echo {posix_split}",
            f"| echo {posix_split}",
            f"& echo {posix_split}",
            f"`echo {posix_split}`",
            f"$(echo {posix_split})",
            # Windows cmd.exe: & and && chain commands; | pipes.
            f"& echo {win_split}",
            f"&& echo {win_split}",
            f"| echo {win_split}",
        ]
        for ep in self._rank_endpoints(target):
            param = ep.get("param")
            if not param:
                continue
            hit = None
            for p in payloads:
                probe = http.send(ep["url"], param, p)
                if canary in probe.text:
                    hit = p
                    break
            findings.append(Finding(
                vuln_class=VulnClass.CMDI,
                url=ep["url"],
                parameter=param,
                confidence=Confidence.CONFIRMED if hit else Confidence.CLEARED,
                evidence=[Evidence(
                    source="cmdi-canary",
                    request=(hit or "no separator produced canary"),
                    response_excerpt=("canary echoed -> command execution"
                                      if hit else "canary not observed"),
                )],
                recommendation="Avoid shell invocation; use argument arrays / allowlists.",
            ))
        return findings
