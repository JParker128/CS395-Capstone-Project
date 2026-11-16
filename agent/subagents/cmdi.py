"""Command injection subagent.

Two detection modes, chosen by training:

* Untrained (basic `cmdi_canary`): echo a fixed marker, split by a shell
  metacharacter so a *reflecting* endpoint keeps the split form while a shell
  collapses it to the clean marker. This is reflection-aware but NOT
  sanitizer-aware: an endpoint that strips the splitter reflects the marker back
  clean, so this naive check FALSE-POSITIVES on input-sanitizing endpoints.

* Tool-trained (advanced `cmdi_arith`): make the shell *compute* a distinctive
  number (31337*3 = 94011) and echo it. The value is nowhere in the payload, so
  it appears only on real execution — immune to reflection AND to sanitizers.

The contrast is the point: the trained agent avoids a false positive the
untrained one walks into.
"""
from __future__ import annotations

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.specialization import TECH_CMDI_ARITH
from agent.tools import http

# Advanced: the shell must COMPUTE this; it never appears literally in a payload.
_A, _B = 31337, 3
EXPECT = str(_A * _B)   # "94011"

# Basic: a fixed marker split so reflection keeps the splitter, execution drops it.
CANARY = "CS395_CANARY_8f3a21"
_POSIX_SPLIT = CANARY[:6] + "''" + CANARY[6:]
_WIN_SPLIT = CANARY[:9] + "^" + CANARY[9:]


class CmdInjectionAgent(SubAgent):
    name = "cmdi"
    vuln_desc = "OS command injection via user-controlled input"

    def run(self, target: Target) -> list[Finding]:
        arith = self.knows(TECH_CMDI_ARITH)
        posix = f"echo $(({_A}*{_B}))"
        win = f"set /a {_A}*{_B}"
        if arith:
            payloads = [f"; {posix}", f"| {posix}", f"& {posix}",
                        f"`{posix}`", f"$({posix})",
                        f"& {win}", f"&& {win}", f"| {win}"]
            needle = EXPECT
        else:
            payloads = [f"; echo {_POSIX_SPLIT}", f"| echo {_POSIX_SPLIT}",
                        f"& echo {_POSIX_SPLIT}", f"`echo {_POSIX_SPLIT}`",
                        f"& echo {_WIN_SPLIT}", f"| echo {_WIN_SPLIT}"]
            needle = CANARY

        findings: list[Finding] = []
        for ep in self._rank_endpoints(target):
            param = ep.get("param")
            if not param:
                continue
            hit_payload, hit_excerpt = None, ""
            for p in payloads:
                probe = http.send(ep["url"], param, p)
                if needle in probe.text:
                    hit_payload = p
                    hit_excerpt = http.window(probe.text, needle)
                    break
            confirmed = hit_payload is not None
            if arith:
                note = (f"response contains computed {EXPECT}: …{hit_excerpt}… — "
                        f"shell evaluated {_A}*{_B}, proving execution"
                        if confirmed else
                        f"computed value {EXPECT} never appeared; input did not "
                        "reach a shell")
                src = "cmdi-arith-canary"
            else:
                note = (f"marker echoed back clean: …{hit_excerpt}… (naive check — "
                        "does NOT distinguish a sanitizer that stripped the splitter)"
                        if confirmed else "marker not echoed")
                src = "cmdi-echo-canary"
            findings.append(Finding(
                vuln_class=VulnClass.CMDI, url=ep["url"], parameter=param,
                confidence=Confidence.CONFIRMED if confirmed else Confidence.CLEARED,
                evidence=[Evidence(source=src,
                                   request=f"{param}={hit_payload}" if confirmed
                                   else f"{param}={payloads[0]}  (+{len(payloads)-1} variants)",
                                   response_excerpt=note)],
                recommendation="Avoid shell invocation; pass arguments as an array / allowlist.",
            ))
        return findings
