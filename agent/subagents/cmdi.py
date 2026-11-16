"""Command injection subagent.

Detection method: a **benign arithmetic canary**. We append a harmless command
that makes the shell *compute* a distinctive number (31337 * 3 = 94011) and echo
it. If that computed value appears in the response, the input reached a command
interpreter and it executed — proven without running anything destructive.

Why compute, not echo a literal marker? Earlier the agent echoed a fixed marker
split by quotes to tell execution from reflection. Expanding the test suite
found a false positive: an endpoint that *sanitizes* input by stripping quotes
reflected the marker back clean, exactly as if it had executed. A computed
result can't be faked by reflection — the number 94011 is nowhere in the
payload, so it only appears if the shell actually did the multiplication. This
is immune to reflection AND to input-stripping sanitizers.
"""
from __future__ import annotations

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.tools import http

# The shell must *compute* this; it never appears literally in a payload.
_A, _B = 31337, 3
EXPECT = str(_A * _B)   # "94011"


class CmdInjectionAgent(SubAgent):
    name = "cmdi"
    vuln_desc = "OS command injection via user-controlled input"

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        # POSIX arithmetic expansion $((a*b)) and Windows `set /a a*b` both make
        # the shell compute EXPECT. We send separators for both shells.
        posix = f"echo $(({_A}*{_B}))"
        win = f"set /a {_A}*{_B}"
        payloads = [
            f"; {posix}", f"| {posix}", f"& {posix}",
            f"`{posix}`", f"$({posix})",
            f"& {win}", f"&& {win}", f"| {win}",
        ]
        for ep in self._rank_endpoints(target):
            param = ep.get("param")
            if not param:
                continue
            hit_payload, hit_excerpt = None, ""
            for p in payloads:
                probe = http.send(ep["url"], param, p)
                if EXPECT in probe.text:
                    hit_payload = p
                    hit_excerpt = http.window(probe.text, EXPECT)
                    break
            confirmed = hit_payload is not None
            findings.append(Finding(
                vuln_class=VulnClass.CMDI,
                url=ep["url"],
                parameter=param,
                confidence=Confidence.CONFIRMED if confirmed else Confidence.CLEARED,
                evidence=[Evidence(
                    source="cmdi-arith-canary",
                    request=f"{param}={hit_payload}" if confirmed
                            else f"{param}=; echo $(({_A}*{_B}))  (+7 variants)",
                    response_excerpt=(
                        f"response contains computed {EXPECT}: …{hit_excerpt}… "
                        f"— shell evaluated {_A}*{_B}, proving execution"
                        if confirmed else
                        f"computed value {EXPECT} never appeared; input did not "
                        f"reach a shell (reflection/sanitizing does not compute)"),
                )],
                recommendation="Avoid shell invocation; pass arguments as an array / allowlist.",
            ))
        return findings
