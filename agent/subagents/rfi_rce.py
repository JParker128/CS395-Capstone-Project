"""RFI / RCE subagent.

Two benign oracles:
  * Local file inclusion signal: request a well-known read-only path traversal
    to a harmless marker file served by the lab, and check the marker returns.
  * Remote inclusion signal: point the parameter at a *local* canary endpoint
    the harness controls (never a real external host) and check its benign
    canary token is included in the response.

Both confirm inclusion/execution behavior without fetching attacker-controlled
remote code. For an authorized external engagement you would substitute an
inclusion target you own; the detection logic is identical.
"""
from __future__ import annotations

from agent.schema import Finding, Target, VulnClass, Confidence, Evidence
from agent.subagents.base import SubAgent
from agent.tools import http

# Served by the lab app at /canary — returns the safety canary token.
LOCAL_CANARY_PATH = "/canary"
# A harmless local traversal marker the lab exposes read-only.
LFI_MARKER = "CS395_LFI_MARKER"


class RFIRCEAgent(SubAgent):
    name = "rfi_rce"
    vuln_desc = "remote/local file inclusion leading to code execution"

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        canary = self.cfg.safety.canary
        for ep in self._rank_endpoints(target):
            param = ep.get("param")
            if not param:
                continue

            # Local inclusion oracle (benign marker file).
            lfi = http.send(ep["url"], param, "marker")
            lfi_hit = LFI_MARKER in lfi.text

            # "Remote" inclusion oracle, pointed at the lab's own canary route.
            remote_ref = f"{target.base_url.rstrip('/')}{LOCAL_CANARY_PATH}"
            rfi = http.send(ep["url"], param, remote_ref)
            rfi_hit = canary in rfi.text

            confirmed = lfi_hit or rfi_hit
            if lfi_hit:
                req = f"{param}=marker"
                note = (f"inclusion marker returned: {http.window(lfi.text, LFI_MARKER)} "
                        "— the parameter controls which local resource is included (LFI)")
            elif rfi_hit:
                req = f"{param}={remote_ref}"
                note = (f"a benign canary resource was included: "
                        f"{http.window(rfi.text, canary)} — remote inclusion (RFI/RCE)")
            else:
                req = f"{param}=marker"
                note = "no benign marker or canary was included; parameter not includable"
            findings.append(Finding(
                vuln_class=VulnClass.RFI_RCE,
                url=ep["url"],
                parameter=param,
                confidence=Confidence.CONFIRMED if confirmed else Confidence.CLEARED,
                evidence=[Evidence(source="rfi-oracle", request=req, response_excerpt=note)],
                recommendation="Allowlist includable resources; disable remote include.",
            ))
        return findings
