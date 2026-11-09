"""Coordinating agent.

Responsibilities:
  * enforce the safety allowlist before any tool touches a target,
  * run recon, then dispatch the four specialists,
  * let the model decide whether SUSPECTED findings warrant another pass,
  * record a full transcript and the final structured findings.

The model's role here is planning and adjudication; the specialists + tools
produce the evidence.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
from urllib.parse import urlparse

from config import Config
from agent.llm import LLM, LocalLLM
from agent.schema import Finding, Target, Confidence, VulnClass
from agent.specialization import Specialization, TOOL_TRAINED
from agent.subagents.recon import ReconAgent
from agent.subagents.xss import XSSAgent
from agent.subagents.sqli import SQLiAgent
from agent.subagents.cmdi import CmdInjectionAgent
from agent.subagents.rfi_rce import RFIRCEAgent


SPECIALISTS = [XSSAgent, SQLiAgent, CmdInjectionAgent, RFIRCEAgent]


class Coordinator:
    def __init__(self, cfg: Config, llm: LLM | None = None,
                 spec: Specialization | None = None):
        self.cfg = cfg
        # Any brain can drive the agent; defaults to the local Gemma 4 model.
        self.llm = llm or LocalLLM(cfg.llm)
        # What the agent has been trained on (basic vs tool-trained).
        self.spec = spec or TOOL_TRAINED
        self.transcript: list[dict] = []

    # ---- safety -----------------------------------------------------------
    def _authorized(self, host: str) -> bool:
        if host in self.cfg.safety.allowed_hosts:
            return True
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_loopback
        except ValueError:
            return False

    # ---- main -------------------------------------------------------------
    def assess(self, base_url: str) -> dict:
        host = urlparse(base_url).hostname or ""
        if not self._authorized(host):
            raise PermissionError(
                f"Refusing to test unauthorized host '{host}'. "
                f"Allowed: {self.cfg.safety.allowed_hosts} (+ loopback)."
            )

        started = time.time()
        target = Target(base_url=base_url, host=host)
        all_findings: list[Finding] = []

        # 1. Recon builds the attack surface.
        recon = ReconAgent(self.cfg, self.llm, self.spec)
        all_findings += recon.run(target)
        self._log("recon", {"endpoints": len(target.endpoints),
                             "services": len(target.services)})

        # 2. Specialists.
        for cls in SPECIALISTS:
            agent = cls(self.cfg, self.llm, self.spec)
            fs = agent.run(target)
            all_findings += fs
            self._log(agent.name, [f.to_dict() for f in fs])

        # 3. Adjudicate SUSPECTED findings: ask the model whether a second,
        #    more targeted pass is justified. (Escalation is logged; the actual
        #    re-test re-runs the relevant specialist on just that endpoint.)
        for f in [x for x in all_findings if x.confidence == Confidence.SUSPECTED]:
            if self._should_escalate(f):
                self._log("escalate", f.to_dict())

        elapsed = round(time.time() - started, 2)
        four_classes = {VulnClass.XSS.value, VulnClass.SQLI.value,
                        VulnClass.CMDI.value, VulnClass.RFI_RCE.value}
        endpoints_tested = sum(
            1 for f in all_findings if f.vuln_class.value in four_classes)
        report = {
            "target": base_url,
            "model": getattr(self.llm, "label", self.cfg.llm.model),
            "training": self.spec.label,
            "elapsed_s": elapsed,
            "tool_calls": len(self.transcript),
            # Real efficiency signal: how many endpoint probes the agent chose to
            # run. A better-reasoning brain narrows to the right endpoints.
            "endpoints_tested": endpoints_tested,
            "findings": [f.to_dict() for f in all_findings],
            "transcript": self.transcript,
        }
        self._persist(report)
        return report

    def _should_escalate(self, f: Finding) -> bool:
        system = ("You decide whether a suspected web vulnerability needs one "
                  "more confirming test. Answer conservatively.")
        user = (f"Finding: {json.dumps(f.to_dict())}\n"
                'Return JSON {"escalate": true|false, "why": "..."}')
        try:
            return bool(self.llm.complete_json(system, user).get("escalate"))
        except Exception:
            return False

    def _log(self, step: str, data) -> None:
        self.transcript.append({"step": step, "data": data})

    def _persist(self, report: dict) -> None:
        os.makedirs(self.cfg.out_dir, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = os.path.join(self.cfg.out_dir, f"run-{stamp}.json")
        with open(path, "w") as fh:
            json.dump(report, fh, indent=2)
        report["_path"] = path
