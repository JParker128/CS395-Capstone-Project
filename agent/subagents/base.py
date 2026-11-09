"""Base class for all specialist subagents.

Each specialist gets the shared config, the local LLM, and the current Target.
It returns a list of Findings. The LLM is used for *judgment* (which endpoints
look relevant, how to interpret ambiguous tool output); the tools provide the
*evidence*. This split is deliberate: a plausible explanation from the model is
never treated as a confirmed vulnerability on its own.
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from config import Config
from agent.llm import LocalLLM
from agent.schema import Finding, Target


class SubAgent(ABC):
    name: str = "base"
    vuln_desc: str = ""

    def __init__(self, cfg: Config, llm: LocalLLM):
        self.cfg = cfg
        self.llm = llm

    @abstractmethod
    def run(self, target: Target) -> list[Finding]:
        ...

    def _rank_endpoints(self, target: Target) -> list[dict]:
        """Ask the model which discovered endpoints are most relevant to this
        vulnerability class, so we spend tool budget where it matters.

        Falls back to 'all endpoints' if the model output is unusable.
        """
        if not target.endpoints:
            return []
        listing = "\n".join(
            f"{i}: {e.get('url')} param={e.get('param','')}"
            for i, e in enumerate(target.endpoints)
        )
        system = (
            "You are a focused web-security testing assistant. You only reason "
            "about these four vulnerability classes: XSS, SQL injection, command "
            "injection, RFI/RCE. Be conservative and evidence-driven."
        )
        user = (
            f"Vulnerability class under test: {self.name} — {self.vuln_desc}\n"
            f"Discovered endpoints:\n{listing}\n\n"
            'Return JSON: {"relevant": [<indices most worth testing>]}'
        )
        try:
            data = self.llm.complete_json(system, user)
        except Exception:
            # Model unavailable: fall back to testing every endpoint rather
            # than failing the assessment.
            return target.endpoints
        idx = data.get("relevant")
        if not isinstance(idx, list):
            # Unusable output (not a list) -> fall back to testing everything.
            return target.endpoints
        # A valid (possibly empty) selection is respected: deliberately choosing
        # to skip a class is different from producing garbage.
        return [target.endpoints[i] for i in idx
                if isinstance(i, int) and 0 <= i < len(target.endpoints)]
