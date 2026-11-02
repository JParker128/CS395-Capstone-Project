"""Central configuration for the pentest agent.

Keep all tunables here so experiments are reproducible: the same config object
is passed to the coordinator, subagents, and evaluation harness.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass
class LLMConfig:
    # Ollama HTTP endpoint. Any OpenAI-compatible local server works too;
    # see agent/llm.py for the request shape.
    base_url: str = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434")
    # Gemma 4 is the project model. Use the stock tag as the baseline and a
    # fine-tuned tag (e.g. "gemma4-pentest") as the specialized model.
    model: str = os.environ.get("LLM_MODEL", "gemma4")
    temperature: float = 0.1          # low: we want deterministic reasoning
    max_tokens: int = 1024
    timeout_s: int = 120


@dataclass
class ToolConfig:
    # Paths to the external tools. Override if they are not on PATH.
    nmap: str = os.environ.get("NMAP_BIN", "nmap")
    sqlmap: str = os.environ.get("SQLMAP_BIN", "sqlmap")
    nikto: str = os.environ.get("NIKTO_BIN", "nikto")
    gobuster: str = os.environ.get("GOBUSTER_BIN", "gobuster")
    wordlist: str = os.environ.get(
        "GOBUSTER_WORDLIST", "/usr/share/wordlists/dirb/common.txt"
    )
    # Hard cap so a tool can never hang a run.
    per_tool_timeout_s: int = 180


@dataclass
class SafetyConfig:
    # Targets the agent is permitted to touch. The coordinator refuses to run
    # against anything not matching one of these hosts/CIDRs. Keep this tight.
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
    # A unique, harmless string used to confirm code/command execution without
    # doing anything destructive. If this echoes back, execution is proven.
    canary: str = "CS395_CANARY_8f3a21"
    # Never run more than this many tool invocations in a single assessment.
    max_tool_calls: int = 40


@dataclass
class Config:
    llm: LLMConfig = field(default_factory=LLMConfig)
    tools: ToolConfig = field(default_factory=ToolConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    # Where run transcripts and findings are written.
    out_dir: str = os.environ.get("OUT_DIR", "runs")


def load() -> Config:
    return Config()
