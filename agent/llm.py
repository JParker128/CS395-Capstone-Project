"""LLM providers for the agent.

The agent's reasoning layer is pluggable so the *same* agent code can be driven
by three different brains and compared head to head:

  * LocalLLM     -> Gemma 4 on a local Ollama server (baseline and fine-tuned).
  * AnthropicLLM -> a frontier cloud model via the Anthropic HTTP API.
  * OpenAILLM    -> a frontier cloud model via the OpenAI HTTP API.
  * MockLLM      -> a deterministic, offline stand-in with skill "profiles" so
                    the dashboard and comparison run with zero setup. Clearly
                    labelled as simulated wherever results are shown.

Cloud providers are called over plain HTTP with `requests` (no vendor SDK), so
the project installs with just flask + requests.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Protocol

import requests

from config import LLMConfig


# --------------------------------------------------------------------------- #
#  Common interface
# --------------------------------------------------------------------------- #
class LLM(Protocol):
    label: str

    def complete(self, system: str, user: str) -> str: ...
    def complete_json(self, system: str, user: str) -> dict: ...


def _extract_json(text: str) -> dict:
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        return {}
    try:
        return json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return {}


# --------------------------------------------------------------------------- #
#  Local (Ollama) — Gemma 4
# --------------------------------------------------------------------------- #
class LocalLLM:
    def __init__(self, cfg: LLMConfig, label: str | None = None):
        self.cfg = cfg
        self.label = label or f"local:{cfg.model}"

    def complete(self, system: str, user: str) -> str:
        payload = {
            "model": self.cfg.model,
            "stream": False,
            "options": {"temperature": self.cfg.temperature,
                        "num_predict": self.cfg.max_tokens},
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
        r = requests.post(f"{self.cfg.base_url}/api/chat", json=payload,
                          timeout=self.cfg.timeout_s)
        r.raise_for_status()
        return r.json()["message"]["content"]

    def complete_json(self, system: str, user: str) -> dict:
        return _extract_json(self.complete(system, user))


# --------------------------------------------------------------------------- #
#  Anthropic cloud
# --------------------------------------------------------------------------- #
class AnthropicLLM:
    def __init__(self, cfg: LLMConfig, label: str | None = None):
        self.cfg = cfg
        self.label = label or f"anthropic:{cfg.model}"
        self.api_key = os.environ.get("ANTHROPIC_API_KEY", "")

    def complete(self, system: str, user: str) -> str:
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        body = {
            "model": self.cfg.model,
            "max_tokens": self.cfg.max_tokens,
            "temperature": self.cfg.temperature,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        r = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={"x-api-key": self.api_key,
                     "anthropic-version": "2023-06-01",
                     "content-type": "application/json"},
            json=body, timeout=self.cfg.timeout_s)
        r.raise_for_status()
        parts = r.json().get("content", [])
        return "".join(p.get("text", "") for p in parts if p.get("type") == "text")

    def complete_json(self, system: str, user: str) -> dict:
        return _extract_json(self.complete(system, user))


# --------------------------------------------------------------------------- #
#  OpenAI cloud
# --------------------------------------------------------------------------- #
class OpenAILLM:
    def __init__(self, cfg: LLMConfig, label: str | None = None):
        self.cfg = cfg
        self.label = label or f"openai:{cfg.model}"
        self.api_key = os.environ.get("OPENAI_API_KEY", "")

    def complete(self, system: str, user: str) -> str:
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY not set")
        body = {
            "model": self.cfg.model,
            "max_tokens": self.cfg.max_tokens,
            "temperature": self.cfg.temperature,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
        r = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}",
                     "content-type": "application/json"},
            json=body, timeout=self.cfg.timeout_s)
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

    def complete_json(self, system: str, user: str) -> dict:
        return _extract_json(self.complete(system, user))


# --------------------------------------------------------------------------- #
#  Microsoft Foundry / Azure OpenAI
# --------------------------------------------------------------------------- #
class AzureOpenAILLM:
    """Azure AI Foundry (Azure OpenAI) chat completions.

    Different from the public OpenAI API: a per-resource endpoint, an `api-key`
    header, an api-version query parameter, and the model is addressed by its
    *deployment name* (what you named it in Foundry), not a model id.

    Env vars (set these instead of OPENAI_*):
      AZURE_OPENAI_ENDPOINT    e.g. https://my-resource.openai.azure.com
                               (or the Foundry https://my-resource.services.ai.azure.com)
      AZURE_OPENAI_API_KEY     the resource key
      AZURE_OPENAI_DEPLOYMENT  your deployment name (e.g. the gpt-5.4-pro deployment)
      AZURE_OPENAI_API_VERSION api version (default below)
    """
    def __init__(self, cfg: LLMConfig, label: str | None = None):
        self.cfg = cfg
        self.label = label or f"azure:{cfg.model}"
        self.api_key = os.environ.get("AZURE_OPENAI_API_KEY", "")
        self.endpoint = os.environ.get("AZURE_OPENAI_ENDPOINT", "").rstrip("/")
        # Deployment name: prefer the explicit env var, else the spec's model.
        self.deployment = os.environ.get("AZURE_OPENAI_DEPLOYMENT", cfg.model)
        self.api_version = os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21")

    def complete(self, system: str, user: str) -> str:
        if not self.api_key or not self.endpoint:
            raise RuntimeError(
                "Set AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_KEY and "
                "AZURE_OPENAI_DEPLOYMENT for Foundry.")
        url = (f"{self.endpoint}/openai/deployments/{self.deployment}"
               f"/chat/completions?api-version={self.api_version}")
        body = {
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "temperature": self.cfg.temperature,
            # Some newer (reasoning) deployments want max_completion_tokens; we
            # send both and let the service ignore the one it doesn't use.
            "max_tokens": self.cfg.max_tokens,
            "max_completion_tokens": self.cfg.max_tokens,
        }
        r = requests.post(
            url,
            headers={"api-key": self.api_key, "content-type": "application/json"},
            json=body, timeout=self.cfg.timeout_s)
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

    def complete_json(self, system: str, user: str) -> dict:
        return _extract_json(self.complete(system, user))


# --------------------------------------------------------------------------- #
#  Mock — offline, deterministic, skill-profiled
# --------------------------------------------------------------------------- #
@dataclass
class MockProfile:
    """Simulated reasoning quality for the offline demo.

    `explore`     : how the brain narrows the attack surface each specialist
                    probes — the efficiency lever.
                      "all"       -> test every discovered endpoint (unfocused).
                      "class"     -> test endpoints relevant to the class.
                      "vuln_only" -> test only the most promising endpoint.
    `blind_spots` : vuln classes it under-weights and skips entirely, modelling
                    a recall gap (e.g. an untrained model missing RFI/RCE).
    `latency_s`   : simulated per-call reasoning latency.
    """
    explore: str = "class"
    blind_spots: tuple[str, ...] = ()
    latency_s: float = 0.0


# Named profiles used by the demo. These are SIMULATED stand-ins, not claims
# about any real model's accuracy.
MOCK_PROFILES = {
    # All profiles rank to the class-relevant endpoints; the only thing that
    # differs between contenders is the TRAINING (the Specialization passed to
    # the coordinator), which is what the experiment is meant to isolate.
    "baseline": MockProfile(explore="class", blind_spots=(), latency_s=0.0),
    "specialized": MockProfile(explore="class", blind_spots=(), latency_s=0.0),
    "frontier": MockProfile(explore="class", blind_spots=(), latency_s=0.01),
}


class MockLLM:
    """Deterministic reasoning stand-in.

    Handles the two JSON prompts the agent issues: endpoint ranking and
    escalation. Ranking is where "skill" shows up — it decides which endpoints
    each specialist will actually probe.
    """
    def __init__(self, profile: MockProfile, label: str):
        self.profile = profile
        self.label = label

    def complete(self, system: str, user: str) -> str:
        return json.dumps(self.complete_json(system, user))

    def complete_json(self, system: str, user: str) -> dict:
        if self.profile.latency_s:
            time.sleep(self.profile.latency_s)
        # Escalation prompt.
        if "escalate" in user:
            return {"escalate": False}
        # Ranking prompt: lines look like "<i>: <url> param=<p>".
        if "relevant" in user:
            vclass = _class_in_prompt(user)
            # A blind spot means the brain skips this class entirely -> miss.
            if vclass in self.profile.blind_spots:
                return {"relevant": []}
            idx: list[int] = []
            for line in user.splitlines():
                line = line.strip()
                if not line or ":" not in line or "param=" not in line:
                    continue
                try:
                    i = int(line.split(":", 1)[0])
                except ValueError:
                    continue
                url = line.split(":", 1)[1]
                keep = (
                    self.profile.explore == "all"
                    or (self.profile.explore == "class" and _looks_like(url, vclass))
                    or (self.profile.explore == "vuln_only" and _is_vuln_ep(url, vclass))
                )
                if keep:
                    idx.append(i)
            return {"relevant": idx}
        return {}


# Hints that map an endpoint to the class it is most relevant to. Used only by
# the mock to simulate class-aware ranking.
_CLASS_HINTS = {
    "xss": ("/search", "/comment", "/guestbook", "/feedback", "/journal",
            "/greet", "/welcome", "/hello",
            "/api/echo", "/api/status", "/api/version", "/profile", "/notes"),
    "sqli": ("/user", "/lookup", "/report", "/account", "/stats", "/metrics",
             "/kb", "/docs", "/help", "/orders"),
    "cmdi": ("/ping", "/exec", "/dns", "/backup",
             "/sanitize", "/filter", "/safe_echo"),
    "rfi_rce": ("/include", "/load"),
}


def _class_in_prompt(user: str) -> str:
    low = user.lower()
    for c in ("rfi_rce", "sqli", "cmdi", "xss"):
        if c in low or c.replace("_", "/") in low:
            return c
    return ""


def _looks_like(url: str, vclass: str) -> bool:
    return any(h in url for h in _CLASS_HINTS.get(vclass, ()))


# The single vulnerable endpoint per class (the rest are safe controls). Used by
# the "vuln_only" (frontier) profile to simulate tightest-possible focus.
_VULN_ENDPOINT = {"xss": "/search", "sqli": "/user",
                  "cmdi": "/ping", "rfi_rce": "/include"}


def _is_vuln_ep(url: str, vclass: str) -> bool:
    ep = _VULN_ENDPOINT.get(vclass)
    return bool(ep) and ep in url


# --------------------------------------------------------------------------- #
#  Spec + factory
# --------------------------------------------------------------------------- #
@dataclass
class ModelSpec:
    """One contender to benchmark: a brain + what it was trained on."""
    label: str                      # shown in the UI
    provider: str                   # local | anthropic | openai | mock
    model: str = ""                 # model tag / id (or mock profile name)
    training: str = "tool-augmented"  # specialization profile: untrained | tool-augmented

    def build(self, base_cfg: LLMConfig) -> LLM:
        return make_llm(self, base_cfg)


def make_llm(spec: ModelSpec, base_cfg: LLMConfig) -> LLM:
    cfg = LLMConfig(base_url=base_cfg.base_url, model=spec.model or base_cfg.model,
                    temperature=base_cfg.temperature,
                    max_tokens=base_cfg.max_tokens, timeout_s=base_cfg.timeout_s)
    if spec.provider == "local":
        return LocalLLM(cfg, label=spec.label)
    if spec.provider == "anthropic":
        return AnthropicLLM(cfg, label=spec.label)
    if spec.provider == "openai":
        return OpenAILLM(cfg, label=spec.label)
    if spec.provider in ("azure", "foundry"):
        return AzureOpenAILLM(cfg, label=spec.label)
    if spec.provider == "mock":
        profile = MOCK_PROFILES.get(spec.model, MockProfile())
        return MockLLM(profile, label=spec.label)
    raise ValueError(f"unknown provider: {spec.provider}")
