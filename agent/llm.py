"""Local LLM wrapper.

Thin client over a local Ollama server. The point of keeping this tiny and
swappable is the experiment: run the *same* agent code against a baseline model
tag and a fine-tuned tag, changing only `config.llm.model`.
"""
from __future__ import annotations

import json
import requests

from config import LLMConfig


class LocalLLM:
    def __init__(self, cfg: LLMConfig):
        self.cfg = cfg

    def complete(self, system: str, user: str) -> str:
        """Single-turn completion. Returns raw text."""
        payload = {
            "model": self.cfg.model,
            "stream": False,
            "options": {
                "temperature": self.cfg.temperature,
                "num_predict": self.cfg.max_tokens,
            },
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        r = requests.post(
            f"{self.cfg.base_url}/api/chat",
            json=payload,
            timeout=self.cfg.timeout_s,
        )
        r.raise_for_status()
        return r.json()["message"]["content"]

    def complete_json(self, system: str, user: str) -> dict:
        """Completion that is expected to return JSON.

        Models drift from strict JSON, so we extract the first {...} block and
        fall back to an empty dict rather than crashing a run.
        """
        text = self.complete(system, user)
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end == -1:
            return {}
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            return {}
