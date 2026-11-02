"""Nikto wrapper: baseline web-server misconfiguration scan."""
from __future__ import annotations

from config import ToolConfig
from .runner import run, ToolResult


def scan(cfg: ToolConfig, base_url: str) -> tuple[ToolResult, list[str]]:
    """Run Nikto and return the raw result plus one line per reported item."""
    cmd = [cfg.nikto, "-h", base_url, "-maxtime", str(cfg.per_tool_timeout_s - 10)]
    res = run(cmd, cfg.per_tool_timeout_s)
    items = [
        line.strip()
        for line in res.stdout.splitlines()
        if line.strip().startswith("+")
    ]
    return res, items
