"""Gobuster wrapper: enumerate paths on an authorized web target."""
from __future__ import annotations

import re

from config import ToolConfig
from .runner import run, ToolResult


def enumerate_paths(cfg: ToolConfig, base_url: str) -> tuple[ToolResult, list[str]]:
    """Directory/file discovery. Returns raw result plus discovered paths."""
    cmd = [
        cfg.gobuster, "dir",
        "-u", base_url,
        "-w", cfg.wordlist,
        "-q",               # quiet: only results
        "-t", "20",
    ]
    res = run(cmd, cfg.per_tool_timeout_s)
    paths: list[str] = []
    # Lines look like:  /login (Status: 200) [Size: 1234]
    path_re = re.compile(r"^(/\S*)\s+\(Status:\s*\d+\)")
    for line in res.stdout.splitlines():
        m = path_re.match(line.strip())
        if m:
            paths.append(m.group(1))
    return res, paths
