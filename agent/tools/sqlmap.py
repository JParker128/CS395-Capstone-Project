"""SQLMap wrapper: confirm/deny SQL injection on an authorized endpoint.

We let SQLMap do the actual injection logic (it is the field-standard tool);
this wrapper just drives it in a constrained, non-destructive mode and parses
whether a parameter was reported injectable.
"""
from __future__ import annotations

from config import ToolConfig
from .runner import run, ToolResult


def test_param(
    cfg: ToolConfig, url: str, param: str
) -> tuple[ToolResult, bool, str]:
    """Test a single parameter. Returns (raw result, injectable?, technique).

    Constrained for lab use: low risk/level, batch (no prompts), and crucially
    no --dump / no OS-level flags — we only want a detection verdict.
    """
    cmd = [
        cfg.sqlmap,
        "-u", url,
        "-p", param,
        "--batch",            # never prompt
        "--level=2",
        "--risk=1",
        "--technique=BEUST",  # standard detection techniques
        "--flush-session",    # clean verdict each run, good for experiments
    ]
    res = run(cmd, cfg.per_tool_timeout_s)
    out = res.stdout.lower()
    injectable = "is vulnerable" in out or "parameter" in out and "injectable" in out
    technique = ""
    for line in res.stdout.splitlines():
        if "type:" in line.lower():
            technique = line.strip()
            break
    return res, injectable, technique
