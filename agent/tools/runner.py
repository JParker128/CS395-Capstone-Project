"""Safe subprocess wrapper for external security tools.

All tool invocations go through `run()` so we get, in one place:
  * a hard timeout (no hung runs),
  * argument-list execution (never shell=True, so no accidental injection),
  * captured stdout/stderr, and
  * a per-run counter enforced by the coordinator.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class ToolResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


def ensure_available(binary: str) -> bool:
    """True if the tool is installed and on PATH."""
    return shutil.which(binary) is not None


def run(cmd: list[str], timeout_s: int) -> ToolResult:
    """Execute an external tool. `cmd` is an argument list, never a shell string."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return ToolResult(cmd, proc.returncode, proc.stdout, proc.stderr)
    except subprocess.TimeoutExpired as e:
        return ToolResult(
            cmd,
            returncode=-1,
            stdout=e.stdout or "",
            stderr=(e.stderr or "") + "\n[timed out]",
            timed_out=True,
        )
    except FileNotFoundError:
        return ToolResult(cmd, -1, "", f"[not found: {cmd[0]}]")
