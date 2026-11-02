"""Nmap wrapper: discover open services on an authorized host."""
from __future__ import annotations

import re

from config import ToolConfig
from .runner import run, ToolResult


def scan_services(cfg: ToolConfig, host: str) -> tuple[ToolResult, list[dict]]:
    """Run a service/version scan and parse open ports.

    Uses a light, default scan (-sV on common ports). Returns the raw result
    plus a normalized list of {port, proto, service, version}.
    """
    cmd = [cfg.nmap, "-sV", "-T4", "--top-ports", "100", host]
    res = run(cmd, cfg.per_tool_timeout_s)
    services: list[dict] = []
    # Lines look like:  80/tcp   open  http    Apache httpd 2.4.57
    line_re = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$")
    for line in res.stdout.splitlines():
        m = line_re.match(line.strip())
        if m:
            port, proto, service, version = m.groups()
            services.append(
                {
                    "port": int(port),
                    "proto": proto,
                    "service": service,
                    "version": version.strip(),
                }
            )
    return res, services
