"""Tiny ANSI helpers for the terminal dashboard — standard library only.

No third-party deps (no `rich`). Colour is auto-disabled when stdout is not a
TTY or when NO_COLOR is set, so piping to a file stays clean.
"""
from __future__ import annotations

import os
import sys

IS_TTY = sys.stdout.isatty()
_ENABLED = IS_TTY and "NO_COLOR" not in os.environ

_CODES = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "magenta": "\033[35m", "cyan": "\033[36m",
    "white": "\033[37m", "grey": "\033[90m",
    "bgblue": "\033[44m",
}


def c(text: str, *styles: str) -> str:
    if not _ENABLED:
        return text
    pre = "".join(_CODES.get(s, "") for s in styles)
    return f"{pre}{text}{_CODES['reset']}" if pre else text


def visible_len(s: str) -> int:
    """Length ignoring ANSI escapes, for alignment."""
    out, i = 0, 0
    while i < len(s):
        if s[i] == "\033":
            while i < len(s) and s[i] != "m":
                i += 1
            i += 1
            continue
        out += 1
        i += 1
    return out


def pad(s: str, width: int, align: str = "left") -> str:
    gap = max(0, width - visible_len(s))
    if align == "right":
        return " " * gap + s
    if align == "center":
        left = gap // 2
        return " " * left + s + " " * (gap - left)
    return s + " " * gap


def rule(width: int, ch: str = "─", style: str | None = "grey") -> str:
    line = ch * width
    return c(line, style) if style else line


def banner(title: str, subtitle: str = "", width: int = 78) -> str:
    top = "╔" + "═" * (width - 2) + "╗"
    bot = "╚" + "═" * (width - 2) + "╝"
    mid = "║" + pad("  " + title, width - 2) + "║"
    lines = [c(top, "cyan"), c(mid, "cyan", "bold")]
    if subtitle:
        lines.append(c("║" + pad("  " + subtitle, width - 2) + "║", "cyan", "dim"))
    lines.append(c(bot, "cyan"))
    return "\n".join(lines)


def table(headers: list[str], rows: list[list[str]], aligns: list[str] | None = None,
          widths: list[int] | None = None) -> str:
    n = len(headers)
    aligns = aligns or ["left"] * n
    if widths is None:
        widths = []
        for i in range(n):
            w = visible_len(headers[i])
            for r in rows:
                w = max(w, visible_len(r[i]))
            widths.append(w + 2)
    def render_row(cells: list[str], style: str | None = None) -> str:
        parts = [pad(" " + cells[i], widths[i], aligns[i]) for i in range(n)]
        border = c("│", "grey")
        line = border + border.join(parts) + border
        return c(line, style) if style else line
    top = "┌" + "┬".join("─" * w for w in widths) + "┐"
    sep = "├" + "┼".join("─" * w for w in widths) + "┤"
    bot = "└" + "┴".join("─" * w for w in widths) + "┘"
    out = [c(top, "grey"),
           render_row([c(h, "bold") for h in headers]),
           c(sep, "grey")]
    for r in rows:
        out.append(render_row(r))
    out.append(c(bot, "grey"))
    return "\n".join(out)
