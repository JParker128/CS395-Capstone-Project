"""Minimal HTTP helper for the subagents' own probes.

Used for the lightweight, benign detection probes (reflected-marker checks,
canary execution checks). Heavy lifting still goes to SQLMap/Nmap/etc.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

import requests


@dataclass
class Probe:
    status: int
    text: str
    url: str
    content_type: str = ""


def window(text: str, needle: str, pad: int = 50) -> str:
    """Return a readable slice of `text` around the first `needle`, for evidence."""
    i = text.find(needle)
    if i == -1:
        return (text[:pad * 2] + "…") if len(text) > pad * 2 else text
    start, end = max(0, i - pad), min(len(text), i + len(needle) + pad)
    snip = text[start:end].replace("\n", " ").strip()
    return ("…" if start > 0 else "") + snip + ("…" if end < len(text) else "")


def send(url: str, param: str | None = None, value: str | None = None,
         method: str = "GET", timeout: int = 15) -> Probe:
    try:
        if method == "GET":
            full = url
            if param is not None:
                sep = "&" if "?" in url else "?"
                full = f"{url}{sep}{urlencode({param: value})}"
            r = requests.get(full, timeout=timeout)
            return Probe(r.status_code, r.text, full,
                         r.headers.get("content-type", ""))
        else:
            r = requests.post(url, data={param: value} if param else None,
                              timeout=timeout)
            return Probe(r.status_code, r.text, url,
                         r.headers.get("content-type", ""))
    except requests.RequestException as e:
        return Probe(0, f"[request error: {e}]", url)
