"""Forensic report for a vulnerable object.

Runs the tool-trained agent against the lab and prints, for each confirmed
finding, the full evidence trail: what was sent, what came back, and why that
proves the vulnerability. With --contrast it also shows a safe-but-tempting
endpoint that was correctly *cleared*, to demonstrate that the agent
distinguishes real execution from reflection.

    python -m demo.forensics                 # all confirmed objects
    python -m demo.forensics --only cmdi     # one class
    python -m demo.forensics --contrast      # also show a cleared safe control
"""
from __future__ import annotations

import argparse

from config import load
from agent.coordinator import Coordinator
from agent.llm import ModelSpec
from agent.specialization import TOOL_TRAINED
from eval.compare import serve_lab_in_thread
from demo import ui

CLASS_TITLE = {"xss": "CROSS-SITE SCRIPTING", "sqli": "SQL INJECTION",
               "cmdi": "COMMAND INJECTION", "rfi_rce": "FILE INCLUSION / RCE"}


def dossier(finding: dict, idx: int) -> str:
    vc = finding["vuln_class"]
    title = CLASS_TITLE.get(vc, vc.upper())
    ev = finding.get("evidence", [{}])
    lead = ev[0]
    lines = []
    lines.append(ui.c(f"  ┌─ FORENSIC RECORD {idx} — {title} "
                      + "─" * max(0, 44 - len(title)), "cyan", "bold"))
    lines.append(ui.c("  │ ", "cyan") + ui.c("Object     ", "bold")
                 + f"{finding['url']}  (parameter: {finding['parameter'] or '—'})")
    techniques = ", ".join(e.get("source", "") for e in ev if e.get("source"))
    lines.append(ui.c("  │ ", "cyan") + ui.c("Technique  ", "bold") + techniques)
    verdict = finding["confidence"].upper()
    vcolor = "green" if verdict == "CONFIRMED" else "yellow"
    lines.append(ui.c("  │ ", "cyan") + ui.c("Verdict    ", "bold")
                 + ui.c(verdict, vcolor, "bold"))
    lines.append(ui.c("  │", "cyan"))
    lines.append(ui.c("  │ ", "cyan") + ui.c("Request sent", "bold"))
    lines.append(ui.c("  │   ", "cyan") + ui.c(lead.get("request", "—"), "blue"))
    lines.append(ui.c("  │ ", "cyan") + ui.c("Evidence (server response)", "bold"))
    for e in ev:
        exc = e.get("response_excerpt", "")
        if exc:
            lines.append(ui.c("  │   ", "cyan") + _wrap(exc, 88))
    rec = finding.get("recommendation")
    if rec:
        lines.append(ui.c("  │ ", "cyan") + ui.c("Remediation ", "bold") + ui.c(rec, "grey"))
    lines.append(ui.c("  └" + "─" * 68, "cyan"))
    return "\n".join(lines)


def _wrap(text: str, width: int) -> str:
    out, line = [], ""
    for word in text.split(" "):
        if len(line) + len(word) + 1 > width:
            out.append(line)
            line = "    " + word
        else:
            line = (line + " " + word) if line else word
    if line:
        out.append(line)
    joiner = "\n" + ui.c("  │   ", "cyan")
    return joiner.join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="limit to one class: xss|sqli|cmdi|rfi_rce")
    ap.add_argument("--contrast", action="store_true",
                    help="also show a safe endpoint that was correctly cleared")
    ap.add_argument("--no-lab", action="store_true")
    args = ap.parse_args()

    if not args.no_lab:
        serve_lab_in_thread()

    cfg = load()
    llm = ModelSpec("tool-augmented", "mock", "specialized",
                    training="tool-augmented").build(cfg.llm)
    report = Coordinator(cfg, llm=llm, spec=TOOL_TRAINED).assess("http://127.0.0.1:5000")

    findings = report["findings"]
    confirmed = [f for f in findings
                 if f["confidence"] == "confirmed" and f["vuln_class"] != "recon"]
    if args.only:
        confirmed = [f for f in confirmed if f["vuln_class"] == args.only]

    print()
    print(ui.banner("Forensic evidence — confirmed vulnerable objects",
                    f"{len(confirmed)} objects · tool-augmented agent · controlled lab"))
    print()
    for i, f in enumerate(confirmed, 1):
        print(dossier(f, i))
        print()

    if args.contrast:
        cleared = [f for f in findings
                   if f["confidence"] == "cleared"
                   and f["vuln_class"] == "cmdi"
                   and "sanitize" in f["url"]]
        if cleared:
            print(ui.c("  — CONTRAST: a tempting endpoint correctly cleared —", "yellow", "bold"))
            print()
            print(dossier(cleared[0], 0))
            print()


if __name__ == "__main__":
    main()
