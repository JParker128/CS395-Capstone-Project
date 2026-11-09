"""Terminal dashboard: baseline vs fine-tuned vs cloud, head to head.

Runs the three-way comparison against the lab and renders it as a live,
colourised terminal report — a self-contained thing to show off. Standard
library only.

    # zero-setup simulated demo (no models needed):
    python -m demo.tui

    # drive the real models instead:
    #   ollama serve ; export ANTHROPIC_API_KEY=...
    python -m demo.tui --real --cloud anthropic
"""
from __future__ import annotations

import argparse
import sys
import time
from urllib.parse import urlparse

from config import load
from agent.llm import ModelSpec
from eval.compare import default_specs, run_comparison, serve_lab_in_thread
from eval.ground_truth import GROUND_TRUTH, expected_vulnerable
from eval.metrics import Scorecard
from demo import ui

CLASS_ORDER = ["xss", "sqli", "cmdi", "rfi_rce"]
CLASS_LABEL = {"xss": "XSS", "sqli": "SQLi", "cmdi": "CmdI", "rfi_rce": "RFI/RCE"}


def _path(url: str) -> str:
    return urlparse(url).path or "/"


def detection_matrix(report: dict) -> dict[str, tuple[int, int]]:
    """Per class: (vulnerable endpoints confirmed, total vulnerable endpoints)."""
    vuln_eps = [(c.value, p) for (c, p, _par) in expected_vulnerable()]
    confirmed = {(f["vuln_class"], _path(f["url"]))
                 for f in report["findings"]
                 if f["confidence"] == "confirmed"}
    out: dict[str, tuple[int, int]] = {}
    for cls in CLASS_ORDER:
        eps = [p for (c, p) in vuln_eps if c == cls]
        found = sum(1 for p in eps if (cls, p) in confirmed)
        out[cls] = (found, len(eps))
    return out


def _mark(found: int, total: int) -> str:
    if total == 0:
        return ui.c("–", "grey")
    if found == total:
        return ui.c("✓", "green")
    if found == 0:
        return ui.c("✗", "red")
    return ui.c(f"{found}/{total}", "yellow")


def _metric_cell(value, good: bool | None = None) -> str:
    s = str(value)
    if good is True:
        return ui.c(s, "green")
    if good is False:
        return ui.c(s, "red")
    return s


def live_header(spec: ModelSpec) -> None:
    # Only draw the transient "running…" line on a real terminal, where the
    # carriage return below overwrites it. When piped, skip it.
    if ui.IS_TTY:
        sys.stdout.write(ui.c("  ▶ ", "yellow") + ui.pad(spec.label, 24)
                         + ui.c("running…", "dim"))
        sys.stdout.flush()


def live_result(spec: ModelSpec, report: dict, sc: Scorecard) -> None:
    mat = detection_matrix(report)
    marks = " ".join(_mark(*mat[cl]) for cl in CLASS_ORDER)
    verdict = (ui.c("ALL FOUND", "green", "bold") if sc.misses == 0
               else ui.c(f"{sc.misses} MISSED", "red", "bold"))
    prefix = "\r" if ui.IS_TTY else ""
    sys.stdout.write(prefix + ui.c("  ● ", "green") + ui.pad(spec.label, 24)
                     + marks + "   " + verdict
                     + ui.c(f"   {sc.endpoints_tested} probes, {sc.elapsed_s}s",
                            "grey") + "\n")
    sys.stdout.flush()


def render_comparison(results) -> str:
    headers = ["Model", "TP", "FP", "Miss", "Prec", "Rec", "F1",
               "Probes", "Time(s)"]
    aligns = ["left"] + ["right"] * 8
    rows = []
    best_probes = min(sc.endpoints_tested for _s, _r, sc in results)
    for spec, _report, sc in results:
        r = sc.as_row()
        rows.append([
            spec.label,
            _metric_cell(r["true_positives"], r["true_positives"] == sc.total_expected),
            _metric_cell(r["false_positives"], r["false_positives"] == 0),
            _metric_cell(r["misses"], r["misses"] == 0),
            f'{r["precision"]:.2f}',
            _metric_cell(f'{r["recall"]:.2f}', r["recall"] == 1.0),
            f'{r["f1"]:.3f}',
            _metric_cell(r["endpoints_tested"],
                         r["endpoints_tested"] == best_probes),
            f'{r["elapsed_s"]}',
        ])
    return ui.table(headers, rows, aligns)


def render_matrix(results) -> str:
    headers = ["Model"] + [CLASS_LABEL[c] for c in CLASS_ORDER]
    aligns = ["left"] + ["center"] * len(CLASS_ORDER)
    rows = []
    for spec, report, _sc in results:
        mat = detection_matrix(report)
        cells = [_mark(*mat[c]) for c in CLASS_ORDER]
        rows.append([spec.label] + cells)
    return ui.table(headers, rows, aligns)


def main() -> None:
    ap = argparse.ArgumentParser(description="Pentest-agent comparison dashboard")
    ap.add_argument("--real", action="store_true",
                    help="use real local + cloud models instead of simulated")
    ap.add_argument("--cloud", choices=["anthropic", "openai", "foundry"],
                    default="anthropic")
    ap.add_argument("--no-lab", action="store_true")
    args = ap.parse_args()

    mode = "REAL MODELS" if args.real else "SIMULATED (no models configured)"
    print()
    print(ui.banner("Local AI Penetration-Testing Agent — Model Comparison",
                    f"XSS · SQLi · CmdI · RFI/RCE     mode: {mode}"))
    print()

    if not args.no_lab:
        print(ui.c("  Starting controlled lab target on http://127.0.0.1:5000 …",
                   "dim"))
        serve_lab_in_thread()

    specs = default_specs(real=args.real, cloud=args.cloud)
    print(ui.c("  Detection per class:  "
               + "  ".join(CLASS_LABEL[c] for c in CLASS_ORDER), "dim"))
    print(ui.rule(78))
    results = run_comparison(specs, on_start=live_header, on_done=live_result)
    print(ui.rule(78))
    print()

    print(ui.c("  Scorecard (vs. known ground truth)", "bold"))
    print(render_comparison(results))
    print()
    print(ui.c("  Vulnerability detection matrix", "bold"))
    print(render_matrix(results))
    print()

    # Headline takeaway.
    by_label = {s.label: sc for s, _r, sc in results}
    base = next((sc for l, sc in by_label.items() if "untrained" in l.lower()), None)
    tuned = next((sc for l, sc in by_label.items() if "trained" in l.lower()
                  and "untrained" not in l.lower()), None)
    if base and tuned:
        print(ui.c("  Takeaway: ", "bold")
              + f"tool-training changed recall {base.recall:.2f} → {tuned.recall:.2f} "
              + f"({base.true_positives} → {tuned.true_positives} of "
              + f"{tuned.total_expected} vulns found).")
    if not args.real:
        print(ui.c("  Note: brains are SIMULATED stand-ins so the dashboard runs "
                   "with zero setup.", "yellow", "dim"))
        print(ui.c("        Run with --real once Ollama + an API key are set to "
                   "benchmark actual models.", "yellow", "dim"))
    print()


if __name__ == "__main__":
    main()
