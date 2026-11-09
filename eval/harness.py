"""Evaluation harness.

Runs the agent against the lab, scores the result against ground truth, and
(optionally) does the baseline-vs-specialized comparison that is the project's
headline experiment.

    python -m eval.harness --model gemma4 --compare-baseline --baseline gemma4

Each run also emits training examples (see eval/collect_training_data via the
harness `--emit-training` flag) so later fine-tuning can learn from real runs.
"""
from __future__ import annotations

import argparse
import json
from urllib.parse import urlparse

from config import load
from agent.coordinator import Coordinator
from agent.schema import VulnClass
from eval.ground_truth import GROUND_TRUTH, expected_vulnerable, is_vulnerable
from eval.metrics import Scorecard


def _path_of(url: str) -> str:
    return urlparse(url).path or "/"


def score(report: dict) -> Scorecard:
    sc = Scorecard(total_expected=len(expected_vulnerable()),
                   elapsed_s=report.get("elapsed_s", 0.0),
                   steps=report.get("tool_calls", 0),
                   endpoints_tested=report.get("endpoints_tested", 0))

    confirmed = {
        (f["vuln_class"], _path_of(f["url"]), f["parameter"])
        for f in report["findings"]
        if f["confidence"] == "confirmed" and f["vuln_class"] != "recon"
    }

    # TP / FP against ground truth.
    for (vc, path, param) in confirmed:
        verdict = is_vulnerable(VulnClass(vc), path, param)
        if verdict is True:
            sc.true_positives += 1
            sc.correct_class += 1          # class matched by construction of the key
        elif verdict is False:
            sc.false_positives += 1
        else:
            sc.false_positives += 1        # confirmed something not in GT

    # Misses: vulnerable entries the agent did not confirm with the right class.
    for (vc, path, param) in expected_vulnerable():
        if (vc.value, path, param) not in confirmed:
            sc.misses += 1
    return sc


def run_once(model: str) -> tuple[dict, Scorecard]:
    cfg = load()
    cfg.llm.model = model
    report = Coordinator(cfg).assess("http://127.0.0.1:5000")
    return report, score(report)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="gemma4-pentest",
                    help="specialized / primary model tag")
    ap.add_argument("--compare-baseline", action="store_true")
    ap.add_argument("--baseline", default="gemma4",
                    help="stock model tag for comparison")
    args = ap.parse_args()

    rows = {}
    _, sc = run_once(args.model)
    rows[args.model] = sc.as_row()
    if args.compare_baseline:
        _, scb = run_once(args.baseline)
        rows[args.baseline] = scb.as_row()

    print(json.dumps(rows, indent=2))
    # Simple table for the report.
    cols = ["true_positives", "false_positives", "misses",
            "precision", "recall", "f1", "classification_accuracy",
            "steps", "elapsed_s"]
    print("\nmodel".ljust(22) + "".join(c[:9].rjust(11) for c in cols))
    for name, r in rows.items():
        print(name.ljust(22) + "".join(str(r[c]).rjust(11) for c in cols))


if __name__ == "__main__":
    main()
