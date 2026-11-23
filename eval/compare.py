"""Multi-model comparison.

Runs the same agent against the same lab with several reasoning brains and
scores each one, producing the head-to-head table that is the project's central
experiment:

    baseline Gemma 4  vs  fine-tuned Gemma 4  vs  a frontier cloud model

Two ways to define the line-up:

  * `default_specs()` — a ready-made three-way set. By default it uses offline
    MOCK brains so the comparison runs with zero setup; pass `real=True` to wire
    the local Ollama tags and a cloud provider instead.
  * build your own list of ModelSpec and pass it to `run_comparison`.
"""
from __future__ import annotations

import argparse
import os
import threading
import time

from config import Config, load
from agent.coordinator import Coordinator
from agent.llm import ModelSpec
from agent.specialization import get as get_spec
from eval.harness import score
from eval.metrics import Scorecard


LAB_URL = "http://127.0.0.1:5000"


def default_specs(real: bool = False, cloud: str = "anthropic") -> list[ModelSpec]:
    """The canonical three-way line-up.

    real=False -> simulated brains (offline demo).
    real=True  -> local baseline + local fine-tuned + a cloud frontier model.
    """
    if not real:
        return [
            ModelSpec("Gemma 4 (untrained)", "mock", "baseline", training="untrained"),
            ModelSpec("Gemma 4 (tool-augmented)", "mock", "specialized", training="tool-augmented"),
            ModelSpec("Frontier (untrained)", "mock", "frontier", training="untrained"),
        ]
    if cloud == "anthropic":
        cloud_spec = ModelSpec("Claude (untrained)", "anthropic",
                               os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
                               training="untrained")
    elif cloud == "foundry":
        cloud_spec = ModelSpec("Foundry GPT (untrained)", "foundry",
                               os.environ.get("AZURE_OPENAI_DEPLOYMENT", ""),
                               training="untrained")
    else:
        cloud_spec = ModelSpec("GPT (untrained)", "openai",
                               os.environ.get("OPENAI_MODEL", "gpt-4o"),
                               training="untrained")
    # Baseline and tool-trained use the SAME base model on purpose: the only
    # thing that differs is the specialization. That isolates the effect of
    # training from the effect of the model.
    base_model = os.environ.get("BASELINE_MODEL", "gemma4")
    return [
        ModelSpec("Gemma 4 (untrained)", "local", base_model, training="untrained"),
        ModelSpec("Gemma 4 (tool-augmented)", "local",
                  os.environ.get("TUNED_MODEL", base_model), training="tool-augmented"),
        cloud_spec,
    ]


def run_spec(spec: ModelSpec, cfg: Config, target: str = LAB_URL
             ) -> tuple[dict, Scorecard]:
    llm = spec.build(cfg.llm)
    specialization = get_spec(spec.training)
    report = Coordinator(cfg, llm=llm, spec=specialization).assess(target)
    sc = score(report)
    return report, sc


def run_comparison(specs: list[ModelSpec], cfg: Config | None = None,
                   target: str = LAB_URL,
                   on_start=None, on_done=None) -> list[tuple[ModelSpec, dict, Scorecard]]:
    """Run every spec against the target. Optional callbacks drive a live UI."""
    cfg = cfg or load()
    results = []
    for spec in specs:
        if on_start:
            on_start(spec)
        report, sc = run_spec(spec, cfg, target)
        results.append((spec, report, sc))
        if on_done:
            on_done(spec, report, sc)
    return results


# --------------------------------------------------------------------------- #
#  Optional self-contained lab (so this runs as one command)
# --------------------------------------------------------------------------- #
def serve_lab_in_thread() -> None:
    from werkzeug.serving import make_server
    from lab.vulnerable_app.app import app
    srv = make_server("127.0.0.1", 5000, app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.8)


def main() -> None:
    ap = argparse.ArgumentParser(description="Compare reasoning brains head-to-head")
    ap.add_argument("--real", action="store_true",
                    help="use real local + cloud models instead of mock brains")
    ap.add_argument("--cloud", choices=["anthropic", "openai", "foundry"],
                    default="anthropic")
    ap.add_argument("--no-lab", action="store_true",
                    help="assume a lab is already running at :5000")
    args = ap.parse_args()

    if not args.no_lab:
        serve_lab_in_thread()

    specs = default_specs(real=args.real, cloud=args.cloud)
    results = run_comparison(specs)

    cols = ["true_positives", "false_positives", "misses", "precision",
            "recall", "f1", "classification_accuracy", "endpoints_tested",
            "elapsed_s"]
    head = "model".ljust(22) + "".join(c[:10].rjust(12) for c in cols)
    print(head)
    print("-" * len(head))
    for spec, _report, sc in results:
        r = sc.as_row()
        print(spec.label.ljust(22) + "".join(str(r[c]).rjust(12) for c in cols))


if __name__ == "__main__":
    main()
