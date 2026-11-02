"""Build a fine-tuning dataset from recorded test runs.

Each run transcript (runs/run-*.json) records what each subagent observed and
the structured finding it produced. We convert those into supervised examples:

    input:  the context a specialist saw (endpoint, tool/probe output excerpt)
    output: the correct structured decision (vuln_class + confidence + reason)

Examples are kept ONLY for the four target classes (XSS, SQLi, cmdi, RFI/RCE).
When ground truth is available (lab runs) we keep only examples whose recorded
verdict agrees with ground truth, so the model learns from *correct* outcomes
rather than from its own mistakes. Runs against non-lab authorized targets can
be labeled manually with `label.py` before inclusion.

    python -m train.collect --runs runs --out data/train.jsonl --split
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import random
from urllib.parse import urlparse

from agent.schema import VulnClass
from eval.ground_truth import is_vulnerable

TARGET_CLASSES = {VulnClass.XSS.value, VulnClass.SQLI.value,
                  VulnClass.CMDI.value, VulnClass.RFI_RCE.value}

SYSTEM_PROMPT = (
    "You are a penetration-testing specialist restricted to four vulnerability "
    "classes: XSS, SQL injection, command injection, and RFI/RCE. Given an "
    "endpoint and the evidence gathered, decide the vulnerability class, a "
    "confidence (confirmed/suspected/cleared), and a short justification. Only "
    "report 'confirmed' when the evidence proves it."
)


def _path_of(url: str) -> str:
    return urlparse(url).path or "/"


def example_from_finding(f: dict) -> dict | None:
    vc = f.get("vuln_class")
    if vc not in TARGET_CLASSES:
        return None
    evidence_text = "\n".join(
        f"- [{e.get('source')}] req={e.get('request','')} "
        f"resp={e.get('response_excerpt','')}"
        for e in f.get("evidence", [])
    )
    user = (f"Endpoint: {f.get('url')}  parameter: {f.get('parameter','')}\n"
            f"Evidence:\n{evidence_text}\n\n"
            "Return JSON: {\"vuln_class\":..., \"confidence\":..., \"reason\":...}")
    target = {
        "vuln_class": vc,
        "confidence": f.get("confidence"),
        "reason": (f.get("evidence") or [{}])[0].get("response_excerpt", ""),
    }
    return {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
            {"role": "assistant", "content": json.dumps(target)},
        ]
    }


def keep_if_correct(f: dict, require_ground_truth: bool) -> bool:
    """Keep an example only if its recorded verdict matches ground truth.

    For non-lab targets with no ground truth, keep only if not requiring it.
    """
    vc, path, param = f.get("vuln_class"), _path_of(f.get("url", "")), f.get("parameter", "")
    try:
        gt = is_vulnerable(VulnClass(vc), path, param)
    except ValueError:
        gt = None
    if gt is None:
        return not require_ground_truth
    confirmed = f.get("confidence") == "confirmed"
    # Correct if (vulnerable & confirmed) or (safe & not confirmed).
    return (gt and confirmed) or ((not gt) and not confirmed)


def collect(runs_dir: str, require_ground_truth: bool) -> list[dict]:
    examples: list[dict] = []
    for path in sorted(glob.glob(os.path.join(runs_dir, "run-*.json"))):
        with open(path) as fh:
            report = json.load(fh)
        for f in report.get("findings", []):
            if not keep_if_correct(f, require_ground_truth):
                continue
            ex = example_from_finding(f)
            if ex:
                examples.append(ex)
    return examples


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="runs")
    ap.add_argument("--out", default="data/train.jsonl")
    ap.add_argument("--require-ground-truth", action="store_true",
                    help="only keep examples verifiable against lab ground truth")
    ap.add_argument("--split", action="store_true",
                    help="also write a held-out data/eval.jsonl (80/20)")
    args = ap.parse_args()

    examples = collect(args.runs, args.require_ground_truth)
    random.seed(395)
    random.shuffle(examples)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)

    if args.split:
        cut = int(len(examples) * 0.8)
        train, ev = examples[:cut], examples[cut:]
        _write(args.out, train)
        _write(os.path.join(os.path.dirname(args.out), "eval.jsonl"), ev)
        print(f"wrote {len(train)} train / {len(ev)} eval examples")
    else:
        _write(args.out, examples)
        print(f"wrote {len(examples)} examples -> {args.out}")


def _write(path: str, rows: list[dict]) -> None:
    with open(path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    main()
