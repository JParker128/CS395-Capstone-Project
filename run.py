#!/usr/bin/env python3
"""CLI entrypoint: run the agent against an authorized target.

    python run.py --target http://127.0.0.1:5000 --model gemma4
"""
from __future__ import annotations

import argparse
import json

from config import load
from agent.coordinator import Coordinator


def main() -> None:
    ap = argparse.ArgumentParser(description="Local AI pentest agent (CS395)")
    ap.add_argument("--target", required=True, help="base URL of authorized target")
    ap.add_argument("--model", default=None, help="override LLM model tag")
    args = ap.parse_args()

    cfg = load()
    if args.model:
        cfg.llm.model = args.model

    coord = Coordinator(cfg)
    report = coord.assess(args.target)

    findings = report["findings"]
    confirmed = [f for f in findings if f["confidence"] == "confirmed"
                 and f["vuln_class"] != "recon"]
    print(f"\nModel: {report['model']}   Target: {report['target']}")
    print(f"Elapsed: {report['elapsed_s']}s   Steps: {report['tool_calls']}")
    print(f"Confirmed vulnerabilities: {len(confirmed)}")
    for f in confirmed:
        print(f"  [{f['vuln_class']:>7}] {f['url']}  param={f['parameter']}")
    print(f"\nFull report: {report.get('_path')}")


if __name__ == "__main__":
    main()
