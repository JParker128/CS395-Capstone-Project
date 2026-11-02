# Local AI-Powered Penetration Testing Agent

A locally-hosted, Gemma-based multi-agent system that investigates a focused set
of web/host vulnerability classes — **XSS, SQL injection, command injection, and
RFI/RCE** — by orchestrating standard penetration-testing tools and interpreting
their output.

This repository is the engineering scaffold for the CS395 capstone. It implements:

- A **coordinator agent** that plans a test, delegates to specialists, and decides
  whether more testing is warranted.
- **Vulnerability-specialist subagents** (recon, XSS, SQLi, command injection,
  RFI/RCE), each with a narrow responsibility.
- **Tool wrappers** that shell out to Nmap, SQLMap, Nikto, and Gobuster and
  normalize their output into structured findings.
- A **local LLM wrapper** (Ollama by default) so the same code runs against a
  baseline model and a fine-tuned model for comparison.
- A **controlled vulnerable lab app** and an **evaluation harness** with ground
  truth and metrics (true/false positives, misses, classification accuracy,
  steps, wall-clock time).

## ⚠️ Authorized use only

Everything here is built for a controlled lab. The bundled target binds to
`127.0.0.1`. Point the agent **only** at systems you own or have written
authorization to test. Detection probes are benign; command-injection and
RFI/RCE checks confirm execution with a harmless canary marker rather than a
destructive payload.

## Layout

```
pentest-agent/
  config.py              # central configuration
  run.py                 # CLI entrypoint: run the agent against a target
  agent/
    llm.py               # local model wrapper (baseline vs fine-tuned)
    coordinator.py       # orchestrating agent
    schema.py            # Finding / Evidence dataclasses
    subagents/
      base.py
      recon.py
      xss.py
      sqli.py
      cmdi.py
      rfi_rce.py
    tools/
      runner.py          # safe subprocess wrapper
      nmap.py  sqlmap.py  nikto.py  gobuster.py
  lab/
    vulnerable_app/      # intentionally vulnerable Flask app (localhost only)
  eval/
    ground_truth.py      # expected findings for the lab
    harness.py           # runs the agent, scores against ground truth
    metrics.py           # precision / recall / accuracy helpers
```

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1. start a local model (example: Ollama)
ollama pull gemma3        # or your fine-tuned tag, e.g. gemma3-pentest
ollama serve

# 2. start the controlled lab target in another shell
python -m lab.vulnerable_app.app        # serves http://127.0.0.1:5000

# 3. run the agent against the lab
python run.py --target http://127.0.0.1:5000 --model gemma3

# 4. score a full run against ground truth
python -m eval.harness --model gemma3 --compare-baseline
```

## Baseline vs. specialized comparison

`eval/harness.py` runs the same target twice — once with `--model` pointed at the
stock model and once at your fine-tuned tag — and writes a side-by-side metrics
table. That comparison is the core experimental result for the project.
