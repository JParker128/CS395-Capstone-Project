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
  demo/
    tui.py               # terminal dashboard (3-way comparison, stdlib only)
    ui.py                # tiny ANSI table/colour helpers
  agent/
    llm.py               # pluggable brains: local Gemma 4, Anthropic, OpenAI, mock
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

## Three-way comparison + dashboard

The agent's reasoning layer is pluggable (`agent/llm.py`), so the *same* agent
can be driven by three different brains and compared head to head:

| Brain | Provider | How |
|-------|----------|-----|
| Gemma 4, untrained | local | stock Ollama tag (baseline) |
| Gemma 4, fine-tuned | local | your specialized tag |
| Frontier model | anthropic / openai | cloud API, via `requests` (no SDK needed) |

### Terminal dashboard (the thing to show off)

```bash
# zero-setup: runs with SIMULATED brains so you can see the whole UI immediately
python -m demo.tui

# the real benchmark once models are set up:
ollama serve
export ANTHROPIC_API_KEY=sk-...        # or OPENAI_API_KEY
python -m demo.tui --real --cloud anthropic
```

It starts the lab, runs all three brains against it live, and prints a
colourised scorecard plus a per-vulnerability detection matrix. Standard library
only — no `rich` dependency.

### Plain table (for the report)

```bash
python -m eval.compare            # simulated
python -m eval.compare --real --cloud anthropic
```

### Environment variables for real runs

```
BASELINE_MODEL     local Ollama tag for the untrained model   (default: gemma4)
TUNED_MODEL        local Ollama tag for the fine-tuned model   (default: gemma4-pentest)
ANTHROPIC_API_KEY  required for --cloud anthropic
ANTHROPIC_MODEL    cloud model id                              (default: claude-sonnet-4-5)
OPENAI_API_KEY     required for --cloud openai
OPENAI_MODEL       cloud model id                              (default: gpt-4o)
```

> The cloud model only does the agent's *reasoning* (which endpoints to probe,
> whether to escalate). The probes themselves are the same benign, local-lab
> checks. Note that using a cloud model sends the target's endpoint/response
> context off your machine — the local Gemma 4 path keeps everything on-box,
> which is one of the trade-offs worth discussing in your write-up.

### Simulated mode

With no models configured, `demo.tui` and `eval.compare` use deterministic
*simulated* brains (`agent/llm.py: MOCK_PROFILES`) purely so the UI runs with
zero setup. They are clearly labelled SIMULATED and are not claims about any
real model — swap in `--real` for actual measurements.
