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

Two things are pluggable and get compared head to head:

- the **brain** (`agent/llm.py`) — local Gemma 4, or a frontier cloud model;
- the **training** (`agent/specialization.py`) — `untrained` vs `tool-trained`.

| Contender | Brain | Training |
|-----------|-------|----------|
| Gemma 4 (untrained) | local Gemma 4 | basic checks only |
| Gemma 4 (tool-trained) | **same** local Gemma 4 | the four classes + their tools/techniques |
| Frontier (untrained) | anthropic / openai | basic checks only |

The cloud contender is **untrained** on purpose: it tests whether raw model
capability can substitute for explicit tool-training. Because detection
techniques are gated by the specialization (not the model), a larger brain with
no training still can't run a technique it was never given — so this row shows
how much the *agent design* matters versus model size. Flip its `training` to
`"tool-trained"` in `eval/compare.py: default_specs` if you want the other view.

### What "training" means here (and the path to fine-tuning)

The baseline and tool-trained contenders use the **same base model** on purpose —
the only thing that differs is the specialization, so the comparison isolates the
effect of *training on the tools* from the effect of the *model*.

A specialization (`agent/specialization.py`) currently controls two things: the
system prompt the model reasons with, and which **detection techniques** each
subagent is allowed to run. The `untrained` profile knows only textbook checks
(immediate reflection, error-based SQLi). The `tool-trained` profile adds the
techniques that need method: **blind/boolean SQLi**, **stored (second-order) XSS**,
and **parameter discovery**. On the harder lab endpoints, only the tool-trained
agent catches the vuln — so recall roughly doubles.

This is deliberately decoupled from model weights so the experiment runs **without
a fine-tuned model** (which may be out of scope this term). The forward path, left
open for future work: replace the hand-authored `tool-trained` profile with a
genuinely fine-tuned Gemma 4 that has *learned* these techniques from the data in
`train/`. The agent code doesn't change — only where the knowledge comes from.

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

### Forensics — evidence trail for a vulnerable object

```bash
python -m demo.forensics            # per-finding dossier: request → response → proof
python -m demo.forensics --contrast # also show a safe endpoint correctly cleared
```

### System-level insights — what each approach means to run

```bash
python -m demo.insights             # privacy, cost, offline, latency, detection ceiling
```

### Precision / false-positive testing

The lab includes safe-but-tempting controls — a quote-stripping sanitizer, a
parameterized-SQL endpoint, and an escaped-stored endpoint — that try to trick
the tool-based checks. Precision stays 1.00 across them. (Expanding this suite is
what surfaced, and fixed, the command-injection false positive described in
`agent/subagents/cmdi.py`.)

### Environment variables for real runs

```
BASELINE_MODEL     local Ollama tag for both Gemma contenders  (default: gemma4)
TUNED_MODEL        tag for the tool-trained slot; defaults to BASELINE_MODEL so
                   both Gemma rows use the same weights and only the training
                   differs. Point it at a fine-tuned tag if/when you make one.
ANTHROPIC_API_KEY  required for --cloud anthropic
ANTHROPIC_MODEL    cloud model id                              (default: claude-sonnet-4-5)
OPENAI_API_KEY     required for --cloud openai
OPENAI_MODEL       cloud model id                              (default: gpt-4o)

# Microsoft Foundry / Azure OpenAI  (--cloud foundry)
AZURE_OPENAI_ENDPOINT     e.g. https://<resource>.openai.azure.com
AZURE_OPENAI_API_KEY      the resource key
AZURE_OPENAI_DEPLOYMENT   your deployment name (e.g. the gpt-5.4-pro deployment)
AZURE_OPENAI_API_VERSION  api version (default: 2024-10-21)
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
