# Local AI-Powered Penetration-Testing Agent

A locally hosted, specialized AI agent that detects and investigates four common
web-vulnerability classes — **XSS, SQL injection, command injection, and
RFI/RCE** — by orchestrating standard penetration-testing tools and interpreting
their output. The project's central experiment: does **training an agent on the
tools and techniques** improve what it finds, compared to a bigger model or no
training at all?

> **CS395 Capstone.** Built around published work (PentestGPT, PentAGI) and
> standard methodology (NIST SP 800-115, OWASP WSTG).

## ⚠️ Authorized use only

Everything here targets a **controlled lab that binds to `127.0.0.1`**. The
coordinator refuses any non-loopback host. Detection is **benign by design** —
it proves a vulnerability with a harmless marker or a computed value, never a
destructive payload. Point the agent only at systems you own or are explicitly
authorized to test.

---

## Key ideas

- **Reasoning vs. evidence.** The model *reasons* (which endpoints to probe,
  when to escalate); the tools and probes provide the *evidence*. A plausible
  explanation is never treated as a confirmed finding.
- **Specialization, not just model size.** A `Specialization` profile controls
  the system prompt and which detection techniques each subagent may run:
  - `untrained` — naive textbook checks only.
  - `tool-augmented` — adds the techniques that need method (stored XSS, blind
    SQLi, parameter discovery) **and validates** basic signals to avoid false
    positives.
- **Decoupled from weights.** Specialization is delivered as agent knowledge +
  prompt, so the comparison runs **without a fine-tuned model**. The forward
  path (future work) is to replace the hand-authored `tool-augmented` profile with
  a genuinely fine-tuned Gemma 4 — the agent code doesn't change.

---

## Quick start

```bash
python -m venv .venv
# Windows:  .\.venv\Scripts\Activate.ps1
# macOS/Linux:  source .venv/bin/activate
pip install flask requests

# zero-setup demo — simulated reasoning, no models or keys needed
python -m demo.tui
```

That starts the lab internally, runs all three contenders against it, and prints
a colorized scorecard plus a per-vulnerability detection matrix. Standard library
only — no `rich` dependency.

## Commands

| Command | What it does |
|---|---|
| `python -m demo.tui` | Three-way comparison dashboard (live run + scorecard + matrix) |
| `python -m demo.forensics --contrast` | Per-finding evidence dossier: request → response → proof |
| `python -m demo.insights` | System-level trade-offs of each approach |
| `python -m eval.compare` | Plain comparison table (for the report) |
| `python -m eval.smoke_test` | Quick correctness check against ground truth |
| `python run.py --target http://127.0.0.1:5000` | Run the agent against a target yourself |
| `python -m lab.vulnerable_app.app` | Start the controlled lab on `:5000` |

Add `--real` to `demo.tui` / `eval.compare` to use real models instead of the
simulated reasoning layer (see **Models** below).

---

## The three-way comparison

Two things are pluggable and compared head to head: the **brain** (which model)
and the **training** (what techniques it knows).

| Contender | Brain | Training |
|-----------|-------|----------|
| Gemma 4 (untrained) | local Gemma 4 | basic checks only |
| Gemma 4 (tool-augmented) | **same** local Gemma 4 | the four classes + their tools/techniques |
| Frontier (untrained) | cloud (Anthropic / OpenAI / Foundry) | basic checks only |

The two Gemma contenders use the **same base model** on purpose — the only
difference is training — which isolates the effect of specialization from the
effect of the model. The cloud contender is untrained to test whether raw
capability can substitute for training (it can't: it can't run a technique it
was never given).

### Detection techniques

| Class | Basic (untrained) | Advanced (tool-augmented) |
|---|---|---|
| XSS | reflected marker | stored / second-order; **content-type validation** |
| SQL injection | error-based | blind/boolean differential; **error-trigger validation** |
| Command injection | echo canary (reflection-prone) | **computed** canary (reflection- & sanitizer-proof) |
| RFI / RCE | inclusion oracle | — |
| Attack surface | documented params | parameter discovery (fuzzing) |

### Precision / false-positive testing

The lab includes safe-but-tempting controls designed to trick each naive check —
a `text/plain` reflector, a page that merely mentions "SQL syntax", and a
quote-stripping sanitizer. The **untrained** agent takes the bait (false
positives); the **tool-augmented** agent validates and clears all of them.
Expanding this suite is what surfaced, and fixed, a real command-injection false
positive (see `agent/subagents/cmdi.py`).

### Preliminary results

Scored against the controlled lab (20 planted vulnerabilities + safe controls),
using the **simulated reasoning layer**:

| Contender | Found | False+ | Precision | Recall | F1 |
|---|---|---|---|---|---|
| Gemma 4 · untrained | 10 / 20 | 8 | 0.56 | 0.50 | 0.53 |
| Gemma 4 · tool-augmented | 20 / 20 | 0 | 1.00 | 1.00 | 1.00 |
| Frontier · untrained | 10 / 20 | 8 | 0.56 | 0.50 | 0.53 |

> These numbers use simulated reasoning so the pipeline runs with zero setup.
> They are **not** claims about any real model — run `--real` for actual
> measurements. Takeaway: **training drives both detection and precision; model
> size drives neither.**

---

## Models

### Local (Gemma 4 via Ollama)

```bash
ollama pull gemma4        # or the current Gemma tag; the project is tag-agnostic
python -m demo.tui --real
```

### Cloud (reasoning only; probes stay local)

```bash
# Anthropic
export ANTHROPIC_API_KEY=...
python -m demo.tui --real --cloud anthropic

# OpenAI
export OPENAI_API_KEY=...
python -m demo.tui --real --cloud openai

# Microsoft Foundry / Azure OpenAI
export AZURE_OPENAI_ENDPOINT=https://<resource>.openai.azure.com
export AZURE_OPENAI_API_KEY=...
export AZURE_OPENAI_DEPLOYMENT=<your-deployment-name>
python -m demo.tui --real --cloud foundry
```

Cloud providers are called over plain HTTPS with `requests` (no vendor SDKs).
Note the cloud path sends target endpoint/response context off-box; the local
path keeps the whole engagement on-device.

### Environment variables

```
BASELINE_MODEL           local Ollama tag for both Gemma contenders  (default: gemma4)
TUNED_MODEL              tag for the tool-augmented slot; defaults to BASELINE_MODEL
ANTHROPIC_API_KEY        required for --cloud anthropic
ANTHROPIC_MODEL          cloud model id                              (default: claude-sonnet-4-5)
OPENAI_API_KEY           required for --cloud openai
OPENAI_MODEL             cloud model id                              (default: gpt-4o)
AZURE_OPENAI_ENDPOINT    Foundry resource endpoint
AZURE_OPENAI_API_KEY     Foundry resource key
AZURE_OPENAI_DEPLOYMENT  Foundry deployment name
AZURE_OPENAI_API_VERSION Foundry api version                         (default: 2024-10-21)
```

---

## Training pipeline (future work)

Each run can be turned into fine-tuning data; the hooks are in place to replace
the hand-authored `tool-augmented` profile with a real fine-tuned model.

```bash
python run.py --target http://127.0.0.1:5000          # produce run transcripts
python -m train.collect --runs runs --require-ground-truth --split
python -m train.finetune --data data/train.jsonl --base google/gemma-4-2b-it
# then merge → GGUF → ollama create   (see train/export_to_ollama.md)
```

`train/collect.py` keeps only examples for the four target classes whose recorded
verdict matches ground truth, so the model learns from verified outcomes.

---

## Repository layout

```
pentest-agent/
  run.py                    CLI: run the agent against a target
  config.py                 central configuration (models, tools, safety)
  agent/
    llm.py                  pluggable brains: local Gemma, Anthropic, OpenAI, Foundry, mock
    specialization.py       untrained vs tool-augmented profiles (technique gating)
    coordinator.py          orchestrator: authorization, recon, dispatch, adjudication
    schema.py               Finding / Evidence / Target types
    subagents/              recon, xss, sqli, cmdi, rfi_rce
    tools/                  wrappers for nmap, sqlmap, nikto, gobuster + HTTP probes
  lab/vulnerable_app/       controlled vulnerable Flask app (localhost only)
  eval/
    ground_truth.py         expected findings + safe controls
    harness.py / compare.py scoring and the three-way comparison
    metrics.py              precision / recall / F1 / efficiency
  demo/
    tui.py / ui.py          terminal dashboard (stdlib only)
    forensics.py            per-finding evidence dossiers
    insights.py             system-level trade-off matrix
  train/                    run-data collection + LoRA fine-tune scaffold
```

## Dependencies

Runtime: `flask`, `requests`. The fine-tuning scaffold additionally needs
`transformers`, `peft`, `trl`, `datasets`, `accelerate`, `bitsandbytes`
(install separately; kept out of the base requirements so the agent stays light).
The external scanners (Nmap, SQLMap, Nikto, Gobuster) are optional — the agent
uses them when present and falls back to its own probes otherwise.
