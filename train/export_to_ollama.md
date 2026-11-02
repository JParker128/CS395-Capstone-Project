# Exporting the fine-tuned Gemma 4 adapter to Ollama

After `train/finetune.py` produces a LoRA adapter, merge it into the base model,
convert to GGUF, and register it as a local Ollama tag so `run.py` and
`eval/harness.py` can target it with `--model gemma4-pentest`.

## 1. Merge the LoRA adapter into the base weights

```python
# merge.py
from peft import AutoPeftModelForCausalLM
from transformers import AutoTokenizer

m = AutoPeftModelForCausalLM.from_pretrained("out/gemma4-pentest-lora")
m = m.merge_and_unload()
m.save_pretrained("out/gemma4-pentest-merged")
AutoTokenizer.from_pretrained("google/gemma-4-2b-it").save_pretrained(
    "out/gemma4-pentest-merged")
```

## 2. Convert to GGUF (llama.cpp)

```bash
python llama.cpp/convert_hf_to_gguf.py out/gemma4-pentest-merged \
    --outfile out/gemma4-pentest.gguf --outtype q8_0
```

## 3. Register with Ollama

`Modelfile`:

```
FROM ./out/gemma4-pentest.gguf
PARAMETER temperature 0.1
SYSTEM "You are a penetration-testing specialist restricted to four vulnerability classes: XSS, SQL injection, command injection, and RFI/RCE."
```

```bash
ollama create gemma4-pentest -f Modelfile
```

## 4. Run the comparison

```bash
python -m eval.harness --model gemma4-pentest --compare-baseline --baseline gemma4
```

This gives the baseline-vs-specialized table that is the core experimental
result for the project.

## The self-improving loop

1. Run assessments against the lab: `python run.py --target http://127.0.0.1:5000`
2. Harvest correct decisions into training data:
   `python -m train.collect --runs runs --require-ground-truth --split`
3. Fine-tune: `python -m train.finetune --data data/train.jsonl`
4. Export (steps 1-3 above) and re-evaluate.
5. Repeat — each cycle adds verified examples from real runs, concentrated on
   the four target vulnerability classes.
