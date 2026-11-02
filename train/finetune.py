"""LoRA fine-tuning scaffold for Gemma 4 on run-derived data.

This trains a specialized adapter on the four target vulnerability classes using
the JSONL produced by train/collect.py. It uses Hugging Face transformers + PEFT
(LoRA) which runs on a single GPU such as those available through UK CCS; for
local inference the merged model is exported to GGUF and loaded in Ollama as a
new tag (e.g. `gemma4-pentest`) so the agent and harness can target it.

Hardware note (from the progress report): fine-tuning needs more memory than
inference. Start from a smaller Gemma 4 configuration if CCS GPU memory is
limited; the same code path works across configurations — only `BASE_MODEL`
changes.

    python -m train.finetune --data data/train.jsonl --base google/gemma-4-2b-it \
        --out out/gemma4-pentest-lora

Dependencies (install separately; kept out of requirements.txt so the agent
itself stays lightweight):
    pip install "transformers>=4.44" "peft>=0.12" "trl>=0.9" datasets accelerate bitsandbytes
"""
from __future__ import annotations

import argparse


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/train.jsonl")
    ap.add_argument("--eval-data", default="data/eval.jsonl")
    ap.add_argument("--base", default="google/gemma-4-2b-it",
                    help="base Gemma 4 checkpoint to specialize")
    ap.add_argument("--out", default="out/gemma4-pentest-lora")
    ap.add_argument("--epochs", type=float, default=3.0)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--batch", type=int, default=2)
    args = ap.parse_args()

    # Imported lazily so the rest of the project runs without the heavy stack.
    import torch
    from datasets import load_dataset
    from transformers import (AutoModelForCausalLM, AutoTokenizer,
                              BitsAndBytesConfig)
    from peft import LoraConfig
    from trl import SFTTrainer, SFTConfig

    tok = AutoTokenizer.from_pretrained(args.base)

    def to_text(ex):
        # Gemma chat template over the stored messages.
        return {"text": tok.apply_chat_template(ex["messages"], tokenize=False)}

    ds = load_dataset("json", data_files={"train": args.data})["train"].map(to_text)
    eval_ds = None
    try:
        eval_ds = load_dataset("json", data_files={"eval": args.eval_data})["eval"].map(to_text)
    except Exception:
        pass

    quant = BitsAndBytesConfig(load_in_4bit=True,
                               bnb_4bit_compute_dtype=torch.bfloat16,
                               bnb_4bit_quant_type="nf4")
    model = AutoModelForCausalLM.from_pretrained(
        args.base, quantization_config=quant, device_map="auto",
        torch_dtype=torch.bfloat16)

    lora = LoraConfig(
        r=16, lora_alpha=32, lora_dropout=0.05, bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj"],
    )

    sft = SFTConfig(
        output_dir=args.out,
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch,
        gradient_accumulation_steps=4,
        learning_rate=args.lr,
        logging_steps=10,
        save_strategy="epoch",
        bf16=True,
        max_seq_length=1024,
        packing=False,
    )

    trainer = SFTTrainer(model=model, train_dataset=ds, eval_dataset=eval_ds,
                         peft_config=lora, args=sft, tokenizer=tok)
    trainer.train()
    trainer.save_model(args.out)
    print(f"\nSaved LoRA adapter to {args.out}")
    print("Next: merge + export to GGUF, then register in Ollama:")
    print("  # see train/export_to_ollama.md")


if __name__ == "__main__":
    main()
