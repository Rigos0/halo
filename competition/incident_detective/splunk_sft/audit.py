import hashlib
import itertools
import json
import sys
from pathlib import Path

import yaml
from datasets import load_dataset
from transformers import AutoConfig, AutoTokenizer, GenerationConfig

from halo.data.collators.factory import select_data_collator
from halo.data.pipeline.text_rows import tokenize_training_row
from halo.data.turn_markers import resolve_eos_token_ids


def audit(config_path):
    config = yaml.safe_load(config_path.read_text())
    source = config["model_name_or_path"]
    revision = config["model_revision"]
    tokenizer = AutoTokenizer.from_pretrained(source, revision=revision)
    tokenizer.pad_token = config["pad_token"]
    model = AutoConfig.from_pretrained(source, revision=revision)
    generation = GenerationConfig.from_pretrained(source, revision=revision)
    eos = resolve_eos_token_ids(tokenizer, model, generation)
    collate = select_data_collator(
        tokenizer,
        train_on_completions_only=config["train_on_completions_only"],
        train_on_last_assistant_only=config["train_on_last_assistant_only"],
        assistant_message_template=config["assistant_message_template"],
        model_config=model,
        generation_config=generation,
    )
    path = Path(config["dataset"])
    rows = load_dataset("json", data_files=str(path), split="train")
    lengths = []
    calls = 0
    labeled = 0
    first_target = ""
    for i, row in enumerate(rows):
        tokens = tokenize_training_row(row, tokenizer, eos, conversation_field="messages", tools_field="tools_json")
        labels = collate([tokens])["labels"][0].tolist()
        targets = [
            tokenizer.decode(list(group))
            for active, group in itertools.groupby(labels, lambda token: token != -100)
            if active
        ]
        if row["messages"][-1]["role"] != "assistant":
            raise ValueError(f"Row {i} does not end in an assistant turn")
        messages = [m for m in row["messages"] if m["role"] == "assistant"]
        if config["train_on_last_assistant_only"]:
            messages = messages[-1:]
        if len(targets) != len(messages):
            raise ValueError(f"Row {i} has {len(targets)} supervised spans for {len(messages)} assistant turns")
        for target, message in zip(targets, messages, strict=True):
            for call in message.get("tool_calls") or []:
                args = call["function"]["arguments"]
                args = json.loads(args) if isinstance(args, str) else args
                if call["function"]["name"] not in target or not all(str(value) in target for value in args.values()):
                    raise ValueError(f"Row {i} masked the tool call or changed its arguments")
                calls += 1
            for part in ("content", "reasoning_content"):
                if message.get(part) and message[part] not in target:
                    raise ValueError(f"Row {i} masked the assistant's {part}")
            if not (message.get("tool_calls") or (message.get("content") or "").strip()):
                raise ValueError(f"Row {i} has an assistant turn with neither a tool call nor a reply")
            if "<tool_response>" in target or "<|im_start|>user" in target:
                raise ValueError(f"Row {i} supervised a tool response or user prompt")
        first_target = first_target or targets[-1]
        lengths.append(len(tokens["input_ids"]))
        labeled += sum(token != -100 for token in labels)
    if not calls or not lengths or max(lengths) > config["max_length"]:
        raise ValueError("Missing tool calls or a conversation exceeds the length limit")
    return {
        "rows": len(rows),
        "calls": calls,
        "tokens": sum(lengths),
        "assistant_tokens": labeled,
        "longest": max(lengths),
        "first_target": first_target,
        "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }


if __name__ == "__main__":
    sys.stdout.write(json.dumps(audit(Path(sys.argv[1]))) + "\n")
