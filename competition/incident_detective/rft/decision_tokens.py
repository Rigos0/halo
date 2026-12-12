"""Measure each possible label using the same tokenizer and completion masks as training."""

import argparse
import hashlib
import importlib
import json
from pathlib import Path

import yaml


def row_id(row):
    return hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()


def measure(rows, encode, collate):
    result = {}
    for row in rows:
        key = row_id(row)
        if key in result:
            continue
        encoded = encode(row)
        tokens = len(encoded["input_ids"])
        labels = collate([encoded])["labels"][0].tolist()
        targets = sum(x != -100 for x in labels)
        if not 0 < targets < tokens:
            raise ValueError(f"Invalid completion mask for {key}")
        result[key] = [tokens, targets]
    return result


def data(control, candidates):
    with control.open() as stream:
        for line in stream:
            yield json.loads(line)
    for path in candidates:
        with path.open() as stream:
            for line in stream:
                yield from json.loads(line)["rows"]


def run(recipe, control, candidates, output):
    config = yaml.safe_load(recipe.read_text())
    if not config["train_on_last_assistant_only"] or not config["train_on_completions_only"]:
        raise ValueError("Expected last-assistant completion training")
    _, encode, collate = importlib.import_module("audit").prepare_collation(config)
    counts = measure(data(control, candidates), encode, collate)
    with output.open("x") as stream:
        json.dump(counts, stream, sort_keys=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recipe", type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("candidates", type=Path, nargs="+")
    run(**vars(parser.parse_args()))
