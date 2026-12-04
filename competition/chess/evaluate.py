"""Score one sampled move per held-out chess puzzle on the pinned Qwen base or its LoRA adapter."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from itertools import batched, islice
from pathlib import Path

import fsspec
import torch
import yaml
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer, set_seed

from halo.model_loading.finalization import finalize_loaded_model

MOVE = re.compile(r"[a-h][1-8][a-h][1-8][qrbn]?")
SAMPLING = {"do_sample": True, "temperature": 0.6, "top_p": 0.95, "top_k": 20, "max_new_tokens": 16}


def load_puzzles(path: str, limit: int | None) -> tuple[list[dict], str]:
    """Read the fixed split and fingerprint the exact input bytes used."""
    digest = hashlib.sha256()
    puzzles = []
    with fsspec.open(path, "rb") as source:
        for line_num, line in enumerate(islice(source, limit), 1):
            puzzle = json.loads(line)
            messages = puzzle["messages"]
            if (
                len(messages) != 1
                or messages[0]["role"] != "user"
                or not puzzle["fen"]
                or puzzle["fen"] not in messages[0]["content"]
            ):
                raise ValueError(f"Row {line_num} must contain one user prompt with the puzzle position")
            accepted = set(puzzle["accepted_moves"])
            legal = set(puzzle["legal_moves"])
            if (
                puzzle["best_move"] not in accepted
                or not accepted <= legal
                or not all(MOVE.fullmatch(move) for move in legal)
            ):
                raise ValueError(f"Row {line_num} has inconsistent move labels")
            digest.update(line)
            puzzles.append(puzzle)
    if not puzzles:
        raise ValueError("The evaluation set is empty")
    return puzzles, digest.hexdigest()


def move_outcome(puzzle: dict, response: str | None) -> str:
    """Classify a complete answer. A response that reaches its token limit before EOS is incomplete."""
    if response is None:
        return "incomplete"
    move = response.strip()
    if not MOVE.fullmatch(move):
        return "malformed"
    if move == puzzle["best_move"]:
        return "exact"
    if move in puzzle["accepted_moves"]:
        return "alternative_mate"
    if move in puzzle["legal_moves"]:
        return "other_legal"
    return "illegal"


def score_summary(outcomes: Counter) -> dict:
    total = outcomes.total()
    solved = outcomes["exact"] + outcomes["alternative_mate"]
    return {
        "puzzles": total,
        "best_move_pct": 100 * solved / total,
        "reference_move_pct": 100 * outcomes["exact"] / total,
        "legal_move_pct": 100 * (solved + outcomes["other_legal"]) / total,
        "counts": {
            key: outcomes[key]
            for key in ("exact", "alternative_mate", "other_legal", "illegal", "malformed", "incomplete")
        },
    }


def decode_response(ids: list[int], eos: set[int], tokenizer) -> str | None:
    for stop, token_id in enumerate(ids):
        if token_id in eos:
            return tokenizer.decode(ids[:stop], skip_special_tokens=False, clean_up_tokenization_spaces=False)
    return None


@torch.inference_mode()
def evaluate(model, tokenizer, puzzles: list[dict], batch_size: int) -> dict:
    eos = model.generation_config.eos_token_id
    eos = {eos} if isinstance(eos, int) else set(eos)
    outcomes = Counter()
    for batch in batched(puzzles, batch_size):
        inputs = tokenizer.apply_chat_template(
            [puzzle["messages"] for puzzle in batch],
            add_generation_prompt=True,
            tokenize=True,
            padding=True,
            return_tensors="pt",
            return_dict=True,
        ).to(model.device)
        sequences = model.generate(**inputs, **SAMPLING, pad_token_id=tokenizer.pad_token_id)
        new_tokens = sequences[:, inputs.input_ids.shape[1] :].tolist()
        for puzzle, ids in zip(batch, new_tokens, strict=True):
            outcomes[move_outcome(puzzle, decode_response(ids, eos, tokenizer))] += 1
    return score_summary(outcomes)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--model", required=True, help="'base', the Qwen base Hub ID, or a trained adapter path or Hub ID"
    )
    parser.add_argument("--adapter-revision", help="Hub commit of the adapter, when applicable")
    parser.add_argument("--data", required=True, help="Held-out JSONL path or hf://datasets/... URL")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--limit", type=int, help="Score the first N rows for a smoke test")
    args = parser.parse_args()
    if args.batch_size < 1 or (args.limit is not None and args.limit < 1):
        parser.error("--batch-size and --limit must be positive")
    recipe = yaml.safe_load(Path(__file__).with_name("train.yaml").read_text())
    base, revision = recipe["model_name_or_path"], recipe["model_revision"]
    target = base if args.model == "base" else args.model
    if target == base and args.adapter_revision:
        parser.error("--adapter-revision applies only to a trained adapter")

    puzzles, digest = load_puzzles(args.data, args.limit)
    tokenizer = AutoTokenizer.from_pretrained(base, revision=revision, padding_side="left")
    model = AutoModelForCausalLM.from_pretrained(
        base, revision=revision, dtype=torch.bfloat16, device_map={"": "cuda:0"}
    )
    finalize_loaded_model(model)
    if target != base:
        model = PeftModel.from_pretrained(model, target, revision=args.adapter_revision)
    model.eval()
    set_seed(args.seed)
    report = {
        "model": target,
        "base_model": base,
        "base_revision": revision,
        "adapter_revision": args.adapter_revision,
        "data": args.data,
        "data_sha256": digest,
        "limit": args.limit,
        "seed": args.seed,
        "batch_size": args.batch_size,
        "sampling": SAMPLING,
        **evaluate(model, tokenizer, puzzles, args.batch_size),
    }
    sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
