import argparse
import hashlib
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import torch
import yaml
from game import openings
from peft import PeftModel
from player import play_games, schedule
from report import summarize
from transformers import AutoModelForCausalLM, AutoTokenizer
from vendor import python_chess as chess

from halo.model_loading.finalization import finalize_loaded_model

DECODING = {"do_sample": False, "num_beams": 1, "max_new_tokens": 16}


class QwenPlayer:
    def __init__(self, base, revision, target, adapter_revision):
        self.tokenizer = AutoTokenizer.from_pretrained(base, revision=revision, padding_side="left")
        model = AutoModelForCausalLM.from_pretrained(
            base, revision=revision, dtype=torch.bfloat16, device_map={"": "cuda:0"}
        )
        finalize_loaded_model(model)
        if target != base:
            model = PeftModel.from_pretrained(model, target, revision=adapter_revision)
        self.model = model.eval()
        eos = self.model.generation_config.eos_token_id
        self.eos = {eos} if isinstance(eos, int) else set(eos)

    @torch.inference_mode()
    def generate(self, conversations):
        inputs = self.tokenizer.apply_chat_template(
            conversations,
            add_generation_prompt=True,
            tokenize=True,
            padding=True,
            return_tensors="pt",
            return_dict=True,
        ).to(self.model.device)
        sequences = self.model.generate(**inputs, **DECODING, pad_token_id=self.tokenizer.pad_token_id)
        answers = []
        for ids in sequences[:, inputs.input_ids.shape[1] :].tolist():
            end = next((i for i, token in enumerate(ids) if token in self.eos), len(ids))
            text = self.tokenizer.decode(ids[:end], skip_special_tokens=False, clean_up_tokenization_spaces=False)
            answers.append((text, end < len(ids)))
        return answers


def progress(turn, games, prompts):
    sys.stderr.write(f"Completed turn {turn}: {games} active games, {prompts} unique prompts\n")
    sys.stderr.flush()


def write_rows(path, rows):
    with path.open("x", encoding="utf-8") as file:
        for row in rows:
            file.write(json.dumps(row, separators=(",", ":")) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Play history-only chess against a uniformly random legal opponent.")
    parser.add_argument("--model", required=True, help="base, the base Hub ID, or its trained adapter path or Hub ID")
    parser.add_argument("--adapter-revision", help="Hub commit of the adapter")
    parser.add_argument("--split", choices=("dev", "test", "correction"), required=True)
    parser.add_argument(
        "--output", type=Path, required=True, help="New directory for summaries and complete game logs"
    )
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--limit", type=int, help="First N openings for a development smoke test")
    args = parser.parse_args()
    if args.batch_size < 1 or (args.limit is not None and (args.limit < 1 or args.split == "test")):
        parser.error("Use a positive batch size and limit; the final test requires every opening")
    if args.output.exists():
        raise FileExistsError(args.output)
    if chess.__version__ != "1.11.2":
        raise RuntimeError("The frozen benchmark requires chess==1.11.2")
    recipe = yaml.safe_load(Path(__file__).with_name("train.yaml").read_text())
    base, revision = recipe["model_name_or_path"], recipe["model_revision"]
    target = base if args.model == "base" else args.model
    if target == base and args.adapter_revision:
        parser.error("--adapter-revision applies only to a trained adapter")
    bank = openings(args.split)[: args.limit]
    fixtures = schedule(args.split, bank)
    player = QwenPlayer(base, revision, target, args.adapter_revision)
    records, corrections = play_games(fixtures, player.generate, args.batch_size, args.split == "correction", progress)
    metadata = {
        "model": target,
        "base_model": base,
        "base_revision": revision,
        "adapter_revision": args.adapter_revision,
        "decoding": DECODING,
        "split": args.split,
        "limit": args.limit,
        "batch_size": args.batch_size,
        "chess_version": chess.__version__,
        "opening_count": len(bank),
        "openings_sha256": hashlib.sha256(("\n".join(bank) + "\n").encode()).hexdigest(),
        "protocol_sha256": {
            name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
            for name in ("game.py", "player.py", "evaluate.py", "report.py")
        },
    }
    summary = {**metadata, **summarize(records)}
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(dir=args.output.parent) as temp:
        stage = Path(temp) / "scores"
        stage.mkdir()
        write_rows(stage / "games.jsonl", records)
        if args.split == "correction":
            write_rows(stage / "corrections.jsonl", corrections)
        (stage / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        stage.rename(args.output)
    sys.stdout.write(json.dumps(summary) + "\n")


if __name__ == "__main__":
    main()
