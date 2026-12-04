import argparse
import hashlib
import json
import random
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from game import (
    TURN_LIMIT,
    is_training_opening,
    openings,
    random_move,
    random_opening,
    reserved_positions,
    training_row,
)
from vendor import python_chess as chess


def training_rows(count, seed):
    if count < 1:
        raise ValueError("The training set must contain at least one row")
    rng = random.Random(seed)
    seen = set(reserved_positions())
    remaining = count
    while remaining:
        board = random_opening(rng)
        if not is_training_opening(board):
            continue
        extra_plies = rng.randrange(2 * TURN_LIMIT)
        for _ in range(extra_plies):
            if board.is_game_over():
                break
            board.push(random_move(board, rng))
        if board.is_game_over() or board.board_fen() in seen:
            continue
        seen.add(board.board_fen())
        remaining -= 1
        yield training_row(board, rng)


def mix_corrections(corrections, originals, seed=42):
    rng = random.Random(seed)
    rows = corrections + rng.sample(originals, len(corrections))
    rng.shuffle(rows)
    return rows


def prepare(output, count=8192, seed=42):
    if output.exists():
        raise FileExistsError(output)
    if chess.__version__ != "1.11.2":
        raise RuntimeError("The frozen benchmark requires chess==1.11.2")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "data"
        stage.mkdir()
        dataset = stage / "train.jsonl"
        with dataset.open("w", encoding="utf-8", newline="\n") as dest:
            for row in training_rows(count, seed):
                dest.write(json.dumps(row, separators=(",", ":")) + "\n")
        with dataset.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        metadata = {"rows": count, "seed": seed, "chess_version": chess.__version__, "sha256": digest, "openings": {}}
        for split in ("dev", "test", "correction"):
            histories = openings(split)
            data = ("\n".join(histories) + "\n").encode()
            (stage / f"{split}.txt").write_bytes(data)
            metadata["openings"][split] = {"count": len(histories), "sha256": hashlib.sha256(data).hexdigest()}
        (stage / "provenance.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        stage.rename(output)
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--train-size", type=int, default=8192)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    sys.stdout.write(json.dumps(prepare(args.output, args.train_size, args.seed), indent=2) + "\n")
