# /// script
# requires-python = ">=3.11"
# dependencies = ["chess==1.11.2", "zstandard==0.25.0"]
# ///
"""Prepare game-disjoint Lichess puzzle splits for Halo chess tactics training and evaluation."""

import argparse
import csv
import hashlib
import heapq
import io
import json
import re
import sys
from contextlib import ExitStack
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

import chess
import zstandard

SOURCE_URL = "https://database.lichess.org/lichess_db_puzzle.csv.zst"
GAME_URL = re.compile(r"https?://(?:www\.)?lichess\.org/(?:game/)?([A-Za-z0-9]{8})(?:[/#?].*)?")
FIELDS = {"PuzzleId", "FEN", "Moves", "Rating", "Themes", "GameUrl"}


def _ticket(seed, namespace, key):
    value = f"{seed}/{namespace}/{key}".encode()
    return int.from_bytes(hashlib.blake2b(value, digest_size=16).digest(), "big")


def _game_split(seed, game):
    bucket = _ticket(seed, "game", game) % 100
    if bucket < 80:
        return "train"
    return "dev" if bucket < 90 else "test"


def _game_id(row):
    match = GAME_URL.fullmatch(row["GameUrl"])
    if not match:
        raise ValueError(f"{row['PuzzleId']}: invalid Lichess game URL")
    return match[1]


def _legal_move(board, value):
    move = chess.Move.from_uci(value)
    if move not in board.legal_moves:
        raise ValueError(f"illegal move {value} for {board.fen()}")
    return move


def _position(row):
    moves = row["Moves"].split()
    if len(moves) < 2:
        raise ValueError(f"{row['PuzzleId']}: missing setup move or solution")
    board = chess.Board(row["FEN"])
    if not board.is_valid():
        raise ValueError(f"{row['PuzzleId']}: invalid board")
    try:
        board.push(_legal_move(board, moves[0]))
        best = _legal_move(board, moves[1]).uci()
    except ValueError as exc:
        raise ValueError(f"{row['PuzzleId']}: {exc}") from exc
    return board, best


def _position_key(board):
    # Treat a color-swapped vertical reflection as the same puzzle. Ignoring clocks, castling
    # rights and en passant here is conservative: more positions are excluded as duplicates.
    return (board if board.turn == chess.WHITE else board.mirror()).board_fen()


def _is_mate(board, move):
    board.push(move)
    mate = board.is_checkmate()
    board.pop()
    return mate


def _record(board, row, game, best, split):
    fen = board.fen()
    prompt = f"Find the best move in this chess position. Reply with one move in UCI notation.\nFEN: {fen}"
    messages = [{"role": "user", "content": prompt}]
    record = {
        "puzzle_id": row["PuzzleId"],
        "game_id": game,
        "fen": fen,
        "rating": int(row["Rating"]),
        "themes": row["Themes"].split(),
        "best_move": best,
        "messages": messages,
    }
    if split == "train":
        messages.append({"role": "assistant", "content": best})
    else:
        legal = list(board.legal_moves)
        record["legal_moves"] = sorted(move.uci() for move in legal)
        # Lichess accepts every mate in one even if the released line names a different one.
        record["accepted_moves"] = (
            sorted(move.uci() for move in legal if board.gives_check(move) and _is_mate(board, move))
            if _is_mate(board, chess.Move.from_uci(best))
            else [best]
        )
    return record


def _digest_lines(stream, digest):
    for line in stream:
        digest.update(line)
        yield line.decode("utf-8")


def _sample(stream, sizes, seed, max_rows):
    digest = hashlib.sha256()
    reader = csv.DictReader(_digest_lines(stream, digest))
    if not FIELDS.issubset(reader.fieldnames or ()):
        raise ValueError("the source lacks required Lichess puzzle CSV columns")
    pools = {split: [] for split in sizes}
    seen_games, seen_positions, seen_ids = set(), set(), set()
    rows = 0
    for row in islice(reader, max_rows):
        rows += 1
        puzzle_id = row["PuzzleId"]
        game = _game_id(row)
        if game in seen_games or puzzle_id in seen_ids:
            continue
        board, best = _position(row)
        key = _position_key(board)
        if key in seen_positions:
            continue
        seen_ids.add(puzzle_id)
        seen_games.add(game)
        seen_positions.add(key)
        split = _game_split(seed, game)
        pool = pools[split]
        rank = _ticket(seed, "puzzle", puzzle_id)
        if len(pool) == sizes[split] and rank >= -pool[0][0]:
            continue
        item = (-rank, puzzle_id, _record(board, row, game, best, split))
        if len(pool) < sizes[split]:
            heapq.heappush(pool, item)
        else:
            heapq.heapreplace(pool, item)
    for split, pool in pools.items():
        if len(pool) != sizes[split]:
            raise ValueError(f"{split} has only {len(pool)} of {sizes[split]} puzzles; increase --max-source-rows")
    return pools, {"rows_read": rows, "eligible_rows": len(seen_ids), "csv_prefix_sha256": digest.hexdigest()}


def _file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prepare(source, output, sizes, seed, max_rows, expected_hash=None):
    if output.exists():
        raise FileExistsError(f"choose a new output directory: {output}")
    if min(sizes.values()) < 1 or max_rows < sum(sizes.values()):
        raise ValueError("split sizes must be positive and their sum must fit in --max-source-rows")
    source_info = {"upstream": SOURCE_URL, "license": "CC0-1.0"}
    with ExitStack() as stack:
        if source == SOURCE_URL:
            raw = stack.enter_context(urlopen(SOURCE_URL, timeout=60))
            source_info["last_modified"] = raw.headers.get("Last-Modified")
            source_info["etag"] = raw.headers.get("ETag")
        else:
            path = Path(source)
            source_info["file"] = path.name
            source_info["file_sha256"] = _file_sha256(path)
            raw = stack.enter_context(path.open("rb"))
        if source.endswith(".zst"):
            raw = stack.enter_context(io.BufferedReader(zstandard.ZstdDecompressor().stream_reader(raw)))
        pools, sample_info = _sample(raw, sizes, seed, max_rows)
    if expected_hash is not None and expected_hash.lower() != sample_info["csv_prefix_sha256"]:
        raise ValueError(f"CSV prefix SHA-256 differs from expected: {sample_info['csv_prefix_sha256']}")
    metadata = {
        "source": source_info,
        **sample_info,
        "max_source_rows": max_rows,
        "seed": seed,
        "splits": {},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "splits"
        stage.mkdir()
        for split, pool in pools.items():
            path = stage / f"{split}.jsonl"
            with path.open("w", encoding="utf-8", newline="\n") as dest:
                for _, _, record in sorted(pool, reverse=True):
                    dest.write(json.dumps(record, separators=(",", ":")) + "\n")
            metadata["splits"][split] = {"rows": len(pool), "sha256": _file_sha256(path)}
        (stage / "provenance.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        stage.rename(output)
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source", default=SOURCE_URL, help="Local Lichess CSV or CSV.zst, or the official source URL"
    )
    parser.add_argument("--output", type=Path, required=True, help="New directory for all three splits and provenance")
    parser.add_argument("--max-source-rows", type=int, default=250_000, help="Sample from this many initial CSV rows")
    parser.add_argument("--train-size", type=int, default=8192)
    parser.add_argument("--dev-size", type=int, default=256)
    parser.add_argument("--test-size", type=int, default=512)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--expect-source-sha256", help="Verify SHA-256 of the decompressed CSV header and rows read")
    args = parser.parse_args()
    sizes = {"train": args.train_size, "dev": args.dev_size, "test": args.test_size}
    metadata = prepare(args.source, args.output, sizes, args.seed, args.max_source_rows, args.expect_source_sha256)
    sys.stdout.write(json.dumps(metadata, indent=2) + "\n")


if __name__ == "__main__":
    main()
