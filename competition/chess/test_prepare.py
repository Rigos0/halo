"""Regression tests for the Lichess setup ply, split isolation and mate grading."""

import csv
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import chess
import zstandard
from prepare import _game_split, _position, _position_key, _record, prepare


def _row(game, puzzle_id, moves, fen=chess.STARTING_FEN):
    return {
        "PuzzleId": puzzle_id,
        "FEN": fen,
        "Moves": moves,
        "Rating": "1500",
        "Themes": "short",
        "GameUrl": f"https://lichess.org/{game}/black#42",
    }


class PrepareTests(unittest.TestCase):
    def test_setup_ply_and_alternate_checkmates(self):
        row = _row("example1", "mate", "h7h8 c1h6", "8/5K1k/8/8/8/8/8/2Q5 b - - 0 1")
        board, best = _position(row)
        test = _record(board, row, "example1", best, "test")
        self.assertEqual(test["fen"], "7k/5K2/8/8/8/8/8/2Q5 w - - 1 2")
        self.assertEqual(test["best_move"], "c1h6")
        self.assertEqual(test["accepted_moves"], ["c1h1", "c1h6"])
        self.assertTrue(set(test["accepted_moves"]).issubset(test["legal_moves"]))
        self.assertEqual([msg["role"] for msg in test["messages"]], ["user"])
        self.assertIn(test["fen"], test["messages"][0]["content"])
        self.assertNotIn(best, test["messages"][0]["content"])
        train = _record(board, row, "example1", best, "train")
        self.assertEqual(train["messages"][-1], {"role": "assistant", "content": "c1h6"})
        self.assertNotIn("legal_moves", train)

    def test_null_move_and_illegal_solution_are_rejected(self):
        for moves in ["0000 e7e5", "e2e4 0000", "e2e4 a1a8"]:
            with self.subTest(moves=moves), self.assertRaisesRegex(ValueError, "illegal move"):
                _position(_row("example1", "invalid", moves))

    def test_file_formats_dedup_and_reproducibility(self):
        games = {"train": [], "dev": [], "test": []}
        for i in range(100):
            name = f"g{i:07d}"
            games[_game_split(42, name)].append(name)
        rows = [
            _row(games["train"][0], "p0", "e2e4 e7e5"),
            _row(games["train"][0], "same-game", "b2b4 e7e5"),
            _row(games["test"][0], "same-position", "e2e4 e7e5", chess.STARTING_FEN.replace("0 1", "7 13")),
            _row(games["test"][1], "mirrored", "e7e5 e2e4", chess.Board().mirror().fen()),
            _row(games["test"][2], "p1", "g1f3 d7d5"),
            _row(games["dev"][0], "p2", "c2c4 d7d5"),
            _row(games["dev"][1], "beyond-prefix", "a2a4 e7e5"),
        ]
        rows[0]["GameUrl"] = f"https://lichess.org/game/{games['train'][0]}#2"
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
        data = stream.getvalue().encode()
        prefix_hash = hashlib.sha256(b"".join(data.splitlines(keepends=True)[:7])).hexdigest()
        sizes = dict.fromkeys(games, 1)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            csv_path = root / "puzzles.csv"
            csv_path.write_bytes(data)
            zst_path = root / "puzzles.csv.zst"
            zst_path.write_bytes(zstandard.ZstdCompressor().compress(data))
            for idx, source in enumerate([csv_path, zst_path]):
                output = root / str(idx)
                meta = prepare(str(source), output, sizes, seed=42, max_rows=6, expected_hash=prefix_hash)
                self.assertEqual(meta["rows_read"], 6)
                self.assertEqual(meta["eligible_rows"], 3)
                self.assertEqual(meta["csv_prefix_sha256"], prefix_hash)
                ids = {split: json.loads((output / f"{split}.jsonl").read_text())["puzzle_id"] for split in games}
                self.assertEqual(ids, {"train": "p0", "dev": "p2", "test": "p1"})
                self.assertEqual(meta["splits"], json.loads((root / "0/provenance.json").read_text())["splits"])
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                prepare(str(csv_path), root / "mismatch", sizes, 42, 6, "0" * 64)
            self.assertFalse((root / "mismatch").exists())
            with self.assertRaises(FileExistsError):
                prepare(str(csv_path), root / "0", sizes, 42, 6)

    def test_dedup_ignores_en_passant_but_prompt_preserves_it(self):
        board = chess.Board("4k3/8/8/3pP3/8/8/8/4K3 w - d6 0 34")
        copy = chess.Board(board.fen().replace("d6", "-"))
        self.assertNotEqual(board.fen(), copy.fen())
        self.assertEqual(_position_key(board), _position_key(copy))
        self.assertEqual(_position_key(board), _position_key(board.mirror()))


if __name__ == "__main__":
    unittest.main()
