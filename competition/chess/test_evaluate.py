import json
import tempfile
import unittest
from pathlib import Path

from game import Game, history, openings, replay
from player import play_games, schedule
from report import paired_report, summarize


def run_fixture(folder, records):
    folder.mkdir()
    metadata = {
        "base_model": "base",
        "base_revision": "revision",
        "split": "dev",
        "limit": 2,
        "batch_size": 64,
        "openings_sha256": "openings",
        "protocol_sha256": "protocol",
        "chess_version": "1.11.2",
        "decoding": {},
        "opening_count": len({r["opening"] for r in records}),
    }
    (folder / "games.jsonl").write_text("".join(json.dumps(row) + "\n" for row in records))
    (folder / "summary.json").write_text(json.dumps({**metadata, **summarize(records)}))


class EvaluationTests(unittest.TestCase):
    def test_illegal_answer_stops_without_a_repair_and_collects_only_legal_targets(self):
        opening = "e2e4 e7e5 g1f3 b8c6"
        fixtures = schedule("dev", [opening])
        calls = []

        def invalid(conversations):
            calls.extend(conversations)
            return [("e2e4", True) for _ in conversations]

        records, corrections = play_games(fixtures, invalid, 4, collect_corrections=True)
        self.assertEqual(len(records), 6)
        self.assertEqual(len(corrections), 6)
        self.assertLess(len(calls), 6)
        for record in records:
            self.assertEqual(record["status"], "illegal")
            self.assertEqual(record["legal_turns"], 0)
            self.assertEqual(record["first_failure_turn"], 1)
            self.assertEqual(len(record["replies"]), 1)
        for correction in corrections:
            prompt, target = correction["messages"]
            moves = prompt["content"].splitlines()[1]
            self.assertTrue(replay(moves).parse_uci(target["content"]))

    def test_missing_terminator_rejects_an_otherwise_legal_move(self):
        opening = "e2e4 e7e5 g1f3 b8c6"
        records, corrections = play_games([(opening, "white", 42)], lambda inputs: [("f1b5", False)], 1)
        self.assertEqual(records[0]["status"], "malformed")
        self.assertEqual(records[0]["history"], opening)
        self.assertEqual(records[0]["replies"], [{"text": "f1b5", "terminated": False}])
        self.assertEqual(corrections, [])

    def test_a_legal_move_is_recorded_before_first_failure(self):
        opening = "e2e4 e7e5 g1f3 b8c6"
        prediction = iter([("f1b5", True), ("resign", True)])
        records, _ = play_games([(opening, "white", 42)], lambda inputs: [next(prediction)], 1)
        game = Game(opening, "white", 42)
        game.play("f1b5")
        self.assertEqual(records[0]["history"], history(game.board))
        self.assertEqual(records[0]["first_failure_turn"], 2)

    def test_natural_endings_and_first_failure_survival(self):
        rows = [
            {"seed": 42, "status": "natural", "legal_turns": 2, "first_failure_turn": None},
            {"seed": 42, "status": "limit", "legal_turns": 20, "first_failure_turn": None},
            {"seed": 43, "status": "illegal", "legal_turns": 1, "first_failure_turn": 2},
            {"seed": 43, "status": "malformed", "legal_turns": 0, "first_failure_turn": 1},
        ]
        scores = summarize(rows)
        self.assertEqual(scores["success_rate"], 0.5)
        self.assertEqual(scores["survival_rate"]["5"], 0.5)
        self.assertEqual(scores["reached_turn_rate"]["5"], 0.25)
        self.assertEqual(scores["first_turn_failures"], {"malformed": 1, "illegal": 0})
        self.assertEqual(scores["per_seed"]["42"]["success_rate"], 1)

    def test_paired_bootstrap_resamples_whole_openings(self):
        selected = openings("dev")[:2]
        cases = schedule("dev", selected)
        base = [
            {
                "opening": opening,
                "color": color,
                "seed": seed,
                "status": "illegal",
                "success": 0,
                "legal_turns": 0,
                "first_failure_turn": 1,
            }
            for opening, color, seed in cases
        ]
        candidate = [
            dict(
                row,
                **(
                    {"status": "limit", "success": 1, "legal_turns": 20, "first_failure_turn": None}
                    if row["opening"] == selected[0]
                    else {}
                ),
            )
            for row in base
        ]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            run_fixture(path / "base", base)
            run_fixture(path / "adapter", list(reversed(candidate)))
            result = paired_report(path / "base", path / "adapter")
            self.assertEqual(result["success_rate_change"], 0.5)
            self.assertEqual(result["bootstrap_95_ci"], [0, 1])
            self.assertEqual(result["paired_counts"]["candidate_only"], 6)
            run_fixture(path / "incomplete", candidate[:-1])
            with self.assertRaisesRegex(ValueError, "fixture sets"):
                paired_report(path / "base", path / "incomplete")


if __name__ == "__main__":
    unittest.main()
