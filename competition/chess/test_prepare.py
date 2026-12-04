import random
import unittest

from game import Game, is_training_opening, opening_family, openings, replay
from prepare import mix_corrections, training_rows
from vendor import python_chess as chess


class RefereeTests(unittest.TestCase):
    def test_controls(self):
        for opening in openings("dev"):
            for color in ("white", "black"):
                with self.subTest(opening=opening, color=color):
                    game = Game(opening, color, 42)
                    while game.status == "active":
                        game.play(next(iter(game.board.legal_moves)).uci())
                    self.assertIn(game.status, ("limit", "natural"))
                    game = Game(opening, color, 42)
                    game.play("a1a1")
                    self.assertEqual((game.status, game.legal_turns), ("illegal", 0))

    def test_special_moves(self):
        cases = [
            ("4kr2/8/8/8/8/8/8/4K2R w K - 0 1", "e1g1", "illegal"),
            ("4k3/8/8/8/8/8/8/4K2R w K - 0 1", "e1g1", "active"),
            ("4k3/8/8/3pP3/8/8/8/4K3 w - d6 0 4", "e5d6", "active"),
            ("4k3/8/8/3pP3/8/8/8/4K3 w - - 0 4", "e5d6", "illegal"),
            ("4k3/P7/8/8/8/8/8/4K3 w - - 0 1", "a7a8", "illegal"),
            ("4k3/P7/8/8/8/8/8/4K3 w - - 0 1", "a7a8q", "active"),
            ("k3r3/8/8/8/8/8/4R3/4K3 w - - 0 1", "e2f2", "illegal"),
            ("k3r3/8/8/8/8/8/8/R3K3 w - - 0 1", "a1a2", "illegal"),
        ]
        for fen, move, status in cases:
            with self.subTest(fen=fen, move=move):
                game = Game("", "white", 42)
                game.board = chess.Board(fen)
                game.play(move)
                self.assertEqual(game.status, status)

    def test_terminal_positions_and_bad_output(self):
        game = Game("f2f3 e7e5 g2g4", "black", 42)
        game.play("d8h4")
        self.assertEqual((game.status, game.legal_turns), ("natural", 1))
        self.assertTrue(game.board.is_checkmate())
        with self.assertRaises(ValueError):
            game.play("d8h4")
        draw = Game("", "white", 42)
        draw.board = chess.Board("8/8/8/8/8/6k1/8/3qK3 w - - 0 1")
        draw.play("e1d1")
        self.assertTrue(draw.board.is_insufficient_material())
        self.assertEqual(draw.status, "natural")
        for response in ("e2e4 because", "", None):
            game = Game("", "white", 42)
            game.play(response)
            self.assertEqual((game.status, game.legal_turns), ("malformed", 0))

    def test_openings_and_training(self):
        positions, families = set(), set()
        for split, count in (("dev", 32), ("test", 128), ("correction", 1024)):
            boards = [replay(opening) for opening in openings(split)]
            split_positions = {board.board_fen() for board in boards}
            split_families = {opening_family(board) for board in boards}
            self.assertEqual(len(split_positions), count)
            self.assertTrue(positions.isdisjoint(split_positions))
            self.assertTrue(families.isdisjoint(split_families))
            positions.update(split_positions)
            families.update(split_families)
        rows = list(training_rows(16, 71))
        self.assertEqual(rows, list(training_rows(16, 71)))
        for row in rows:
            user, reply = row["messages"]
            moves = user["content"].splitlines()[1].split()
            opening = replay(" ".join(moves[:4]))
            self.assertTrue(is_training_opening(opening))
            self.assertNotIn(opening.board_fen(), positions)
            board = replay(" ".join(moves))
            self.assertIn(board.parse_uci(reply["content"]), board.legal_moves)
            self.assertEqual(user["content"].startswith("You are White."), board.turn)
        mixed = mix_corrections(rows[:4], rows[4:], 93)
        self.assertEqual(len(mixed), 8)
        self.assertTrue(all(row in mixed for row in rows[:4]))
        self.assertEqual(mixed, mix_corrections(rows[:4], rows[4:], 93))

    def test_opponent_reproducibility(self):
        opening = openings("dev")[0]
        left, right = (Game(opening, "black", 47) for _ in range(2))
        rng = random.Random(18)
        while left.status == "active":
            self.assertEqual(left.messages(), right.messages())
            self.assertEqual(left.board.fen(), right.board.fen())
            move = rng.choice(list(left.board.legal_moves)).uci()
            left.play(move)
            right.play(move)
        self.assertEqual(left.status, right.status)


if __name__ == "__main__":
    unittest.main()
