import random
import re
from functools import cache

from vendor import python_chess as chess

MOVE = re.compile(r"[a-h][1-8][a-h][1-8][qrbn]?")
OPENING_COUNTS = {"dev": 32, "test": 128, "correction": 1024}
TURN_LIMIT = 20


def replay(history):
    board = chess.Board()
    for token in history.split():
        move = board.parse_uci(token)
        if not move:
            raise ValueError(f"Null move in history: {history}")
        board.push(move)
    return board


def random_move(board, rng):
    return rng.choice(list(board.legal_moves))


def random_opening(rng):
    board = chess.Board()
    for _ in range(4):
        board.push(random_move(board, rng))
    return board


def history(board):
    return " ".join(move.uci() for move in board.move_stack)


def opening_family(board):
    return tuple(move.uci() for move in board.move_stack[:2])


@cache
def _opening_bank():
    rng = random.Random(20261204)
    samples = {}
    seen = set()
    families = {}
    for split, count in OPENING_COUNTS.items():
        samples[split] = []
        while len(samples[split]) < count:
            board = random_opening(rng)
            family = opening_family(board)
            if families.get(family, split) != split or board.is_game_over() or board.board_fen() in seen:
                continue
            if family not in families and sum(owner == split for owner in families.values()) >= 32:
                continue
            samples[split].append(history(board))
            families[family] = split
            seen.add(board.board_fen())
    return samples, seen, families


def openings(split):
    return list(_opening_bank()[0][split])


def is_training_opening(board):
    _, positions, families = _opening_bank()
    return opening_family(board) not in families and board.board_fen() not in positions and not board.is_game_over()


def reserved_positions():
    return frozenset(_opening_bank()[1])


def prompt(board):
    color = "White" if board.turn else "Black"
    return f"You are {color}. The moves so far are:\n{history(board)}\nReply with one legal move in UCI notation."


def training_row(board, rng):
    return {
        "messages": [
            {"role": "user", "content": prompt(board)},
            {"role": "assistant", "content": random_move(board, rng).uci()},
        ]
    }


class Game:
    def __init__(self, opening, color, seed):
        if color not in ("white", "black"):
            raise ValueError(f"Unknown color: {color}")
        self.board = replay(opening)
        self.rng = random.Random(f"{seed}/{color}/{opening}")
        self.legal_turns = 0
        self.status = "active"
        self._check_end()
        if self.status == "active" and self.board.turn != (color == "white"):
            self._reply()

    def messages(self):
        return [{"role": "user", "content": prompt(self.board)}]

    def play(self, response):
        if self.status != "active":
            raise ValueError(f"Game has ended: {self.status}")
        token = (response or "").strip()
        if not MOVE.fullmatch(token):
            self.status = "malformed"
            return
        try:
            self.board.push_uci(token)
        except ValueError:
            self.status = "illegal"
            return
        self.legal_turns += 1
        self._check_end()
        if self.status == "active":
            self._reply()

    def _reply(self):
        self.board.push(random_move(self.board, self.rng))
        self._check_end()

    def _check_end(self):
        if self.board.is_game_over():
            self.status = "natural"
        elif self.legal_turns == TURN_LIMIT:
            self.status = "limit"
