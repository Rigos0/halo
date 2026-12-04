import random
from itertools import product

from game import Game, history, training_row

SEEDS = (42, 43, 44)
COLORS = ("white", "black")


def schedule(split, openings):
    if split == "correction":
        return [(opening, COLORS[i % 2], 42) for i, opening in enumerate(openings)]
    return list(product(openings, COLORS, SEEDS))


def play_games(fixtures, generate, batch_size, collect_corrections=False, on_round=None):
    if batch_size < 1:
        raise ValueError("Batch size must be positive")
    games = [Game(*fixture) for fixture in fixtures]
    replies = [[] for _ in games]
    corrections = []
    rng = random.Random(42)
    round_number = 0
    while active := [i for i, game in enumerate(games) if game.status == "active"]:
        round_number += 1
        pending = {}
        for i in active:
            prompt = games[i].messages()[0]["content"]
            pending.setdefault(prompt, []).append(i)
        prompts = list(pending)
        for start in range(0, len(prompts), batch_size):
            batch = prompts[start : start + batch_size]
            inputs = [[{"role": "user", "content": prompt}] for prompt in batch]
            for prompt, (text, terminated) in zip(batch, generate(inputs), strict=True):
                for i in pending[prompt]:
                    replies[i].append({"text": text, "terminated": terminated})
                    game = games[i]
                    game.play(text if terminated else None)
                    if collect_corrections and game.status in ("illegal", "malformed"):
                        corrections.append(training_row(game.board, rng))
        if on_round is not None:
            on_round(round_number, len(active), len(prompts))
    records = []
    for (opening, color, seed), game, responses in zip(fixtures, games, replies, strict=True):
        failed = game.status in ("malformed", "illegal")
        records.append(
            {
                "opening": opening,
                "color": color,
                "seed": seed,
                "status": game.status,
                "success": int(not failed),
                "legal_turns": game.legal_turns,
                "first_failure_turn": game.legal_turns + 1 if failed else None,
                "history": history(game.board),
                "replies": responses,
                "result": game.board.result(),
            }
        )
    return records, corrections
