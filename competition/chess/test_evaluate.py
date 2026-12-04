"""Regression tests for the chess evaluator's completion boundary, labels and denominators."""

import json
from types import SimpleNamespace

import pytest
import torch
from transformers import BatchEncoding

from competition.chess.evaluate import evaluate, load_puzzles, move_outcome


def test_counts_all_answers_including_alternative_mates_and_invalid_moves():
    puzzle = {
        "messages": [{"role": "user", "content": "position"}],
        "best_move": "f7g7",
        "accepted_moves": ["f7g7", "f7f8"],
        "legal_moves": ["f7g7", "f7f8", "f7e7"],
    }

    class Tokenizer:
        pad_token_id = 0

        def apply_chat_template(self, conversations, **kwargs):
            assert conversations == [puzzle["messages"]] * len(conversations)
            assert kwargs["add_generation_prompt"] and kwargs["padding"]
            return BatchEncoding({"input_ids": torch.tensor([[34, 35, 36]] * len(conversations))})

        def decode(self, tokens, **kwargs):
            assert len(tokens) == 1
            return ["f7g7", "f7f8", "f7e7", "f7e2", "I suggest f7g7"][tokens[0]]

    # Two distinct terminators, padding past a terminator, and a response that hit its limit.
    generated = iter([[0, 7, 0], [1, 8, 0], [2, 7, 0], [3, 7, 0], [4, 7, 0], [0, 0, 0]])

    class Model:
        generation_config = SimpleNamespace(eos_token_id=[7, 8])
        device = "cpu"

        def generate(self, input_ids, **kwargs):
            suffix = torch.tensor([next(generated) for _ in input_ids])
            return torch.cat([input_ids, suffix], dim=1)

    result = evaluate(Model(), Tokenizer(), [puzzle] * 6, batch_size=4)
    assert result["counts"] == {
        "exact": 1,
        "alternative_mate": 1,
        "other_legal": 1,
        "illegal": 1,
        "malformed": 1,
        "incomplete": 1,
    }
    assert result["best_move_pct"] == pytest.approx(100 / 3)
    assert result["reference_move_pct"] == pytest.approx(100 / 6)
    assert result["legal_move_pct"] == 50


def test_promotion_suffix_is_part_of_the_answer():
    puzzle = {"best_move": "a7a8n", "accepted_moves": ["a7a8n"], "legal_moves": ["a7a8n", "a7a8q"]}
    assert move_outcome(puzzle, " a7a8n\n") == "exact"
    assert move_outcome(puzzle, "a7a8q") == "other_legal"
    assert move_outcome(puzzle, "a7a8") == "illegal"
    assert move_outcome(puzzle, "a7a8n a7a8q") == "malformed"


def test_evaluation_refuses_a_labeled_training_conversation(tmp_path):
    row = {
        "fen": "position",
        "messages": [{"role": "user", "content": "position"}, {"role": "assistant", "content": "f7g7"}],
    }
    path = tmp_path / "eval.jsonl"
    path.write_text(json.dumps(row) + "\n")
    with pytest.raises(ValueError, match="one user prompt"):
        load_puzzles(str(path), None)
