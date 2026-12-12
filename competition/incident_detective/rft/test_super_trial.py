import hashlib
import json
from pathlib import Path

import pytest
import super_cache
import super_trial as trial
import yaml

CONTROL = Path(__file__).parents[1] / "windows_hunt/train-complete.yaml"


def test_recipe_keeps_batch_and_supervision_and_checks_bytes(tmp_path, monkeypatch):
    train = tmp_path / "input.jsonl"
    train.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="rows changed"):
        trial.recipe(CONTROL, tmp_path, train)
    monkeypatch.setattr(trial, "TRAIN_SHA", hashlib.sha256(train.read_bytes()).hexdigest())
    recipe = trial.recipe(CONTROL, tmp_path, train)
    control = yaml.safe_load(CONTROL.read_text())
    assert recipe["text_only_model"] and recipe["model_revision"] == trial.REVISION
    assert recipe["gradient_accumulation_steps"] * recipe["expert_parallel_size"] == 8
    for field in ("lora_target_modules", "learning_rate", "seed", "train_on_last_assistant_only", "lora_r"):
        assert recipe[field] == control[field]
    changed = tmp_path / "invalid.yaml"
    changed.write_text(yaml.safe_dump({**control, "push_to_hub": True}))
    with pytest.raises(ValueError, match="control"):
        trial.recipe(changed, tmp_path, train)


def test_audit_and_state_reject_changes():
    report = {
        "dataset_sha256": trial.TRAIN_SHA,
        "rows": 137,
        "calls": 137,
        "longest": 15643,
        "tokens": 1072546,
        "assistant_tokens": 32867,
        "submissions_by_source": {"rft": 21, "guided_replay": 16},
    }
    trial.verify_audit(report)
    for field in ("calls", "rows", "tokens", "assistant_tokens"):
        with pytest.raises(ValueError, match="supervision"):
            trial.verify_audit({**report, field: report[field] - 1})
    state = {"global_step": 18, "log_history": [{"loss": 1.0}]}
    assert trial.verify_state(state, 137)["steps"] == 18
    for override in ({"global_step": 17}, {"log_history": []}, {"log_history": [{"loss": float("inf")}]}):
        with pytest.raises(ValueError, match="finite"):
            trial.verify_state({**state, **override}, 137)


def test_check_shards_and_detect_corrupt_cached_model(tmp_path, monkeypatch):
    monkeypatch.setattr(super_cache, "BASE", tmp_path)
    entry = {
        "rfilename": "model.safetensors",
        "size": 3,
        "lfs": {"sha256": hashlib.sha256(b"abc").hexdigest()},
    }
    (tmp_path / "model.safetensors.index.json").write_text(json.dumps({"weight_map": {"a": entry["rfilename"]}}))
    with pytest.raises(ValueError, match="shards"):
        trial.tensor_map(tmp_path)
    shard = tmp_path / entry["rfilename"]
    shard.write_bytes(b"abc")
    assert trial.tensor_map(tmp_path) == {"a": "model.safetensors"}
    super_cache.download(entry)
    shard.write_bytes(b"def")
    with pytest.raises(ValueError, match="differs"):
        super_cache.download(entry)
    with pytest.raises(ValueError, match="filename"):
        super_cache.download({**entry, "rfilename": "../escape"})


@pytest.mark.parametrize(
    ("windows", "precise", "splunk", "facts", "transfer", "repeat"),
    [
        (14, 14, 28, 0, 14, True),
        (16, 16, 27, 1, 15, False),
        (16, 16, 29, -1, 15, False),
        (13, 13, 29, 1, 15, False),
        (16, 13, 29, 1, 15, False),
        (15, 15, 29, 1, 13, False),
    ],
)
def test_screen_checks_each_suite(windows, precise, splunk, facts, transfer, repeat):
    data = {
        "run1-win-dev": {
            "base": {"correct": 15, "precise": 15},
            "candidate": {"correct": windows, "precise": precise},
        },
        "run1-splunk-dev": {
            "base": {"correct": 26},
            "candidate": {"correct": splunk},
            "changes": {"by_kind": {"entity_count": {"gained": 1 + facts, "lost": 1}}},
        },
        "decision-transfer": {"base": {"correct": 15}, "candidate": {"correct": transfer}},
    }
    assert trial.passes(data) is repeat
