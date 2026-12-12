import json

import pytest
import super_fit
import super_trial
import torch
from safetensors.torch import save_file


def save(folder, tensors):
    folder.mkdir(exist_ok=True)
    save_file(tensors, folder / "model.safetensors")
    index = dict.fromkeys(tensors, "model.safetensors")
    (folder / "model.safetensors.index.json").write_text(json.dumps({"weight_map": index}))


def test_changed_lora_tensors_are_finite_and_nonzero(tmp_path):
    resume = tmp_path / "resume_adapter"
    resume.mkdir()
    path = resume / "adapter.safetensors"
    save_file({"layer.lora_B": torch.zeros(8)}, path)
    with pytest.raises(ValueError, match="unchanged"):
        super_fit.changed_tensors(tmp_path)
    save_file({"layer.lora_B": torch.ones(8)}, path)
    assert super_fit.changed_tensors(tmp_path) == 1
    save_file({"layer.lora_B": torch.full((8,), float("nan"))}, path)
    with pytest.raises(ValueError, match="Nonfinite"):
        super_fit.changed_tensors(tmp_path)


def test_weight_checks_distinguish_tuned_and_frozen_parameters(tmp_path, monkeypatch):
    base = tmp_path / "original"
    trained = tmp_path / "trained"
    monkeypatch.setattr(super_trial, "BASE", base)
    frozen = ["vision_model.norm.weight", "language_model.mtp.norm.weight", "language_model.backbone.norm.weight"]
    keys = [f"language_model.backbone.layers.{layer}.mixer.q_proj.weight" for layer in (2, 9, 20)]
    initial = {key: torch.zeros(100, 4, dtype=torch.bfloat16) for key in frozen + keys}
    save(base, initial)
    save(trained, initial)
    with pytest.raises(ValueError, match="pattern"):
        super_fit.verify_export(trained, ["q_proj"])
    updated = {**initial, keys[1]: initial[keys[1]] + 1}
    save(trained, updated)
    count, samples = super_fit.verify_export(trained, ["q_proj"])
    assert count == 6 and samples["q_proj"]["changed"] == 256
    assert samples["q_proj"]["tensors"] == keys
    save(trained, {**updated, frozen[0]: initial[frozen[0]] + 1})
    with pytest.raises(ValueError, match="vision_model"):
        super_fit.verify_export(trained, ["q_proj"])
