import json
from pathlib import Path

import pytest

from competition.incident_detective import reproduce_cyberdef as repro


def test_validate_work_dir_rejects_repo_tree() -> None:
    with pytest.raises(ValueError, match="outside the repository tree"):
        repro.validate_work_dir(repro.REPO_ROOT / "tmp-inside")


def test_dry_run_plan_uses_public_dataset_and_valid_commands(tmp_path: Path, capsys) -> None:
    work_dir = tmp_path / "cyberdef-repro"
    assert repro.main(["--work-dir", str(work_dir), "--dry-run"]) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["dataset_repo"] == "Rigos/cyberdef-sft-grpo"
    assert payload["stage1_config"]["report_to"] == "none"
    assert payload["stage2_config"]["report_to"] == "none"
    assert payload["stage1_config"]["push_to_hub"] is False
    assert payload["stage2_config"]["push_to_hub"] is False
    assert payload["stage2_config"]["model_name_or_path"] == str(work_dir.resolve() / "stage1-merged")
    assert payload["stage1_command"][1].endswith("scripts/training/sft.py")
    assert payload["stage2_command"][1].endswith("scripts/training/grpo/offline.py")
    assert payload["stage2_config"]["learning_rate"] == 3e-5
    assert payload["stage2_config"]["num_train_epochs"] == 2
    assert payload["stage2_config"]["merge_expert_lora_on_save"] is True


def test_export_folded_checkpoint_copies_weights_and_metadata(tmp_path: Path) -> None:
    ckpt = tmp_path / "checkpoint-40"
    ckpt.mkdir()
    (ckpt / "model.safetensors.index.json").write_text("{}", encoding="utf-8")
    (ckpt / "model-00001-of-00001.safetensors").write_bytes(b"weights")
    (ckpt / "optimizer.pt").write_bytes(b"skip")

    meta = tmp_path / "base-meta"
    meta.mkdir()
    for name in ("config.json", "tokenizer.json", "chat_template.jinja", "modeling_nemotron.py"):
        (meta / name).write_text(name, encoding="utf-8")

    out = repro.export_folded_checkpoint(ckpt, tmp_path / "merged", meta)
    assert (out / "model-00001-of-00001.safetensors").is_file()
    assert (out / "config.json").is_file()
    assert (out / "modeling_nemotron.py").is_file()
    assert not (out / "optimizer.pt").exists()
