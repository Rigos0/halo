import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE1_RECIPE = REPO_ROOT / "competition/incident_detective/windows_hunt/train-complete.yaml"
STAGE2_RECIPE = REPO_ROOT / "competition/incident_detective/windows_hunt/grpo-balanced.yaml"
DEFAULT_DATASET_REPO = "Rigos/cyberdef-sft-grpo"
DEFAULT_BASE_MODEL = "nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16"
DEFAULT_BASE_REVISION = "a9904d24bcc1d289a1950fa9d2b978c47cf903b9"
METADATA_FILES = (
    "config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "chat_template.jinja",
    "generation_config.json",
)


def validate_work_dir(work_dir: Path) -> Path:
    resolved = work_dir.expanduser().resolve()
    try:
        resolved.relative_to(REPO_ROOT.resolve())
    except ValueError:
        return resolved
    raise ValueError(f"--work-dir must live outside the repository tree: {resolved}")


def build_stage1_config(
    sft_dataset: Path,
    output_dir: Path,
    base_model: str,
    base_revision: str,
) -> dict:
    config = yaml.safe_load(STAGE1_RECIPE.read_text(encoding="utf-8"))
    config.update(
        model_name_or_path=base_model,
        model_revision=base_revision,
        dataset=str(sft_dataset),
        output_dir=str(output_dir),
        report_to="none",
        push_to_hub=False,
    )
    return config


def build_stage2_config(
    stage1_merged: Path,
    grpo_dataset: Path,
    output_dir: Path,
) -> dict:
    config = yaml.safe_load(STAGE2_RECIPE.read_text(encoding="utf-8"))
    config.update(
        model_name_or_path=str(stage1_merged),
        dataset=str(grpo_dataset),
        output_dir=str(output_dir),
        report_to="none",
        push_to_hub=False,
    )
    return config


def build_plan(
    work_dir: Path,
    dataset_repo: str = DEFAULT_DATASET_REPO,
    base_model: str = DEFAULT_BASE_MODEL,
    base_revision: str = DEFAULT_BASE_REVISION,
) -> dict:
    root = validate_work_dir(work_dir)
    data_dir = root / "data"
    sft_data = data_dir / "rft_train.jsonl"
    grpo_data = data_dir / "mix-v1-groups.jsonl"
    stage1_cfg_path = root / "stage1-sft.yaml"
    stage2_cfg_path = root / "stage2-grpo.yaml"
    stage1_adapter = root / "stage1-adapter"
    stage1_merged = root / "stage1-merged"
    stage2_adapter = root / "stage2-adapter"
    stage2_merged = root / "cyberdef-merged"
    return {
        "work_dir": str(root),
        "dataset_repo": dataset_repo,
        "base_model": base_model,
        "base_revision": base_revision,
        "sft_data": str(sft_data),
        "grpo_data": str(grpo_data),
        "stage1_config_path": str(stage1_cfg_path),
        "stage2_config_path": str(stage2_cfg_path),
        "stage1_config": build_stage1_config(sft_data, stage1_adapter, base_model, base_revision),
        "stage2_config": build_stage2_config(stage1_merged, grpo_data, stage2_adapter),
        "stage1_command": [sys.executable, str(REPO_ROOT / "scripts/training/sft.py"), str(stage1_cfg_path)],
        "stage2_command": [
            sys.executable,
            str(REPO_ROOT / "scripts/training/grpo/offline.py"),
            str(stage2_cfg_path),
        ],
        "stage1_adapter": str(stage1_adapter),
        "stage1_merged": str(stage1_merged),
        "stage2_adapter": str(stage2_adapter),
        "stage2_merged": str(stage2_merged),
    }


def latest_checkpoint(adapter_dir: Path) -> Path:
    checkpoints = sorted(
        adapter_dir.glob("checkpoint-*"),
        key=lambda p: int(p.name.split("-")[-1]),
    )
    if not checkpoints:
        raise FileNotFoundError(f"No checkpoint-* directory found under {adapter_dir}")
    return checkpoints[-1]


def export_folded_checkpoint(checkpoint_dir: Path, target_dir: Path, metadata_dir: Path) -> Path:
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    for item in checkpoint_dir.iterdir():
        if item.is_file() and not item.name.startswith(("optimizer", "scheduler", "rng_state", "trainer_state")):
            shutil.copy2(item, target_dir / item.name)
    for name in METADATA_FILES:
        src = metadata_dir / name
        dst = target_dir / name
        if not dst.exists() and src.exists():
            shutil.copy2(src, dst)
    for src in metadata_dir.glob("*.py"):
        dst = target_dir / src.name
        if not dst.exists():
            shutil.copy2(src, dst)
    required = ("model.safetensors.index.json", "config.json", "tokenizer.json", "chat_template.jinja")
    missing = [name for name in required if not (target_dir / name).is_file()]
    if missing:
        raise FileNotFoundError(f"Exported checkpoint at {target_dir} is missing: {missing}")
    return target_dir


def download_public_inputs(plan: dict) -> Path:
    from huggingface_hub import hf_hub_download, snapshot_download

    data_dir = Path(plan["work_dir"]) / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    sft_src = hf_hub_download(
        repo_id=plan["dataset_repo"],
        repo_type="dataset",
        filename="sft/rft_train.jsonl",
    )
    grpo_src = hf_hub_download(
        repo_id=plan["dataset_repo"],
        repo_type="dataset",
        filename="grpo/mix-v1-groups.jsonl",
    )
    shutil.copy2(sft_src, plan["sft_data"])
    shutil.copy2(grpo_src, plan["grpo_data"])
    meta_snapshot = snapshot_download(
        repo_id=plan["base_model"],
        revision=plan["base_revision"],
        allow_patterns=[*METADATA_FILES, "*.py"],
    )
    return Path(meta_snapshot)


def run_stage(command: list[str], log_path: Path) -> None:
    with log_path.open("w", encoding="utf-8") as log_file:
        process = subprocess.Popen(
            command,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert process.stdout is not None
        for line in process.stdout:
            sys.stdout.write(line)
            log_file.write(line)
        code = process.wait()
    if code != 0:
        raise RuntimeError(f"Command failed with exit code {code}: {' '.join(command)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reproduce Nemotron-3.5-Lightning-CyberDef from public artifacts.")
    parser.add_argument("--work-dir", type=Path, default=Path("/tmp/cyberdef-repro"))
    parser.add_argument("--dataset-repo", default=DEFAULT_DATASET_REPO)
    parser.add_argument("--base-model", default=DEFAULT_BASE_MODEL)
    parser.add_argument("--base-revision", default=DEFAULT_BASE_REVISION)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    plan = build_plan(
        work_dir=args.work_dir,
        dataset_repo=args.dataset_repo,
        base_model=args.base_model,
        base_revision=args.base_revision,
    )
    if args.dry_run:
        sys.stdout.write(json.dumps(plan, indent=2) + "\n")
        return 0

    root = Path(plan["work_dir"])
    root.mkdir(parents=True, exist_ok=True)
    metadata_dir = download_public_inputs(plan)
    Path(plan["stage1_config_path"]).write_text(
        yaml.safe_dump(plan["stage1_config"], sort_keys=False),
        encoding="utf-8",
    )
    run_stage(plan["stage1_command"], root / "stage1-sft.log")
    export_folded_checkpoint(
        latest_checkpoint(Path(plan["stage1_adapter"])),
        Path(plan["stage1_merged"]),
        metadata_dir,
    )
    Path(plan["stage2_config_path"]).write_text(
        yaml.safe_dump(plan["stage2_config"], sort_keys=False),
        encoding="utf-8",
    )
    run_stage(plan["stage2_command"], root / "stage2-grpo.log")
    final_dir = export_folded_checkpoint(
        latest_checkpoint(Path(plan["stage2_adapter"])),
        Path(plan["stage2_merged"]),
        metadata_dir,
    )
    sys.stdout.write(json.dumps({"checkpoint": str(final_dir), "work_dir": str(root)}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
