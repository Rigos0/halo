"""Run Halo chess training or evaluation on one H100 in the selected Modal workspace."""

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory

import modal

IMAGE = "public.ecr.aws/whitecircle/halo:hopper-1.3.0"
VOLUME_NAME = "halo-chess-runs"
STATE = Path("/mnt/chess/state")
DATA = Path("/mnt/chess/data")
CODE = Path("/opt/halo-chess")
COMPARISON_SEEDS = (42, 43, 44)

app = modal.App("halo-chess-tactics")
volume = modal.Volume.from_name(VOLUME_NAME, version=2, create_if_missing=True)


def train(run_id: str, smoke: bool) -> str:
    output = STATE / "runs" / run_id
    output.mkdir(parents=True, exist_ok=False)
    command = ["python", "scripts/training/sft.py", str(CODE / "train.yaml"), f"--output_dir={output}"]
    if smoke:
        command.extend(["--max_steps=2", "--save_strategy=steps", "--save_steps=2", "--logging_steps=1"])
    subprocess.run(command, cwd="/workspace", check=True)
    checkpoints = list(output.glob("checkpoint-*/adapter_config.json"))
    if len(checkpoints) != 1:
        raise RuntimeError(f"Expected a single LoRA checkpoint under {output}, found {len(checkpoints)}")
    checkpoint = checkpoints[0].parent
    if not (checkpoint / "adapter_model.safetensors").stat().st_size:
        raise RuntimeError(f"Empty adapter weights in {checkpoint}")
    relative = str(checkpoint.relative_to(STATE))
    pointer = STATE / "checkpoints" / f"{run_id}.txt"
    pointer.parent.mkdir(parents=True, exist_ok=True)
    with pointer.open("x") as stream:
        stream.write(relative + "\n")
    volume.commit()
    return relative


def evaluate(run_id: str, model: str, split: str, seed: int) -> dict:
    # The smoke check runs in a fresh container and must load the adapter committed by training.
    volume.reload()
    model_path = "base" if model == "base" else str(STATE / model)
    command = [
        "python",
        str(CODE / "evaluate.py"),
        "--model",
        model_path,
        "--data",
        str(DATA / f"{split}.jsonl"),
        "--seed",
        str(seed),
    ]
    output = subprocess.check_output(command, cwd="/workspace", text=True)
    report = json.loads(output.splitlines()[-1])
    result_path = STATE / "scores" / f"{run_id}.json"
    result_path.parent.mkdir(parents=True, exist_ok=True)
    with result_path.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    volume.commit()
    return report


def compare(run_id: str, model: str, split: str) -> list[dict]:
    reports = []
    for seed in COMPARISON_SEEDS:
        for label, checkpoint in (("base", "base"), ("adapter", model)):
            reports.append(evaluate(f"{run_id}/{label}-{seed}", checkpoint, split, seed))
    return reports


def prepared_file(directory: Path, split: str, temp: Path, rows: int | None) -> Path:
    path = directory / f"{split}.jsonl"
    if not path.is_file() or not path.stat().st_size:
        raise ValueError(f"Missing or empty dataset split: {path}")
    if rows is None:
        return path
    sample = temp / path.name
    with path.open("rb") as source, sample.open("xb") as target:
        target.writelines(islice(source, rows))
    return sample


def dataset_image(path: Path, scoring: bool):
    folder = Path(__file__).resolve().parent
    image = (
        modal.Image.from_registry(IMAGE)
        .entrypoint([])
        .env(
            {
                "PYTHONPATH": "/workspace",
                "HF_HOME": str(STATE / "hf"),
                "HF_DATASETS_CACHE": str(STATE / "hf" / "datasets"),
                "HALO_DATA_ROOT": str(STATE),
                "PYTORCH_CUDA_ALLOC_CONF": "expandable_segments:True",
            }
        )
        .add_local_file(folder / "train.yaml", str(CODE / "train.yaml"))
        .add_local_file(path, str(DATA / path.name))
    )
    if scoring:
        image = image.add_local_file(folder / "evaluate.py", str(CODE / "evaluate.py"))
    return image


def identifier(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", value):
        raise argparse.ArgumentTypeError(
            "Use 1–80 letters, digits, underscores or hyphens, starting with a letter or digit"
        )
    return value


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("smoke", "train", "evaluate", "compare"):
        sub = actions.add_parser(action)
        sub.add_argument("--workspace", required=True, help="Expected workspace slug for the active Modal credentials")
        sub.add_argument("--dataset-dir", required=True, type=Path, help="Directory written by prepare.py")
        sub.add_argument("--run-id", required=True, type=identifier, help="Unique name for this job on the volume")
        if action in ("evaluate", "compare"):
            sub.add_argument(
                "--model", required=True, type=identifier, help="base or the run ID of a completed training job"
            )
            sub.add_argument("--split", required=True, choices=("dev", "test"))
        if action == "evaluate":
            sub.add_argument("--seed", required=True, type=int)
    args = parser.parse_args()
    if args.action in ("train", "smoke") and args.run_id == "base":
        parser.error("Choose an adapter run ID other than 'base', which selects the pretrained model")
    paired = args.action == "compare"
    if paired and args.model == "base":
        parser.error("compare requires the run ID of the adapter to compare with the base model")

    client = modal.Client.from_env()
    workspace = modal.Workspace.from_context(client=client).hydrate().name
    if workspace != args.workspace:
        parser.error(
            f"Active Modal credentials select {workspace!r}; expected {args.workspace!r}. Select MODAL_PROFILE."
        )

    smoke = args.action == "smoke"
    training = args.action in ("train", "smoke")
    gpu = {
        "gpu": "H100",
        "volumes": {STATE: volume},
        "cpu": 4,
        "memory": 32_768,
        "single_use_containers": True,
        "retries": 0,
    }
    receipt = {"image": IMAGE, "action": args.action, "run_id": args.run_id, "data_sha256": {}}
    with TemporaryDirectory() as tmp:
        if training:
            data = prepared_file(args.dataset_dir, "train", Path(tmp), 128 if smoke else None)
            receipt["data_sha256"]["train"] = file_sha256(data)
            trainer = app.function(image=dataset_image(data, scoring=False), timeout=900 if smoke else 7200, **gpu)(
                train
            )
        if args.action != "train":
            split = "dev" if smoke else args.split
            seeds = COMPARISON_SEEDS if paired else (42 if smoke else args.seed,)
            data = prepared_file(args.dataset_dir, split, Path(tmp), 1 if smoke else None)
            receipt["data_sha256"][split] = file_sha256(data)
            score_timeout = 3600 if paired else (600 if smoke else 1800)
            scorer = app.function(image=dataset_image(data, scoring=True), timeout=score_timeout, **gpu)(
                compare if paired else evaluate
            )
        if not training:
            model = args.model
            if model != "base":
                model = b"".join(volume.read_file(f"/checkpoints/{model}.txt")).decode().strip()
            receipt.update(model=model, split=split, seeds=seeds)

        # Reserving the run ID without overwrite catches repeats before a GPU is allocated.
        with volume.batch_upload() as upload:
            upload.put_file(io.BytesIO(json.dumps(receipt).encode()), f"/requests/{args.run_id}.json")
        with modal.enable_output(), app.run(client=client):
            if training:
                model = trainer.remote(args.run_id, smoke)
                sys.stdout.write(f"Saved adapter on {VOLUME_NAME}: /{model}\n")
            if args.action != "train":
                result = (
                    scorer.remote(args.run_id, model, split)
                    if paired
                    else scorer.remote(args.run_id, model, split, seeds[0])
                )
                sys.stdout.write(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
