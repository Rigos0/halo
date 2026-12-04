"""Run one stage of the chess legality experiment inside the pinned Halo image."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

import yaml
from prepare import mix_corrections

CODE = Path(__file__).resolve().parent


def read_json(path):
    return json.loads(path.read_text())


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def score(model, split, output):
    subprocess.run(
        ["python", str(CODE / "evaluate.py"), "--model", str(model), "--split", split, "--output", str(output)],
        check=True,
    )
    return read_json(output / "summary.json")


def stage_data(root, stage):
    done = read_json(root / stage / "done.json")
    return root / done["directory"], done["result"]


def train(output, dataset, adapter=None):
    cfg = yaml.safe_load((CODE / "train.yaml").read_text())
    cfg.update(dataset=[str(dataset)], output_dir=str(output / "training"))
    config = output / "recipe.yaml"
    config.write_text(yaml.safe_dump(cfg, sort_keys=False))
    command = (
        ["python", "scripts/training/sft.py", str(config)]
        if adapter is None
        else ["python", str(CODE / "continue_sft.py"), str(adapter), str(config)]
    )
    subprocess.run(command, cwd="/workspace", check=True)
    checkpoints = list((output / "training").glob("checkpoint-*/adapter_config.json"))
    if len(checkpoints) != 1 or not (checkpoints[0].parent / "adapter_model.safetensors").stat().st_size:
        raise RuntimeError(f"Expected one saved adapter under {output / 'training'}")
    with (checkpoints[0].parent / "adapter_model.safetensors").open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"adapter": str(checkpoints[0].parent), "adapter_sha256": digest, "dataset": str(dataset)}


def run(stage, root, output):
    if stage == "baseline-dev":
        return score("base", "dev", output / "dev")
    if stage == "stage1":
        return train(output, output / "train.jsonl")
    first_dir, first = stage_data(root, "stage1")
    if stage == "stage1-dev":
        return score(first["adapter"], "dev", output / "dev")
    if stage == "corrections":
        summary = score(first["adapter"], "correction", output / "collection")
        with (output / "collection/corrections.jsonl").open() as stream:
            corrections = [json.loads(row) for row in stream]
        with (first_dir / "train.jsonl").open() as stream:
            originals = [json.loads(row) for row in stream]
        mixed = mix_corrections(corrections, originals)
        dataset = output / "train.jsonl"
        with dataset.open("w") as stream:
            for row in mixed:
                stream.write(json.dumps(row, separators=(",", ":")) + "\n")
        with dataset.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return {"summary": summary, "rows": len(mixed), "corrections": len(corrections), "dataset_sha256": digest}
    if stage == "stage2":
        collection, record = stage_data(root, "corrections")
        if not record["corrections"]:
            return {**first, "skipped": "No failing correction games"}
        return train(output, collection / "train.jsonl", first["adapter"])
    _, second = stage_data(root, "stage2")
    if stage == "stage2-dev":
        return score(second["adapter"], "dev", output / "dev")
    if stage == "select":
        first_score = stage_data(root, "stage1-dev")[1]["success_rate"]
        second_score = stage_data(root, "stage2-dev")[1]["success_rate"]
        chosen = "stage2" if second_score > first_score else "stage1"
        selected = second if chosen == "stage2" else first
        return {
            "selected": chosen,
            "adapter": selected["adapter"],
            "adapter_sha256": selected["adapter_sha256"],
            "dev_rates": {"stage1": first_score, "stage2": second_score},
        }
    _, selected = stage_data(root, "select")
    base, candidate = output / "base", output / "candidate"
    score("base", "test", base)
    score(selected["adapter"], "test", candidate)
    subprocess.run(
        [
            "python",
            str(CODE / "report.py"),
            "--base",
            str(base),
            "--candidate",
            str(candidate),
            "--output",
            str(output / "paired.json"),
        ],
        check=True,
    )
    return read_json(output / "paired.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "stage",
        choices=("baseline-dev", "stage1", "stage1-dev", "corrections", "stage2", "stage2-dev", "select", "test"),
    )
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    write_json(args.output / "result.json", run(args.stage, args.root, args.output))
