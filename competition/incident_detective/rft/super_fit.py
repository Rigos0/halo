"""Run one stage of the Super fit inside the Blackwell Halo image."""

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import super_trial as trial
import yaml
from audit import audit
from safetensors import safe_open


def read(path):
    return json.loads(path.read_text())


def record(path, summary):
    path.write_text(json.dumps(summary, indent=2) + "\n")
    sys.stdout.write(f"{path.name} {json.dumps(summary)}\n")


def prepare(run):
    manifest = read(trial.ROOT / "base-ready.json")
    if manifest["model"] != trial.MODEL or manifest["revision"] != trial.REVISION:
        raise ValueError("Unexpected base model")
    if len(trial.tensor_map(trial.BASE)) != manifest["tensors"]:
        raise ValueError("Unexpected base tensor count")
    source = Path("/tmp/train.jsonl")
    config = trial.recipe(Path("/tmp/control.yaml"), run, source)
    run.mkdir(exist_ok=False)
    shutil.copyfile(source, config["dataset"])
    recipe = run / "train.yaml"
    recipe.write_text(yaml.safe_dump(config, sort_keys=False))
    result = audit(recipe)
    result.pop("first_target")
    trial.verify_audit(result)
    record(run / "audit.json", result)


def train(run):
    report = read(run / "audit.json")
    trial.verify_audit(report)
    train_file = run / "train.jsonl"
    config = yaml.safe_load((run / "train.yaml").read_text())
    if config != trial.recipe(Path("/tmp/control.yaml"), run, train_file):
        raise ValueError("Prepared recipe changed")
    devices = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=name,memory.free", "--format=csv,noheader,nounits"], text=True
    ).splitlines()
    if len(devices) != trial.RANKS or any("B200" not in name or int(name.split(",")[-1]) < 164000 for name in devices):
        raise ValueError(f"Expected eight free B200s, received {devices}")
    sys.stdout.write(f"Devices {devices}\n")
    command = ["torchrun", f"--nproc_per_node={trial.RANKS}", "scripts/training/sft.py", str(run / "train.yaml")]
    with (run / "training.log").open("x", buffering=1) as log:
        subprocess.run(command, cwd="/workspace", check=True, stdout=log, stderr=subprocess.STDOUT)
    (checkpoint,) = (run / "adapter").glob("checkpoint-*")
    summary = trial.verify_state(read(checkpoint / "trainer_state.json"), report["rows"])
    summary.update(training_log=str(log.name), checkpoint=str(checkpoint))
    record(run / "trained.json", summary)


def changed_tensors(checkpoint):
    count = 0
    for path in (checkpoint / "resume_adapter").glob("*.safetensors"):
        with safe_open(path, framework="pt", device="cpu") as source:
            for name in sorted(source.keys()):
                if "lora_B" in name:
                    tensor = source.get_tensor(name)
                    if not tensor.isfinite().all().item():
                        raise ValueError("Nonfinite adapter")
                    count += int(tensor.count_nonzero().item() > 0)
    if not count:
        raise ValueError("Missing or unchanged LoRA adapter")
    return count


def sample_weights(folder, index, name):
    with safe_open(folder / index[name], framework="pt", device="cpu") as source:
        weights = source.get_slice(name)[:64].clone()
    if not weights.isfinite().all().item():
        raise ValueError(f"Nonfinite weight in {name}")
    return weights


def verify_export(merged, targets):
    original = trial.tensor_map(trial.BASE)
    fitted = trial.tensor_map(merged)
    if fitted.keys() != original.keys():
        raise ValueError("Reattached checkpoint tensor names differ from the base")
    checks = {}
    for module in targets:
        layers = [
            key
            for key in original
            if key.startswith("language_model.backbone.layers.")
            and key.endswith((f".mixer.{module}.weight", f".mixer.experts.0.{module}.weight"))
        ]
        layers.sort(key=lambda name: int(name.split(".")[3]))
        checks[module] = [layers[0], layers[len(layers) // 2], layers[-1]]
    for section in ("language_model.mtp.", "vision_model.", "language_model.backbone."):
        checks[section] = [
            next(k for k in sorted(original) if k.startswith(section) and "norm" in k and k.endswith("weight"))
        ]
    samples = {}
    for group, names in checks.items():
        changed = total = 0
        for name in names:
            left = sample_weights(trial.BASE, original, name)
            right = sample_weights(merged, fitted, name)
            if left.shape != right.shape or left.dtype != right.dtype:
                raise ValueError(f"Unexpected shape or dtype for {name}")
            changed += (left != right).count_nonzero().item()
            total += left.numel()
        if bool(changed) != (group in targets):
            raise ValueError(f"Unexpected update pattern for {group}")
        samples[group] = {"tensors": names, "changed": changed, "sampled": total}
    return len(fitted), samples


def export(run):
    training = read(run / "trained.json")
    checkpoint = Path(training["checkpoint"])
    count = changed_tensors(checkpoint)
    text_keys = trial.tensor_map(checkpoint)
    merged = run / "merged"
    if merged.exists():
        raise FileExistsError(merged)
    command = [
        "python",
        "scripts/after_training/reattach_vision_tower.py",
        "--input_dir",
        str(checkpoint),
        "--model_id",
        str(trial.BASE),
        "--output_dir",
        str(merged),
    ]
    with (run / "export.log").open("x") as log:
        subprocess.run(command, cwd="/workspace", check=True, stdout=log, stderr=subprocess.STDOUT)
    config = yaml.safe_load((run / "train.yaml").read_text())
    size, samples = verify_export(merged, config["lora_target_modules"])
    for path in trial.BASE.iterdir():
        if path.suffix in {".py", ".jinja"} or path.name in {
            "generation_config.json",
            "tokenizer.json",
            "tokenizer_config.json",
        }:
            shutil.copyfile(path, merged / path.name)
    tokenizer = hashlib.sha256((merged / "tokenizer.json").read_bytes()).hexdigest()
    record(
        run / "ready.json",
        {
            **training,
            "audit": read(run / "audit.json"),
            "base_revision": trial.REVISION,
            "nonzero_lora_tensors": count,
            "text_tensors": len(text_keys),
            "tensor_count": size,
            "weight_samples": samples,
            "tokenizer_sha256": tokenizer,
            "checkpoint": str(merged),
        },
    )


if __name__ == "__main__":
    stage, run_id = sys.argv[1:]
    {"prepare": prepare, "train": train, "export": export}[stage](trial.ROOT / run_id)
