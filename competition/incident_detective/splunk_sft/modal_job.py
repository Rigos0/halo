import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

import modal

app = modal.App("incident-detective-splunk-sft")
artifacts = modal.Volume.from_name("incident-detective-pilot-results")
weights = modal.Volume.from_name("sec-ace-nemotron-weights")
mount = Path("/artifacts")
TRAIN_SECONDS = 10800
code = Path(__file__).resolve().parent
image = (
    modal.Image.from_registry("public.ecr.aws/whitecircle/halo:hopper-1.3.0")
    .entrypoint([])
    .env(
        {
            "PYTHONPATH": "/workspace",
            "HF_HOME": "/weights",
            "HF_HUB_OFFLINE": "1",
            "HF_DATASETS_CACHE": "/tmp/datasets",
            "PYTORCH_CUDA_ALLOC_CONF": "expandable_segments:True",
            "PYTHONUNBUFFERED": "1",
        }
    )
    .add_local_file(code / "audit.py", "/opt/pilot/audit.py")
)
with image.imports():
    import yaml
    from safetensors import safe_open

volumes = {mount: artifacts, "/weights": weights}


def save(path, record):
    partial = path.with_suffix(".tmp")
    partial.write_text(json.dumps(record, indent=2) + "\n")
    partial.replace(path)
    artifacts.commit()


def run_logged(command, log):
    with (
        log.open("x", buffering=1) as output,
        subprocess.Popen(
            command, cwd="/workspace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        ) as proc,
    ):
        for line in proc.stdout:
            sys.stdout.write(line)
            output.write(line)
        if proc.wait():
            raise RuntimeError(f"{command[0]} exited {proc.returncode}. See {log.name}")


def folds_on_save(config):
    return bool(config.get("merge_expert_lora_on_save"))


def publish_folded_checkpoint(checkpoint, target, config):
    resume = checkpoint / "resume_adapter"
    expert_updates = []
    for path in sorted(resume.glob("*.safetensors")):
        with safe_open(path, framework="pt", device="cpu") as tensors:
            names = tensors.keys()
            expert_updates += [
                name for name in names if "lora_B" in name and tensors.get_tensor(name).count_nonzero().item()
            ]
    if not expert_updates:
        raise ValueError("Folded checkpoint has no nonzero LoRA updates in " + str(resume))
    snapshot = Path(config["model_name_or_path"])
    target.mkdir(exist_ok=False)
    for item in checkpoint.iterdir():
        if item.is_file() and not item.name.startswith(("optimizer", "scheduler", "rng_state", "trainer_state")):
            item.rename(target / item.name)
    for name in [
        "config.json",
        "tokenizer.json",
        "tokenizer_config.json",
        "chat_template.jinja",
        "generation_config.json",
    ]:
        if not (target / name).exists() and (snapshot / name).exists():
            (target / name).write_bytes((snapshot / name).read_bytes())
    for name in snapshot.glob("*.py"):
        if not (target / name.name).exists():
            (target / name.name).write_bytes(name.read_bytes())
    index = json.loads((target / "model.safetensors.index.json").read_text())["weight_map"]
    for path in set(index.values()):
        if not (target / path).is_file():
            raise FileNotFoundError(path)
    if not all((target / name).is_file() for name in ["config.json", "tokenizer.json", "chat_template.jinja"]):
        raise ValueError("Folded checkpoint lacks model configuration or tokenizer")
    return {
        "checkpoint": str(target),
        "tensor_count": len(index),
        "base_revision": config["model_revision"],
        "nonzero_lora_tensors": len(expert_updates),
    }


@app.function(image=image, volumes=volumes, timeout=600, cpu=4, memory=16384)
def prepare(run_id: str, data: bytes, recipe: str):
    dest = mount / run_id
    dest.mkdir(exist_ok=False)
    train = dest / "train.jsonl"
    train.write_bytes(data)
    config = yaml.safe_load(recipe)
    cache = Path(os.environ["HF_HOME"]) / "hub" / ("models--" + config["model_name_or_path"].replace("/", "--"))
    snapshot = cache / "snapshots" / config["model_revision"]
    shards = set(json.loads((snapshot / "model.safetensors.index.json").read_text())["weight_map"].values())
    for name in sorted(shards):
        with safe_open(snapshot / name, framework="pt", device="cpu") as shard:
            if not shard.keys():
                raise ValueError(f"Empty base weight shard {name}")
    config.update(model_name_or_path=str(snapshot), dataset=str(train), output_dir=str(dest / "adapter"))
    resolved = dest / "train.yaml"
    resolved.write_text(yaml.safe_dump(config, sort_keys=False))
    result = subprocess.run(
        ["python", "/opt/pilot/audit.py", str(resolved)],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        cwd="/workspace",
    )
    audit = json.loads(result.stdout.splitlines()[-1])
    if audit["dataset_sha256"] != hashlib.sha256(data).hexdigest():
        raise ValueError("Uploaded data changed before tokenization")
    save(dest / "audit.json", audit)
    sys.stdout.write(json.dumps(audit) + "\n")


@app.function(
    image=image,
    volumes=volumes,
    gpu="H200",
    single_use_containers=True,
    timeout=TRAIN_SECONDS,
    cpu=8,
    memory=98304,
    retries=0,
)
def train(run_id: str):
    dest = mount / run_id
    artifacts.reload()
    audit = json.loads((dest / "audit.json").read_text())
    config = yaml.safe_load((dest / "train.yaml").read_text())
    if hashlib.sha256(Path(config["dataset"]).read_bytes()).hexdigest() != audit["dataset_sha256"]:
        raise ValueError("Training data changed after the mask audit")
    devices = (
        subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name,memory.free", "--format=csv,noheader,nounits"], text=True
        )
        .strip()
        .splitlines()
    )
    if len(devices) != 1 or "H200" not in devices[0] or int(devices[0].split(",")[-1]) < 110000:
        raise RuntimeError(f"Expected one free H200. Received {devices}")
    sys.stdout.write(str(devices) + "\n")
    subprocess.run(["df", "-h", str(mount), "/weights"], check=True)
    subprocess.run(["free", "-h"], check=True)
    run_logged(["python", "-u", "scripts/training/sft.py", str(dest / "train.yaml")], dest / "training.log")
    adapter = dest / "adapter"
    checkpoints = sorted(adapter.glob("checkpoint-*"), key=lambda p: int(p.name.split("-")[-1]))
    latest = checkpoints[-1]
    state = json.loads((latest / "trainer_state.json").read_text())
    losses = [item["loss"] for item in state["log_history"] if "loss" in item]
    expected_steps = (
        math.ceil(audit["rows"] / (config["per_device_train_batch_size"] * config["gradient_accumulation_steps"]))
        * config["num_train_epochs"]
    )
    if not losses or not all(map(math.isfinite, losses)) or state["global_step"] != expected_steps:
        raise ValueError(f"Incomplete training. Expected {expected_steps} steps and finite losses.")
    expected_file = "model.safetensors.index.json" if folds_on_save(config) else "adapter_model.safetensors"
    if not (latest / expected_file).is_file():
        raise FileNotFoundError(f"Expected {expected_file} in {latest}")
    save(dest / "trained.json", {"adapter": str(latest.relative_to(dest)), "steps": expected_steps, "losses": losses})


@app.function(image=image, volumes=volumes, timeout=2700, cpu=8, memory=49152, retries=0)
def merge(run_id: str):
    artifacts.reload()
    dest = mount / run_id
    state = json.loads((dest / "trained.json").read_text())
    config = yaml.safe_load((dest / "train.yaml").read_text())
    adapter = dest / state["adapter"]
    if folds_on_save(config):
        save(dest / "ready.json", publish_folded_checkpoint(adapter, dest / "merged", config))
        return
    with safe_open(adapter / "adapter_model.safetensors", framework="pt", device="cpu") as tensors:
        keys = tensors.keys()
        updates = [name for name in keys if ".lora_B." in name]
        if not updates or not any(tensors.get_tensor(name).count_nonzero().item() for name in updates):
            raise ValueError("Adapter contains no nonzero LoRA updates")
    target = dest / "merged"
    run_logged(
        [
            "python",
            "-u",
            "scripts/after_training/merge_peft_adapters.py",
            "--streaming",
            "--adapter_dir",
            str(adapter),
            "--output_dir",
            str(target),
            "--base_revision",
            config["model_revision"],
        ],
        dest / "merge.log",
    )
    index = json.loads((target / "model.safetensors.index.json").read_text())["weight_map"]
    for path in set(index.values()):
        if not (target / path).is_file():
            raise FileNotFoundError(path)
    if not all((target / filename).is_file() for filename in ["config.json", "tokenizer.json", "chat_template.jinja"]):
        raise ValueError("Merged checkpoint lacks model configuration or tokenizer")
    save(
        dest / "ready.json",
        {"checkpoint": str(target), "tensor_count": len(index), "base_revision": config["model_revision"]},
    )


@app.function(
    image=modal.Image.debian_slim(python_version="3.12"),
    volumes={mount: artifacts},
    timeout=TRAIN_SECONDS + 4500,
    retries=0,
)
def workflow(run_id: str, data: bytes, recipe: str, audit_only: bool):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", run_id):
        raise ValueError("Invalid run ID")
    dest = mount / run_id
    prepare.remote(run_id, data, recipe)
    artifacts.reload()
    if audit_only:
        return
    try:
        for label, stage in (("training", train), ("merging", merge)):
            save(dest / "status.json", {"stage": label})
            stage.remote(run_id)
            artifacts.reload()
        save(dest / "status.json", {"stage": "complete"})
    except Exception as error:
        artifacts.reload()
        save(dest / "status.json", {"stage": "failed", "error": str(error)})
        raise


@app.local_entrypoint()
def main(run_id: str, data: str, recipe: str = str(code / "train.yaml"), audit_only: bool = False):
    if (
        modal.Workspace.from_context().hydrate().name != "era-compute"
        or os.environ.get("MODAL_ENVIRONMENT") != "halo-competition"
    ):
        raise RuntimeError("Run in era-compute / halo-competition")
    workflow.remote(run_id, Path(data).read_bytes(), Path(recipe).read_text(), audit_only)
