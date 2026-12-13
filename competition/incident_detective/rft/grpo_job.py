import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import modal

app = modal.App("incident-detective-rg-grpo")
artifacts = modal.Volume.from_name("incident-detective-pilot-results")
weights = modal.Volume.from_name("sec-ace-nemotron-weights")
mount = Path("/artifacts")
TRAIN_SECONDS = 10800
BASE_REVISION = "a9904d24bcc1d289a1950fa9d2b978c47cf903b9"
DEFAULT_BASE_CHECKPOINT = "/artifacts/rm-rft-complete-01/merged"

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


def run_offline_grpo(config_path, log_path):
    runner = Path("/tmp/run_offline_grpo.py")
    runner.write_text(
        "import runpy, sys\n"
        "import datasets\n"
        "import halo.data.pipeline.coordinated_map as cm\n"
        "orig = cm.coordinated_map\n"
        "def patched(dataset, map_fn, desc=None, num_proc=1, cache_key_extras=None, **map_kwargs):\n"
        "    if desc == 'Applying chat templates' and 'features' not in map_kwargs:\n"
        "        sample = dataset['train'] if isinstance(dataset, datasets.DatasetDict) else dataset\n"
        "        feats = dict(sample.features)\n"
        "        feats['prompt'] = datasets.Value('string')\n"
        "        feats['completions'] = datasets.Sequence(datasets.Value('string'))\n"
        "        map_kwargs['features'] = datasets.Features(feats)\n"
        "    return orig(dataset, map_fn, desc=desc, num_proc=num_proc, cache_key_extras=cache_key_extras, **map_kwargs)\n"
        "cm.coordinated_map = patched\n"
        "sys.argv = ['scripts/training/grpo/offline.py', sys.argv[1]]\n"
        "runpy.run_path('scripts/training/grpo/offline.py', run_name='__main__')\n"
    )
    run_logged(["python", "-u", str(runner), str(config_path)], log_path)


def copy_base_to_local(base_checkpoint, target):
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(base_checkpoint, target)


def publish_folded_checkpoint(checkpoint, target, base_checkpoint):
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
    snapshot = Path(base_checkpoint)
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
        "base_checkpoint": str(base_checkpoint),
        "base_revision": BASE_REVISION,
        "nonzero_lora_tensors": len(expert_updates),
    }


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
def train_and_publish(
    run_id: str,
    data: bytes,
    recipe: str,
    base_checkpoint: str,
    learning_rate: float,
    epochs: int,
    initial_min_log_prob: float | None,
    grad_accum: int = 4,
    lora_r: int | None = None,
):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", run_id):
        raise ValueError("Invalid run ID")
    artifacts.reload()
    dest = mount / run_id
    dest.mkdir(exist_ok=False)
    groups_path = dest / "groups.jsonl"
    groups_path.write_bytes(data)
    group_count = sum(1 for line in data.decode().splitlines() if line.strip())
    config = yaml.safe_load(recipe)
    config.update(
        model_name_or_path="/tmp/base",
        dataset=str(groups_path),
        output_dir=str(dest / "adapter"),
        learning_rate=learning_rate,
        num_train_epochs=epochs,
        gradient_accumulation_steps=grad_accum,
    )
    if initial_min_log_prob is not None:
        config["initial_min_log_prob"] = initial_min_log_prob
    if lora_r is not None:
        config["lora_r"] = lora_r
        config["lora_alpha"] = lora_r * 2
    resolved = dest / "train.yaml"
    resolved.write_text(yaml.safe_dump(config, sort_keys=False))
    save(
        dest / "job.json",
        {
            "base_checkpoint": base_checkpoint,
            "base_revision": BASE_REVISION,
            "groups": group_count,
            "dataset_sha256": hashlib.sha256(data).hexdigest(),
            "learning_rate": learning_rate,
            "epochs": epochs,
            "grad_accum": grad_accum,
            "lora_r": config.get("lora_r"),
            "initial_min_log_prob": initial_min_log_prob,
        },
    )
    save(dest / "status.json", {"stage": "training"})
    try:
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
        copy_base_to_local(Path(base_checkpoint), Path("/tmp/base"))
        run_offline_grpo(resolved, dest / "training.log")
        adapter = dest / "adapter"
        checkpoints = sorted(adapter.glob("checkpoint-*"), key=lambda p: int(p.name.split("-")[-1]))
        latest = checkpoints[-1]
        state = json.loads((latest / "trainer_state.json").read_text())
        losses = [item["loss"] for item in state["log_history"] if "loss" in item]
        if not losses or not all(map(math.isfinite, losses)):
            raise ValueError("Missing or non-finite training losses")
        neg_unclamped = [
            item["negative/logps_unclamped_mean"]
            for item in state["log_history"]
            if "negative/logps_unclamped_mean" in item
        ]
        pos_logps = [
            item["positive/logps_mean"] for item in state["log_history"] if "positive/logps_mean" in item
        ]
        summary = {
            "adapter": str(latest.relative_to(dest)),
            "steps": state["global_step"],
            "final_loss": losses[-1],
            "min_neg_logp_unclamped": min(neg_unclamped) if neg_unclamped else None,
            "min_pos_logp": min(pos_logps) if pos_logps else None,
            "losses": losses,
            "history": state["log_history"],
        }
        save(dest / "trained.json", summary)
        sys.stdout.write(
            f"GRPO health: steps={summary['steps']} final_loss={summary['final_loss']:.4f} "
            f"min_neg_unclamped={summary['min_neg_logp_unclamped']} min_pos_logp={summary['min_pos_logp']}\n"
        )
        save(dest / "status.json", {"stage": "merging"})
        ready = publish_folded_checkpoint(latest, dest / "merged", "/tmp/base")
        ready["base_checkpoint"] = base_checkpoint
        save(dest / "ready.json", ready)
        save(dest / "status.json", {"stage": "complete"})
        sys.stdout.write(json.dumps(ready) + "\n")
    except Exception as error:
        save(dest / "status.json", {"stage": "failed", "error": str(error)})
        raise


@app.local_entrypoint()
def main(
    run_id: str,
    data: str,
    recipe: str = "competition/incident_detective/windows_hunt/grpo-balanced.yaml",
    base_checkpoint: str = DEFAULT_BASE_CHECKPOINT,
    learning_rate: float = 3e-5,
    epochs: int = 2,
    initial_min_log_prob: float | None = None,
    grad_accum: int = 4,
    lora_r: int | None = None,
):
    if (
        modal.Workspace.from_context().hydrate().name != "era-compute"
        or os.environ.get("MODAL_ENVIRONMENT") != "halo-competition"
    ):
        raise RuntimeError("Run in era-compute / halo-competition")
    train_and_publish.remote(
        run_id,
        Path(data).read_bytes(),
        Path(recipe).read_text(),
        base_checkpoint,
        learning_rate,
        epochs,
        initial_min_log_prob,
        grad_accum,
        lora_r,
    )
