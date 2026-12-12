"""Run one private Halo experiment stage and release the sandbox at its end."""

import argparse
import json
import re
import sys
from pathlib import Path

import investigation
import modal
import super_trial as trial

HERE = Path(__file__).resolve().parent
ENVIRONMENT = "halo-competition"
STAGES = {
    "cache": (2700, 12, 32768),
    "prepare": (600, 4, 24576),
    "train": (1860, 32, 262144),
    "export": (3000, 12, 65536),
}


def resources():
    if modal.Workspace.from_context().hydrate().name != "era-compute":
        raise RuntimeError("Select the era-compute workspace")
    app = modal.App.lookup("incident-detective-super", environment_name=ENVIRONMENT, create_if_missing=True)
    volume = modal.Volume.from_name(trial.VOLUME, environment_name=ENVIRONMENT, version=2, create_if_missing=True)
    return app, volume


def validate_run(run_id):
    if not re.fullmatch(investigation.RUN_NAME, run_id) or run_id == "base":
        raise ValueError("Invalid Super run ID")


def stage_command(box, stage, run_id, data, timeout):
    files = [HERE / "super_trial.py"]
    if stage == "cache":
        files.append(HERE / "super_cache.py")
        command = ["python", "-u", "/tmp/super_cache.py"]
    else:
        files += [HERE / "super_fit.py", HERE.parent / "splunk_sft/audit.py"]
        box.filesystem.copy_from_local(HERE.parent / "windows_hunt/train-complete.yaml", "/tmp/control.yaml")
        if data:
            box.filesystem.copy_from_local(data, "/tmp/train.jsonl")
        command = ["python", "-u", "/tmp/super_fit.py", stage, run_id]
    for file in files:
        box.filesystem.copy_from_local(file, "/tmp/" + file.name)
    process = box.exec(*command, stderr=modal.stream_type.StreamType.STDOUT, bufsize=1, timeout=timeout - 15)
    for line in process.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
    if process.wait():
        raise RuntimeError(f"Super {stage} failed")


def execute(stage, run_id, data):
    if stage != "cache":
        validate_run(run_id)
    if (stage == "prepare") != bool(data):
        raise ValueError("Supply the frozen JSONL only for preparation")
    app, volume = resources()
    if stage == "train":
        trial.verify_audit(json.loads(b"".join(volume.read_file(f"/{run_id}/audit.json"))))
    seconds, cpu, memory = STAGES[stage]
    box = modal.Sandbox.create(
        "sleep",
        "infinity",
        app=app,
        image=modal.Image.from_registry(trial.IMAGE).entrypoint([]),
        env={
            "PYTHONPATH": "/workspace",
            "HF_HUB_OFFLINE": "1",
            "HF_HOME": "/tmp/hf",
            "HF_DATASETS_CACHE": "/tmp/data",
            "CUDA_DEVICE_MAX_CONNECTIONS": "1",
            "PYTORCH_CUDA_ALLOC_CONF": "expandable_segments:True",
            "OMP_NUM_THREADS": "2",
            "PYTHONUNBUFFERED": "1",
        },
        volumes={trial.ROOT: volume},
        gpu=f"B200:{trial.RANKS}" if stage == "train" else None,
        block_network=stage != "cache",
        timeout=seconds,
        cpu=cpu,
        memory=memory,
    )
    try:
        sys.stdout.write(f"Super {stage} {box.object_id}\n")
        sys.stdout.flush()
        stage_command(box, stage, run_id, data, seconds)
    finally:
        box.terminate(wait=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=STAGES)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--data", type=Path)
    execute(**vars(parser.parse_args()))
