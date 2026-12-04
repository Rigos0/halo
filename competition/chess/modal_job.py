"""Run the chess legality experiment in stage order on Modal."""

import argparse
import hashlib
import io
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import modal

IMAGE = "public.ecr.aws/whitecircle/halo:hopper-1.3.0"
VOLUME_NAME = "chess-legality-runs"
STATE = Path("/mnt/chess/state")
CODE = Path("/opt/halo-chess")
STAGES = ("baseline-dev", "stage1", "stage1-dev", "corrections", "stage2", "stage2-dev", "select", "test")
TIMEOUTS = {
    "baseline-dev": 3600,
    "stage1": 7200,
    "stage1-dev": 3600,
    "corrections": 7200,
    "stage2": 3600,
    "stage2-dev": 3600,
    "select": 120,
    "test": 10800,
}
app = modal.App("chess-legality")


def timestamp():
    return datetime.now(UTC).isoformat()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save_json(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temp.replace(path)


def execute(run_id, stage, attempt, environment):
    vol = modal.Volume.from_name(VOLUME_NAME, version=2, environment_name=environment)
    vol.reload()
    root = STATE / "runs" / run_id
    completed = root / stage / "done.json"
    if completed.exists():
        return json.loads(completed.read_text())["result"]
    output = root / stage / f"attempt-{attempt}"
    request = json.loads((output / "request.json").read_text())
    status = {
        "stage": stage,
        "attempt": attempt,
        "started": timestamp(),
        "state": "running",
        "call_id": modal.current_function_call_id(),
    }
    save_json(output / "status.json", status)
    vol.commit()
    try:
        if stage != "select":
            devices = subprocess.check_output(
                ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"], text=True
            ).splitlines()
            if len(devices) != 1 or "H100" not in devices[0]:
                raise RuntimeError(f"Expected one H100, received {devices}")
            status["gpu"] = devices[0]
        cmd = ["python", "-u", str(CODE / "stages.py"), stage, str(root), str(output)]
        with (
            (output / "stage.log").open("x") as log,
            subprocess.Popen(
                cmd,
                cwd="/workspace",
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            ) as process,
        ):
            for line in process.stdout:
                log.write(line)
                sys.stdout.write(line)
            if process.wait():
                raise subprocess.CalledProcessError(process.returncode, cmd)
        result = json.loads((output / "result.json").read_text())
        status.update(
            state="complete", finished=timestamp(), result=result, request_sha256=digest(output / "request.json")
        )
        vol.commit()
        save_json(
            root / stage / "done.json",
            {**status, "directory": str(output.relative_to(root)), "protocol": request["protocol"]},
        )
    except BaseException as error:
        status.update(state="failed", finished=timestamp(), error=str(error))
        raise
    finally:
        save_json(output / "status.json", status)
        vol.commit()
    return result


def identifier(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", value):
        raise argparse.ArgumentTypeError(
            "Use up to 80 letters, digits, underscores or hyphens, starting with a letter or digit"
        )
    return value


def remote_record(volume, path):
    try:
        return json.loads(b"".join(volume.read_file(str(path))))
    except FileNotFoundError:
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=STAGES)
    parser.add_argument("--run-id", type=identifier, required=True)
    parser.add_argument("--workspace", default="era-compute")
    parser.add_argument("--environment", default="halo-competition")
    parser.add_argument("--dataset-dir", type=Path, help="Prepared data directory for stage1")
    parser.add_argument("--attempt", type=int, default=1, help="Use the next number for an infrastructure retry")
    args = parser.parse_args()
    if args.attempt < 1 or (args.stage == "stage1") != bool(args.dataset_dir):
        parser.error("--attempt must be positive and --dataset-dir must be given for stage1 only")
    client = modal.Client.from_env()
    workspace = modal.Workspace.from_context(client=client).hydrate().name
    if workspace != args.workspace:
        parser.error(f"Active Modal credentials select {workspace!r}; expected {args.workspace!r}")
    environment = modal.environments.Environment.from_name(args.environment, client=client).hydrate().name
    if environment != args.environment or environment == "main":
        parser.error(f"Expected a dedicated competition environment, found {environment!r}")
    volume = modal.Volume.from_name(
        VOLUME_NAME, version=2, create_if_missing=True, environment_name=environment, client=client
    )
    folder = Path(__file__).resolve().parent
    root = Path("/runs") / args.run_id
    stage = args.stage
    output = root / stage / f"attempt-{args.attempt}"
    files = [
        folder / name
        for name in ("evaluate.py", "game.py", "player.py", "prepare.py", "report.py", "stages.py", "train.yaml")
    ]
    files += sorted((folder / "vendor").rglob("*.py")) + sorted((folder / "vendor").rglob("LICENSE*"))
    if stage == "stage2":
        files.append(folder / "continue_sft.py")
    hashes = {str(path.relative_to(folder)): digest(path) for path in files}
    protocol = {
        name: sha
        for name, sha in hashes.items()
        if name in ("game.py", "evaluate.py", "player.py", "report.py", "train.yaml") or name.startswith("vendor/")
    }
    completed = remote_record(volume, root / stage / "done.json")
    if completed:
        if completed["protocol"] != protocol:
            parser.error(f"{stage} already completed with a different protocol for {args.run_id}")
        sys.stdout.write(json.dumps(completed["result"], indent=2) + "\n")
        return
    index = STAGES.index(stage)
    if index:
        previous = remote_record(volume, root / STAGES[index - 1] / "done.json")
        if not previous or previous["protocol"] != protocol:
            parser.error(f"{STAGES[index - 1]} must finish with this model and evaluation protocol before {stage}")
    if args.attempt > 1:
        last = root / stage / f"attempt-{args.attempt - 1}"
        previous_status = remote_record(volume, last / "status.json") or remote_record(
            volume, last / "client-error.json"
        )
        if not previous_status or previous_status["state"] != "failed":
            parser.error(f"Previous attempt must have a confirmed failure before retrying: {last}")
    request = {
        "stage": stage,
        "attempt": args.attempt,
        "workspace": workspace,
        "environment": environment,
        "image": IMAGE,
        "sources": hashes,
        "protocol": protocol,
        "timeout_seconds": TIMEOUTS[stage],
        "created": timestamp(),
    }
    if args.dataset_dir:
        provenance = json.loads((args.dataset_dir / "provenance.json").read_text())
        data = args.dataset_dir / "train.jsonl"
        if provenance["rows"] != 8192 or provenance["sha256"] != digest(data):
            parser.error("The stage1 dataset must have 8192 rows and match the preparation receipt")
        request["dataset"] = provenance
    image = (
        modal.Image.from_registry(IMAGE)
        .entrypoint([])
        .env(
            {
                "PYTHONPATH": "/workspace",
                "HF_HOME": str(STATE / "cache/hf"),
                "HF_DATASETS_CACHE": str(STATE / "cache/datasets"),
                "HALO_DATA_ROOT": str(STATE),
                "PYTORCH_CUDA_ALLOC_CONF": "expandable_segments:True",
                "HF_HUB_DISABLE_TELEMETRY": "1",
            }
        )
    )
    for path in files:
        image = image.add_local_file(path, str(CODE / path.relative_to(folder)))
    worker = app.function(
        image=image,
        gpu=None if stage == "select" else "H100!",
        volumes={STATE: volume},
        cpu=4,
        memory=32768,
        timeout=TIMEOUTS[stage],
        single_use_containers=True,
        retries=0,
    )(execute)
    with volume.batch_upload() as upload:
        upload.put_file(io.BytesIO(json.dumps(request).encode()), str(output / "request.json"))
        if args.dataset_dir:
            upload.put_file(data, str(output / "train.jsonl"))
            upload.put_file(args.dataset_dir / "provenance.json", str(output / "provenance.json"))
    with modal.enable_output():
        try:
            with app.run(client=client, environment_name=environment):
                result = worker.remote(args.run_id, stage, args.attempt, environment)
        except Exception as error:
            with volume.batch_upload() as upload:
                marker = {"state": "failed", "error": str(error), "timestamp": timestamp()}
                upload.put_file(io.BytesIO(json.dumps(marker).encode()), str(output / "client-error.json"))
            raise
    sys.stdout.write(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
