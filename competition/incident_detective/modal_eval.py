import argparse
import hashlib
import importlib
import io
import json
import os
import re
import secrets
import sys
from contextlib import ExitStack
from pathlib import Path

import modal
import yaml
from dotenv import dotenv_values

APP = "sec-ace-defense"
ENVIRONMENT = "halo-competition"
VOLUME = "sec-ace-defense-data"
PRACTICE_VOLUME = "incident-detective-practice"
CHECKPOINT_VOLUME = "incident-detective-pilot-results"
DEV_SIZES = {"run1-win-dev": 48, "run1-splunk-dev": 45}
CISCO = "42492585352c91c528fed11d6b99a0b3e963ed29"
DATASET = "2760e51fab39e7d29df5f0bc6278ccaaec72f7b2"
PILOT_MODEL = "openrouter/nvidia/nemotron-3.5-lightning"
REPLAY_MODEL = "openai/recorded-attempts"
REPLAY_PORT = 8001
CHECKPOINT = "nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16"
EVAL_GPU = "H100!"
REVISION = "a9904d24bcc1d289a1950fa9d2b978c47cf903b9"
SERVER = "vllm/vllm-openai@sha256:c2f3b1b964e47809b722b5e75b61b1e7b39a50f70388cf2bf2418f16a9f31da2"
CASE = "defense/OTRFCompoundChains/otrf-apt29-day1"
HERE = Path(__file__).resolve().parent
DEFENSE_STAGES = {"defense", "offline", "splunk"}
RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z\.[A-Za-z0-9]{6}")


def cisco_image():
    return (
        modal.Image.from_registry("ubuntu:24.04")
        .env({"DEBIAN_FRONTEND": "noninteractive"})
        .apt_install("ca-certificates", "curl", "docker.io", "docker-compose-v2", "git", "python3-venv", "zstd")
        .run_commands(
            f"git init -q /opt/sec-ace && cd /opt/sec-ace && git fetch -q --depth=1 "
            f"https://github.com/cisco-foundation-ai/Sec-ACE.git {CISCO} && git checkout -q FETCH_HEAD",
            "python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir /opt/sec-ace",
        )
        .env({"PATH": "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
    )


def has_splunk_practice_cases(cases_dir):
    for path in sorted((cases_dir / "defense").glob("*/*/challenge.yaml")):
        config = yaml.safe_load(path.read_text()) or {}
        if config.get("has_server") or config.get("env_prompt") == "splunk-bots":
            return True
    return False


def resolve_vllm_target(checkpoint_arg):
    """Return (model_arg, revision, is_local_volume_path, vllm_command)."""
    if not checkpoint_arg:
        model_arg = CHECKPOINT
        revision = REVISION
        is_local = False
    elif checkpoint_arg.startswith("/"):
        model_arg = checkpoint_arg
        revision = ""
        is_local = True
    elif "@" in checkpoint_arg:
        model_arg, revision = checkpoint_arg.split("@", 1)
        is_local = False
    else:
        model_arg = checkpoint_arg
        revision = REVISION if checkpoint_arg == CHECKPOINT else ""
        is_local = False
    command = ["vllm", "serve", model_arg]
    if revision:
        command += ["--revision", revision, "--tokenizer-revision", revision]
    command += [
        "--served-model-name",
        "nemotron-lightning",
        "--dtype",
        "bfloat16",
        "--max-model-len",
        "131072",
        "--max-num-seqs",
        "16",
        "--enable-prefix-caching",
        "--mamba-ssm-cache-dtype",
        "float16",
        "--reasoning-parser",
        "nemotron_v3",
        "--tool-call-parser",
        "qwen3_coder",
        "--enable-auto-tool-choice",
    ]
    return model_arg, revision, is_local, command


def saved_protocol(volume, stage, run_id):
    if stage not in DEFENSE_STAGES or not RUN_ID.fullmatch(run_id):
        raise ValueError("Invalid Defense stage or run ID")
    folder = f"/results/{stage}/{run_id}"
    protocol = b"".join(volume.read_file(f"{folder}/protocol.txt")).decode().splitlines()
    if protocol[:2] != [f"Cisco {CISCO}", f"Dataset {DATASET}"] or f"Server {SERVER}" not in protocol:
        raise ValueError("Saved harness, dataset or server differs from the pinned evaluation")
    (checkpoint,) = [line.removeprefix("Checkpoint ") for line in protocol if line.startswith("Checkpoint ")]
    seeds = [int(line.removeprefix("vLLM seed ")) for line in protocol if line.startswith("vLLM seed ")]
    if len(seeds) > 1 or "Provider Modal H100" not in protocol:
        raise ValueError("Invalid seed or provider in the evaluation protocol")
    for label in ["Investigator image"] + (["Splunk image"] if stage != "offline" else []):
        if not any(line.startswith(label + " ") and "sha256:" in line for line in protocol):
            raise ValueError(f"Missing {label} digest")
    request = json.loads(b"".join(volume.read_file(f"{folder}/run_request.json")))
    for key in ("main_phase_list", "splunk_phase_list", "scenarios_from"):
        if request.get(key):
            request[key] = Path(request[key]).name
    settings = [line for line in protocol if not line.startswith("Checkpoint ")]
    digest = hashlib.sha256(json.dumps([settings, request], sort_keys=True).encode()).hexdigest()
    return {
        "run": run_id,
        "stage": stage,
        "checkpoint": checkpoint,
        "seed": seeds[0] if seeds else None,
        "protocol_sha256": digest,
    }


def score_saved(app, image, volume, stage, run_id):
    report = saved_protocol(volume, stage, run_id)
    scorer = modal.Sandbox.create(
        "python",
        "/opt/defense_score.py",
        "/cases",
        "/dev/stdin",
        stage,
        app=app,
        image=image.add_local_file(HERE / "defense_score.py", "/opt/defense_score.py"),
        env={"PYTHONPATH": "/opt/sec-ace"},
        volumes={"/cases": volume.with_mount_options(read_only=True, sub_path=f"/data/{DATASET}")},
        block_network=True,
        cpu=4,
        memory=32768,
        timeout=1200,
    )
    try:
        for chunk in volume.read_file(f"/results/{stage}/{run_id}/results.jsonl"):
            scorer.stdin.write(chunk)
        scorer.stdin.write_eof()
        scorer.stdin.drain()
        output = scorer.stdout.read()
        errors = scorer.stderr.read()
        scorer.wait()
        if scorer.returncode:
            raise RuntimeError(f"Defense scoring failed for {run_id}: {errors[-2000:]}")
        report.update(json.loads(output))
        sys.stdout.write(json.dumps(report, sort_keys=True) + "\n")
    finally:
        scorer.terminate(wait=True)


def training_archive(practice, scope, cases):
    if not re.fullmatch(r"decision-training-[a-z0-9][a-z0-9-]{0,60}", scope):
        raise ValueError("Expected an isolated training snapshot")
    if not re.fullmatch(r"decision-replay-[a-z0-9][a-z0-9-]{0,62}", cases.name):
        raise ValueError("Expected a fresh decision replay")
    if any(entry.path.strip("/").split("/")[0] == cases.name for entry in practice.listdir("/")):
        raise FileExistsError(cases.name)
    prefix = f"/{scope}/splunk-indexes"
    manifest = json.loads(b"".join(practice.read_file(f"{prefix}/manifest.json")))
    archive_path = f"{prefix}/splunk-indexes.tar.zst"
    if manifest["split"] != "train" or manifest["scope"] != scope or manifest["archive_path"] != archive_path:
        raise ValueError("Mismatched training snapshot")
    paths = list((cases / "defense").glob("*/*/challenge.yaml"))
    if not paths or {p.parent.name for p in paths} != manifest["verified_counts"].keys():
        raise ValueError("Incomplete training split")
    for path in paths:
        original = b"".join(practice.read_file(f"/{scope}/decision-train/{path.relative_to(cases)}"))
        if original != path.read_bytes():
            raise ValueError("Replay challenge differs from the original training case")
    data = b"".join(practice.read_file(archive_path))
    if len(data) != manifest["archive_bytes"] or hashlib.sha256(data).hexdigest() != manifest["archive_sha256"]:
        raise ValueError("Training snapshot digest mismatch")
    return io.BytesIO(data)


def main():
    parser = argparse.ArgumentParser(description="Run Cisco Defense investigations on Modal")
    parser.add_argument("stage", choices=("prepare", "pilot", "defense", "offline", "splunk", "practice", "replay"))
    parser.add_argument("--workspace", default="era-compute", help="Expected Modal workspace for the benchmark")
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--cases", type=Path, help="Local data root of practice cases, for practice and replay")
    cases.add_argument("--dev-set", choices=DEV_SIZES, help="Use the existing dev cases without uploading local files")
    cases.add_argument("--transfer-scope", help="Isolated practice snapshot for the hosted model comparison")
    cases.add_argument("--training-scope", help="Capture attempts on the pinned training snapshot")
    parser.add_argument("--hosted-base", choices=("lightning", "super"), help="BF16 OpenRouter model")
    guides = parser.add_mutually_exclusive_group()
    guides.add_argument(
        "--schema-reminder", nargs="?", const="reminder", choices=("reminder", "format"), help="Training teacher only"
    )
    guides.add_argument("--investigation-guide", action="store_true", help="Lightning training captures only")
    parser.add_argument("--attempts", type=Path, help="Local folder of recorded attempts, for the replay stage")
    parser.add_argument("--replay-scope", help="Isolate a recorded replay on a verified training snapshot")
    parser.add_argument("--score-run", help="Score an existing Defense run ID on isolated CPU without inference")
    parser.add_argument("--seed", type=int, help="Set and record the vLLM seed for a new Defense run")
    parser.add_argument(
        "--checkpoint",
        default=None,
        help="Merged checkpoint path (e.g. /artifacts/<run-id>/merged) or HuggingFace Hub ID to serve on Modal H100",
    )
    parser.add_argument(
        "--checkpoint-volume",
        default=CHECKPOINT_VOLUME,
        help="Modal volume holding local merged checkpoints mounted at /artifacts",
    )
    parser.add_argument(
        "--splunk-practice",
        action="store_true",
        help="Start pre-indexed local Splunk on 127.0.0.1:18089 during practice or replay",
    )
    parser.add_argument(
        "--max-hours",
        type=float,
        help="Stop the server and harness after this long. Default: 1 for practice, otherwise 24",
    )
    args = parser.parse_args()
    full = args.stage in DEFENSE_STAGES
    if args.workspace != "era-compute" and not (full or args.stage == "prepare"):
        parser.error("The private practice and pilot stages require era-compute")
    if args.score_run is not None and (not full or args.checkpoint or not RUN_ID.fullmatch(args.score_run)):
        parser.error("--score-run needs a saved defense, offline or splunk run ID without --checkpoint")
    if args.seed is not None and (args.score_run or not full or args.seed < 0):
        parser.error("--seed needs a new defense, offline or splunk run and a nonnegative seed")
    if (
        full
        and args.checkpoint
        and not args.checkpoint.startswith("/")
        and args.checkpoint != CHECKPOINT
        and not re.fullmatch(r"[^@]+@[0-9a-f]{40}", args.checkpoint)
    ):
        parser.error("Use an immutable Hub checkpoint of the form owner/model@40-character-revision")
    max_hours = args.max_hours or (1 if args.stage == "practice" else 24)
    lifetime = int(max_hours * 3600)
    if args.dev_set and (args.stage != "practice" or not (args.checkpoint or args.hosted_base)):
        parser.error("--dev-set requires practice and an explicit --checkpoint or --hosted-base")
    scope = args.transfer_scope or args.training_scope
    if args.schema_reminder and not (args.training_scope and args.hosted_base == "super"):
        parser.error("--schema-reminder requires a Super teacher and a training snapshot")
    if args.investigation_guide and not (args.training_scope and args.hosted_base == "lightning"):
        parser.error("--investigation-guide requires Lightning and a training snapshot")
    if scope and not args.hosted_base:
        parser.error("A training or transfer snapshot requires --hosted-base")
    if args.hosted_base:
        if args.stage != "practice" or args.checkpoint or not (scope or args.dev_set == "run1-splunk-dev"):
            parser.error("Choose Splunk development or an isolated snapshot with no checkpoint")
        hosted = importlib.import_module("rft.hosted")
        investigation = importlib.import_module("rft.investigation")
        if args.training_scope and args.training_scope != hosted.TRAIN_SCOPE:
            parser.error("Capture requires the pinned training snapshot")
        if args.transfer_scope:
            try:
                investigation.validate_request("hosted", args.transfer_scope, investigation.TRANSFER, 1, "")
            except ValueError as error:
                parser.error(str(error))
    if (args.stage in {"practice", "replay"}) != bool(args.cases or args.dev_set or scope):
        parser.error("Practice needs cases, a development set or a snapshot. Replay needs --cases.")
    if (args.stage == "replay") != bool(args.attempts):
        parser.error("Pass --attempts with the replay stage, and only with them")
    if args.replay_scope and (args.stage != "replay" or not args.splunk_practice):
        parser.error("--replay-scope requires replay and --splunk-practice")
    if args.checkpoint and args.stage in {"prepare", "replay"}:
        parser.error("--checkpoint cannot be used with prepare or replay stages")
    if args.cases and not (args.cases / "defense").is_dir():
        parser.error(f"{args.cases} has no defense folder of cases")
    if (
        not args.score_run
        and args.stage in {"defense", "splunk"}
        and os.environ.get("SEC_ACE_ACCEPT_SPLUNK_LICENSE") != "1"
    ):
        parser.error("Review Cisco's Splunk license and set SEC_ACE_ACCEPT_SPLUNK_LICENSE=1 for the full run")
    client = modal.Client.from_env()
    workspace = modal.Workspace.from_context(client=client).hydrate().name
    if workspace != args.workspace:
        parser.error(f"Select the {args.workspace} Modal profile. Current workspace is {workspace!r}")
    serve_vllm = full or bool(args.checkpoint)
    uses_router = args.stage in {"pilot", "practice"} and not args.checkpoint
    key = dotenv_values(HERE.parents[1] / ".env").get("OPENROUTER_API_KEY") if uses_router else None
    if uses_router and not key:
        parser.error("Set OPENROUTER_API_KEY in the checkout's .env")
    app = modal.App.lookup(APP, environment_name=ENVIRONMENT, create_if_missing=True)
    volume = modal.Volume.from_name(VOLUME, environment_name=ENVIRONMENT, create_if_missing=True, version=2)
    image = cisco_image()
    if args.score_run:
        score_saved(app, image, volume, args.stage, args.score_run)
        return
    worker = image.add_local_file(HERE / "worker.sh", "/opt/worker.sh", copy=True).add_local_dir(
        HERE / "windows_hunt", "/opt/windows_hunt", copy=True, ignore=["test_*.py", "__pycache__"]
    )
    large = serve_vllm or bool(args.cases or args.hosted_base)
    volumes = {"/state": volume}
    splunk_practice = args.dev_set == "run1-splunk-dev" or (
        bool(args.cases) and (args.splunk_practice or has_splunk_practice_cases(args.cases))
    )
    practice_set = args.cases.name if args.cases else args.dev_set
    if args.hosted_base:
        practice_set = args.dev_set or (investigation.TRAIN if args.training_scope else investigation.TRANSFER)
        splunk_practice = True
        for module in (hosted, investigation):
            worker = worker.add_local_file(module.__file__, f"/opt/{Path(module.__file__).name}", copy=True)
    if practice_set:
        practice = modal.Volume.from_name(
            PRACTICE_VOLUME, environment_name=ENVIRONMENT, create_if_missing=bool(args.cases), version=2
        )
        if args.cases:
            archive = training_archive(practice, args.replay_scope, args.cases) if args.replay_scope else None
            prefix = f"/{practice_set}" if archive else ""
            with practice.batch_upload(force=not archive) as upload:
                if archive:
                    upload.put_file(archive, f"{prefix}/splunk-indexes/splunk-indexes.tar.zst")
                upload.put_directory(args.cases / "defense", f"{prefix}/{practice_set}/defense")
                for record in sorted(args.attempts.glob("*/*/attempt.json")) if args.attempts else ():
                    upload.put_file(record, f"{prefix}/{practice_set}/attempts/{record.relative_to(args.attempts)}")
        if args.replay_scope or scope:
            volumes = {
                "/state/images": volume.with_mount_options(sub_path="/images", read_only=True),
                "/practice": practice.with_mount_options(sub_path=f"/{scope or practice_set}"),
            }
        else:
            volumes["/practice"] = practice
            if args.hosted_base:
                volumes.pop("/state")
                volumes["/state/images"] = volume.with_mount_options(sub_path="/images", read_only=True)
    with modal.enable_output(), ExitStack() as cleanup:
        model = PILOT_MODEL
        env = {"PRACTICE_SET": practice_set} if practice_set else {}
        if splunk_practice:
            env["SPLUNK_PRACTICE"] = "1"
        credentials = {"OPENROUTER_API_KEY": key} if key else {}
        if args.stage == "replay":
            model = REPLAY_MODEL
            credentials = {"OPENAI_API_KEY": "replay"}
            env["OPENAI_API_BASE"] = f"http://127.0.0.1:{REPLAY_PORT}/v1"
            env["REPLAY_PORT"] = str(REPLAY_PORT)
        if serve_vllm:
            token = secrets.token_urlsafe(32)
            weights = modal.Volume.from_name(
                "sec-ace-nemotron-weights", environment_name=ENVIRONMENT, create_if_missing=True
            )
            served_checkpoint, served_revision, is_local_ckpt, vllm_cmd = resolve_vllm_target(args.checkpoint)
            if args.seed is not None:
                vllm_cmd.extend(["--seed", str(args.seed)])
                env["VLLM_SEED"] = str(args.seed)
            server_volumes = {"/weights": weights}
            if is_local_ckpt:
                ckpt_vol = modal.Volume.from_name(args.checkpoint_volume, environment_name=ENVIRONMENT)
                server_volumes["/artifacts"] = ckpt_vol
            server = modal.Sandbox.create(
                *vllm_cmd,
                app=app,
                gpu=EVAL_GPU,
                image=modal.Image.from_registry(SERVER).entrypoint([]),
                env={"HF_HOME": "/weights"},
                volumes=server_volumes,
                encrypted_ports=[8000],
                secrets=[modal.Secret.from_dict({"VLLM_API_KEY": token})],
                timeout=lifetime,
                idle_timeout=7200,
            )
            cleanup.callback(server.terminate, wait=True)
            label = f"{served_checkpoint}@{served_revision}" if served_revision else served_checkpoint
            sys.stdout.write(f"Modal H100 {server.object_id}, checkpoint {label}\n")
            sys.stdout.flush()
            probe = server.exec(
                "curl",
                "-fsS",
                "--retry",
                "360",
                "--retry-all-errors",
                "--retry-delay",
                "5",
                "http://localhost:8000/health",
                timeout=1800,
            )
            if probe.wait():
                raise RuntimeError("The inference server failed its HTTP health check")
            model = "openai/nemotron-lightning"
            credentials = {"OPENAI_API_KEY": token}
            env.update(
                {
                    "OPENAI_API_BASE": server.tunnels()[8000].url + "/v1",
                    "CHECKPOINT": served_checkpoint,
                    "REVISION": served_revision or "local",
                    "SERVER_IMAGE": SERVER,
                }
            )
            if args.stage in {"defense", "splunk"}:
                env["SEC_ACE_ACCEPT_SPLUNK_LICENSE"] = "1"
        sandbox = modal.Sandbox.create(
            "dockerd",
            app=app,
            runtime="vm",
            image=worker,
            volumes=volumes,
            cpu=16 if large else 4,
            memory=65536 if large else 8192,
            timeout=lifetime if serve_vllm else min(lifetime, 10800),
            idle_timeout=600,
            readiness_probe=modal.Probe.with_exec("docker", "info", interval_ms=1000),
        )
        sys.stdout.write(f"Modal sandbox {sandbox.object_id}\n")
        sys.stdout.flush()
        try:
            sandbox.wait_until_ready(timeout=180)
            if args.hosted_base:
                token = secrets.token_urlsafe(32)
                route = hosted.ROUTES[args.hosted_base]
                model = "openai/nemotron-bf16"
                env.update(
                    OPENAI_API_BASE=hosted.LOCAL_API,
                    OPENROUTER_PROVIDER="OpenRouter",
                    CHECKPOINT=route.model,
                    REVISION=route.endpoint,
                    SERVER_IMAGE=hosted.UPSTREAM,
                )
                credentials = {"OPENAI_API_KEY": token}
                proxy = sandbox.exec(
                    "python",
                    "-u",
                    "/opt/hosted.py",
                    args.hosted_base,
                    scope or args.dev_set,
                    "investigate" if args.investigation_guide else args.schema_reminder or "original",
                    secrets=[modal.Secret.from_dict({**credentials, "OPENROUTER_API_KEY": key})],
                    bufsize=1,
                    timeout=min(lifetime, 10800),
                )
                ready = next(iter(proxy.stdout), "")
                if not ready.startswith("Verified practice archive "):
                    raise RuntimeError("The hosted service failed its input checks")
                sys.stdout.write(ready)
                sys.stdout.flush()
            process = sandbox.exec(
                "bash",
                "/opt/worker.sh",
                args.stage,
                DATASET,
                CASE,
                model,
                env=env,
                secrets=[modal.Secret.from_dict(credentials)] if credentials else [],
                stderr=modal.stream_type.StreamType.STDOUT,
                bufsize=1,
                timeout=(lifetime if serve_vllm else min(lifetime, 10800)) - 120,
            )
            run_id = ""
            for line in process.stdout:
                if args.hosted_base:
                    if line.startswith("Run files: "):
                        run_id = line.removeprefix("Run files: ").strip()
                    elif not line.startswith("all: "):
                        continue
                if full and line.startswith(f"Run files: /state/results/{args.stage}/"):
                    run_id = line.strip().rsplit("/", 1)[-1]
                sys.stdout.write(line)
                sys.stdout.flush()
            if code := process.wait():
                raise SystemExit(code)
            if args.hosted_base:
                investigation.result_path(scope or "", practice_set, run_id)
                if sandbox.exec("cp", hosted.LOG, f"{run_id}/usage.jsonl").wait():
                    raise RuntimeError("Missing hosted usage record")
                if args.training_scope and sandbox.exec("cp", hosted.CAPTURE, f"{run_id}/capture.jsonl").wait():
                    raise RuntimeError("Missing training attempts")
        finally:
            sandbox.terminate(wait=True)
    if full:
        score_saved(app, image, volume, args.stage, run_id)


if __name__ == "__main__":
    main()
