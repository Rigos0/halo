import argparse
import os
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
REVISION = "a9904d24bcc1d289a1950fa9d2b978c47cf903b9"
SERVER = "vllm/vllm-openai@sha256:c2f3b1b964e47809b722b5e75b61b1e7b39a50f70388cf2bf2418f16a9f31da2"
CASE = "defense/OTRFCompoundChains/otrf-apt29-day1"
HERE = Path(__file__).resolve().parent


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


def main():
    parser = argparse.ArgumentParser(description="Run Cisco Defense investigations on Modal")
    parser.add_argument("stage", choices=("prepare", "pilot", "defense", "offline", "splunk", "practice", "replay"))
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--cases", type=Path, help="Local data root of practice cases, for practice and replay")
    cases.add_argument("--dev-set", choices=DEV_SIZES, help="Use the existing dev cases without uploading local files")
    parser.add_argument("--attempts", type=Path, help="Local folder of recorded attempts, for the replay stage")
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
    max_hours = args.max_hours or (1 if args.stage == "practice" else 24)
    lifetime = int(max_hours * 3600)
    if args.dev_set and (args.stage != "practice" or not args.checkpoint):
        parser.error("--dev-set requires practice and an explicit --checkpoint")
    if (args.stage in {"practice", "replay"}) != bool(args.cases or args.dev_set):
        parser.error("Practice requires --cases or --dev-set. Replay requires --cases.")
    if (args.stage == "replay") != bool(args.attempts):
        parser.error("Pass --attempts with the replay stage, and only with them")
    if args.checkpoint and args.stage in {"prepare", "replay"}:
        parser.error("--checkpoint cannot be used with prepare or replay stages")
    if args.cases and not (args.cases / "defense").is_dir():
        parser.error(f"{args.cases} has no defense folder of cases")
    if args.stage in {"defense", "splunk"} and os.environ.get("SEC_ACE_ACCEPT_SPLUNK_LICENSE") != "1":
        parser.error("Review Cisco's Splunk license and set SEC_ACE_ACCEPT_SPLUNK_LICENSE=1 for the full run")
    client = modal.Client.from_env()
    workspace = modal.Workspace.from_context(client=client).hydrate().name
    if workspace != "era-compute":
        parser.error(f"Select the era-compute Modal profile. Current workspace is {workspace!r}")
    full = args.stage in {"defense", "offline", "splunk"}
    serve_vllm = full or bool(args.checkpoint)
    hosted = args.stage in {"pilot", "practice"} and not args.checkpoint
    key = dotenv_values(HERE.parents[1] / ".env").get("OPENROUTER_API_KEY") if hosted else None
    if hosted and not key:
        parser.error("Set OPENROUTER_API_KEY in the checkout's .env")
    app = modal.App.lookup(APP, environment_name=ENVIRONMENT, create_if_missing=True)
    volume = modal.Volume.from_name(VOLUME, environment_name=ENVIRONMENT, create_if_missing=True, version=2)
    image = (
        modal.Image.from_registry("ubuntu:24.04")
        .env({"DEBIAN_FRONTEND": "noninteractive"})
        .apt_install("ca-certificates", "curl", "docker.io", "docker-compose-v2", "git", "python3-venv", "zstd")
        .run_commands(
            f"git init -q /opt/sec-ace && cd /opt/sec-ace && git fetch -q --depth=1 "
            f"https://github.com/cisco-foundation-ai/Sec-ACE.git {CISCO} && git checkout -q FETCH_HEAD",
            "python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir /opt/sec-ace",
        )
        .env({"PATH": "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
        .add_local_file(HERE / "worker.sh", "/opt/worker.sh", copy=True)
        .add_local_dir(HERE / "windows_hunt", "/opt/windows_hunt", copy=True, ignore=["test_*.py", "__pycache__"])
    )
    large = serve_vllm or bool(args.cases)
    volumes = {"/state": volume}
    splunk_practice = args.dev_set == "run1-splunk-dev" or (
        bool(args.cases) and (args.splunk_practice or has_splunk_practice_cases(args.cases))
    )
    practice_set = args.cases.name if args.cases else args.dev_set
    if practice_set:
        practice = modal.Volume.from_name(
            PRACTICE_VOLUME, environment_name=ENVIRONMENT, create_if_missing=bool(args.cases), version=2
        )
        if args.cases:
            with practice.batch_upload(force=True) as upload:
                upload.put_directory(args.cases / "defense", f"/{practice_set}/defense")
                for record in sorted(args.attempts.glob("*/*/attempt.json")) if args.attempts else ():
                    upload.put_file(record, f"/{practice_set}/attempts/{record.relative_to(args.attempts)}")
        volumes["/practice"] = practice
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
            server_volumes = {"/weights": weights}
            if is_local_ckpt:
                ckpt_vol = modal.Volume.from_name(args.checkpoint_volume, environment_name=ENVIRONMENT)
                server_volumes["/artifacts"] = ckpt_vol
            server = modal.Sandbox.create(
                *vllm_cmd,
                app=app,
                gpu="H100",
                image=modal.Image.from_registry(SERVER).entrypoint([]),
                env={"HF_HOME": "/weights"},
                volumes=server_volumes,
                encrypted_ports=[8000],
                secrets=[modal.Secret.from_dict({"VLLM_API_KEY": token})],
                timeout=lifetime,
                idle_timeout=1800,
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
            image=image,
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
            for line in process.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
            if code := process.wait():
                raise SystemExit(code)
        finally:
            sandbox.terminate(wait=True)


if __name__ == "__main__":
    main()
