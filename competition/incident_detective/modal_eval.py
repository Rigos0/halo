import argparse
import os
import secrets
import sys
from contextlib import ExitStack
from pathlib import Path

import modal
from dotenv import dotenv_values

APP = "sec-ace-defense"
ENVIRONMENT = "halo-competition"
VOLUME = "sec-ace-defense-data"
CISCO = "42492585352c91c528fed11d6b99a0b3e963ed29"
DATASET = "2760e51fab39e7d29df5f0bc6278ccaaec72f7b2"
PILOT_MODEL = "openrouter/nvidia/nemotron-3.5-lightning"
CHECKPOINT = "nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16"
REVISION = "a9904d24bcc1d289a1950fa9d2b978c47cf903b9"
SERVER = "vllm/vllm-openai@sha256:c2f3b1b964e47809b722b5e75b61b1e7b39a50f70388cf2bf2418f16a9f31da2"
CASE = "defense/OTRFCompoundChains/otrf-apt29-day1"
HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description="Run Cisco Defense investigations on Modal")
    parser.add_argument("stage", choices=("prepare", "pilot", "defense", "offline", "splunk"))
    args = parser.parse_args()
    if args.stage in {"defense", "splunk"} and os.environ.get("SEC_ACE_ACCEPT_SPLUNK_LICENSE") != "1":
        parser.error("Review Cisco's Splunk license and set SEC_ACE_ACCEPT_SPLUNK_LICENSE=1 for the full run")
    client = modal.Client.from_env()
    workspace = modal.Workspace.from_context(client=client).hydrate().name
    if workspace != "era-compute":
        parser.error(f"Select the era-compute Modal profile. Current workspace is {workspace!r}")
    key = dotenv_values(HERE.parents[1] / ".env").get("OPENROUTER_API_KEY") if args.stage == "pilot" else None
    if args.stage == "pilot" and not key:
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
    )
    full = args.stage in {"defense", "offline", "splunk"}
    with modal.enable_output(), ExitStack() as cleanup:
        model = PILOT_MODEL
        env = {}
        credentials = {"OPENROUTER_API_KEY": key} if key else {}
        if full:
            token = secrets.token_urlsafe(32)
            weights = modal.Volume.from_name(
                "sec-ace-nemotron-weights", environment_name=ENVIRONMENT, create_if_missing=True
            )
            server = modal.Sandbox.create(
                "vllm",
                "serve",
                CHECKPOINT,
                "--revision",
                REVISION,
                "--tokenizer-revision",
                REVISION,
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
                app=app,
                gpu="H100",
                image=modal.Image.from_registry(SERVER).entrypoint([]),
                env={"HF_HOME": "/weights"},
                volumes={"/weights": weights},
                encrypted_ports=[8000],
                secrets=[modal.Secret.from_dict({"VLLM_API_KEY": token})],
                timeout=86400,
            )
            cleanup.callback(server.terminate, wait=True)
            sys.stdout.write(f"Modal H100 {server.object_id}, checkpoint {CHECKPOINT}@{REVISION}\n")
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
            env = {
                "OPENAI_API_BASE": server.tunnels()[8000].url + "/v1",
                "CHECKPOINT": CHECKPOINT,
                "REVISION": REVISION,
                "SERVER_IMAGE": SERVER,
            }
            if args.stage in {"defense", "splunk"}:
                env["SEC_ACE_ACCEPT_SPLUNK_LICENSE"] = "1"
        sandbox = modal.Sandbox.create(
            "dockerd",
            app=app,
            runtime="vm",
            image=image,
            volumes={"/state": volume},
            cpu=16 if full else 4,
            memory=65536 if full else 8192,
            timeout=86400 if full else 10800,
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
                timeout=86000 if full else 10000,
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
