import argparse
import os
import sys
from pathlib import Path

import modal
from dotenv import dotenv_values

APP = "sec-ace-defense"
ENVIRONMENT = "halo-competition"
VOLUME = "sec-ace-defense-data"
CISCO = "42492585352c91c528fed11d6b99a0b3e963ed29"
DATASET = "2760e51fab39e7d29df5f0bc6278ccaaec72f7b2"
MODEL = "openrouter/openai/gpt-oss-120b"
CASE = "defense/OTRFCompoundChains/otrf-apt29-day1"
HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description="Run Cisco Defense investigations on Modal")
    parser.add_argument("stage", choices=("prepare", "pilot", "defense"))
    args = parser.parse_args()
    if args.stage == "defense" and os.environ.get("SEC_ACE_ACCEPT_SPLUNK_LICENSE") != "1":
        parser.error("Review Cisco's Splunk license and set SEC_ACE_ACCEPT_SPLUNK_LICENSE=1 for the full run")
    client = modal.Client.from_env()
    workspace = modal.Workspace.from_context(client=client).hydrate().name
    if workspace != "era-compute":
        parser.error(f"Select the era-compute Modal profile. Current workspace is {workspace!r}")
    key = dotenv_values(HERE.parents[1] / ".env").get("OPENROUTER_API_KEY") if args.stage != "prepare" else None
    if args.stage != "prepare" and not key:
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
    with modal.enable_output():
        sandbox = modal.Sandbox.create(
            "dockerd",
            app=app,
            runtime="vm",
            image=image,
            volumes={"/state": volume},
            cpu=16 if args.stage == "defense" else 4,
            memory=65536 if args.stage == "defense" else 8192,
            timeout=86400 if args.stage == "defense" else 10800,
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
                MODEL,
                env={"SEC_ACE_ACCEPT_SPLUNK_LICENSE": "1"} if args.stage == "defense" else {},
                secrets=[modal.Secret.from_dict({"OPENROUTER_API_KEY": key})] if key else [],
                stderr=modal.stream_type.StreamType.STDOUT,
                bufsize=1,
                timeout=86000 if args.stage == "defense" else 10000,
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
