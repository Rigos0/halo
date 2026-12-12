"""Score the two Super checkpoints with a shared, authenticated TP2 server per arm."""

import argparse
import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import investigation
import modal
import rft_job
import super_job
import super_trial as trial

LIFETIME = 3300
ALIAS = "nemotron-super"


def checkpoint(volume, run_id):
    if not run_id:
        info = json.loads(b"".join(volume.read_file("/base-ready.json")))
        if info["model"] != trial.MODEL or info["revision"] != trial.REVISION or info["tensors"] != 43079:
            raise ValueError("Unexpected base")
        return str(trial.BASE), trial.REVISION
    super_job.validate_run(run_id)
    info = json.loads(b"".join(volume.read_file(f"/{run_id}/ready.json")))
    trial.verify_audit(info["audit"])
    expected = str(trial.ROOT / run_id / "merged")
    if info["checkpoint"] != expected or info["base_revision"] != trial.REVISION or info["tensor_count"] != 43079:
        raise ValueError("Mismatched Super export")
    return expected, "local"


def serve(box, path):
    command = [
        "vllm",
        "serve",
        path,
        "--served-model-name",
        ALIAS,
        "--tensor-parallel-size",
        "2",
        "--dtype",
        "bfloat16",
        "--max-model-len",
        "131072",
        "--max-num-seqs",
        "16",
        "--seed",
        str(trial.SEED),
        "--trust-remote-code",
        "--language-model-only",
        "--enable-prefix-caching",
        "--enable-mamba-shared-prefix-checkpoint",
        "--mamba-ssm-cache-dtype",
        "float32",
        "--enable-auto-tool-choice",
        "--tool-call-parser",
        "qwen3_coder",
        "--reasoning-parser",
        "nemotron_v3",
    ]
    script = """
    "$@" >/tmp/server.log 2>&1 &
    pid=$!
    for _ in {1..300}; do
        if ! kill -0 "$pid" 2>/dev/null; then exit 1; fi
        if curl -fs http://localhost:8000/health >/dev/null; then
            echo ready
            wait "$pid"
            exit $?
        fi
        sleep 3
    done
    exit 1
    """
    process = box.exec("bash", "-c", script, "serve", *command, timeout=LIFETIME, bufsize=1)
    if next(iter(process.stdout), "").strip() != "ready":
        log = box.exec("tail", "-40", "/tmp/server.log").stdout.read()
        raise RuntimeError(f"Super server failed readiness\n{log}")
    return box.tunnels()[8000].url + "/v1"


def evaluate(app, server, tag, suites):
    results = {}
    with ThreadPoolExecutor(max_workers=len(suites)) as workers:
        futures = []
        for suite in suites:
            scope = trial.SCOPE if suite == investigation.TRANSFER else None
            futures.append(workers.submit(rft_job.run_harness, app, tag, server, suite, suite, results, scope))
        for future in futures:
            future.result()
    for suite in suites:
        item = results[suite]
        if item["exit"] or not item["run_dir"]:
            raise RuntimeError(f"The {suite} harness failed")
        scope = trial.SCOPE if suite == investigation.TRANSFER else ""
        path = investigation.result_path(scope, suite, item["run_dir"])
        rft_job.say(f"Result {path}")


def main(run_id, suites):
    if os.environ.get("MODAL_ENVIRONMENT") != super_job.ENVIRONMENT:
        raise RuntimeError("Select the competition environment")
    if len(set(suites)) != len(suites):
        raise ValueError("Duplicate practice suite")
    app, volume = super_job.resources()
    path, revision = checkpoint(volume, run_id)
    key = secrets.token_urlsafe(32)
    tag = f"super-{run_id or 'base'}-{secrets.token_hex(4)}"
    box = modal.Sandbox.create(
        "sleep",
        "infinity",
        app=app,
        image=modal.Image.from_registry(trial.SERVER).entrypoint([]),
        env={"HF_HOME": "/tmp/hf", "HF_HUB_OFFLINE": "1", "OMP_NUM_THREADS": "4"},
        volumes={trial.ROOT: volume.with_mount_options(read_only=True)},
        gpu="B200:2",
        cpu=20,
        memory=98304,
        secrets=[modal.Secret.from_dict({"VLLM_API_KEY": key})],
        encrypted_ports=[8000],
        timeout=LIFETIME,
    )
    try:
        box.set_tags({"run_id": tag})
        rft_job.say(f"Super {box.object_id} {path}")
        server = SimpleNamespace(
            url=serve(box, path),
            lifetime=LIFETIME,
            served=path,
            revision=revision,
            seed=trial.SEED,
            model=f"openai/{ALIAS}",
            provider=trial.PROVIDER,
            image=trial.SERVER,
            tokens=dict.fromkeys(suites, key),
        )
        rft_job.say("Super is ready")
        evaluate(app, server, tag, suites)
    finally:
        box.terminate(wait=True)
        rft_job.stop_sandboxes(app, tag)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", help="Use the exported fit. Leave empty to score the pinned base.")
    parser.add_argument("--suites", nargs="+", choices=trial.SUITES, default=tuple(trial.SUITES))
    main(**vars(parser.parse_args()))
