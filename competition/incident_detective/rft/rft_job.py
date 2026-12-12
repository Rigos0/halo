"""Rejection-sampling fine-tuning, run end to end inside Modal so it survives a closed laptop.

Nemotron attempts the training questions several times through Cisco's harness, behind a proxy that
records its reasoning. Conversations the grader passed become training rows, Halo trains and merges an
adapter on them, and the merged model sits both development suites.
"""

import importlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import modal

HERE = Path(__file__).resolve().parent
for folder in (HERE, HERE.parent, HERE.parent / "windows_hunt", HERE.parent / "splunk_sft"):
    if folder.is_dir() and str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

modal_eval = importlib.import_module("modal_eval")
modal_job = importlib.import_module("modal_job")
investigation = importlib.import_module("investigation")

ENVIRONMENT = "halo-competition"
TRAIN_SETS = ("run1-win-train", "run1-splunk-train")
SPLUNK_SETS = {"run1-splunk-train", "run1-splunk-dev"}
CODE = Path("/opt/incident")
SANDBOX_APP = "incident-detective-rft-sandboxes"
SERVER_IDLE_SECONDS = 1800
HARNESS_IDLE_SECONDS = 600

app = modal.App("incident-detective-rft")
app.include(modal_job.app)
practice = modal.Volume.from_name(modal_eval.PRACTICE_VOLUME, version=2)
state = modal.Volume.from_name(modal_eval.VOLUME, version=2)
orchestrator_image = (
    modal.Image.debian_slim(python_version="3.12")
    .pip_install("pyyaml==6.0.2", "python-dotenv==1.2.1")
    .add_local_python_source("modal_eval", "modal_job", "investigation")
    .add_local_file(HERE.parent / "worker.sh", str(CODE / "worker.sh"))
    .add_local_file(HERE / "capture_proxy.py", str(CODE / "capture_proxy.py"))
    .add_local_dir(HERE.parent / "windows_hunt", str(CODE / "windows_hunt"), ignore=["test_*.py", "__pycache__"])
)

selection_image = (
    modal_job.image.add_local_python_source("modal_eval", "modal_job", "investigation")
    .add_local_file(HERE / "rebuild.py", "/opt/pilot/rebuild.py")
    .add_local_file(HERE / "rows.py", "/opt/pilot/rows.py")
    .add_local_file(HERE.parent / "windows_hunt" / "replay_server.py", "/opt/pilot/replay_server.py")
    .add_local_file(HERE.parent / "windows_hunt" / "training_rows.py", "/opt/pilot/training_rows.py")
)


def say(text):
    sys.stdout.write(f"[{time.strftime('%H:%M:%S')}] {text}\n")
    sys.stdout.flush()


def harness_image():
    return (
        modal.Image.from_registry("ubuntu:24.04")
        .env({"DEBIAN_FRONTEND": "noninteractive"})
        .apt_install("ca-certificates", "curl", "docker.io", "docker-compose-v2", "git", "python3-venv", "zstd")
        .run_commands(
            "git init -q /opt/sec-ace && cd /opt/sec-ace && git fetch -q --depth=1 "
            f"https://github.com/cisco-foundation-ai/Sec-ACE.git {modal_eval.CISCO} && git checkout -q FETCH_HEAD",
            "python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir /opt/sec-ace",
        )
        .env({"PATH": "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
        .add_local_file(CODE / "worker.sh", "/opt/worker.sh", copy=True)
        .add_local_dir(CODE / "windows_hunt", "/opt/windows_hunt", copy=True)
    )


class Server:
    """One H100 running vLLM behind the capture proxy, with a token per harness run."""

    def __init__(self, sandbox_app, run_id, checkpoint, tags, temperature, *, lifetime=86400, capture=True):
        self.lifetime = lifetime
        self.tokens = {tag: secrets.token_urlsafe(24) for tag in tags}
        upstream_key = secrets.token_urlsafe(32)
        served, revision, is_local, command = modal_eval.resolve_vllm_target(checkpoint)
        command = [*command, "--port", "8001"]
        launch = " ".join(json.dumps(part) for part in command)
        script = f"{launch} > /tmp/vllm.log 2>&1 & exec python3 /opt/capture_proxy.py"
        volumes = {"/weights": modal.Volume.from_name("sec-ace-nemotron-weights", environment_name=ENVIRONMENT)}
        if is_local:
            volumes["/artifacts"] = modal.Volume.from_name(modal_eval.CHECKPOINT_VOLUME, environment_name=ENVIRONMENT)
        env = {"HF_HOME": "/weights", "PROXY_TAGS": json.dumps({token: tag for tag, token in self.tokens.items()})}
        if temperature is not None:
            env["SAMPLE_TEMPERATURE"] = str(temperature)
        if not capture:
            env["CAPTURE_LOG"] = "/dev/null"
        self.sandbox = modal.Sandbox.create(
            "bash",
            "-c",
            script,
            app=sandbox_app,
            gpu="H100",
            image=modal.Image.from_registry(modal_eval.SERVER)
            .entrypoint([])
            .add_local_file(CODE / "capture_proxy.py", "/opt/capture_proxy.py", copy=True),
            env=env,
            volumes=volumes,
            encrypted_ports=[8000],
            secrets=[modal.Secret.from_dict({"VLLM_API_KEY": upstream_key})],
            timeout=lifetime,
            idle_timeout=SERVER_IDLE_SECONDS,
        )
        self.label = served if not revision else f"{served}@{revision}"
        self.served, self.revision = served, revision or "local"
        say(f"H100 {self.sandbox.object_id} serving {self.label}")
        try:
            self.sandbox.set_tags({"run_id": run_id})
            self._wait_until_ready()
        except BaseException:
            self.stop()
            raise

    def _wait_until_ready(self):
        probe = self.sandbox.exec(
            "curl",
            "-fsS",
            "--retry",
            "360",
            "--retry-all-errors",
            "--retry-delay",
            "5",
            "http://localhost:8000/health",
            timeout=min(1800, self.lifetime - 120),
        )
        if probe.wait():
            tail = self.sandbox.exec("tail", "-50", "/tmp/vllm.log")
            raise RuntimeError("vLLM failed its health check:\n" + tail.stdout.read())
        self.url = self.sandbox.tunnels()[8000].url + "/v1"
        say("vLLM is healthy")

    def capture(self):
        reader = self.sandbox.exec("cat", "/tmp/capture.jsonl")
        text = reader.stdout.read()
        reader.wait()
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def stop(self):
        self.sandbox.terminate()


def run_harness(sandbox_app, run_id, server, tag, practice_set, results, scope=None):
    splunk = scope is not None or practice_set.split("--")[-1] in SPLUNK_SETS
    volumes = {"/state": state, "/practice": practice}
    if scope is not None:
        volumes = {
            "/state/images": state.with_mount_options(sub_path="/images", read_only=True),
            "/practice": practice.with_mount_options(sub_path=f"/{scope}"),
        }
    sandbox = modal.Sandbox.create(
        "dockerd",
        app=sandbox_app,
        runtime="vm",
        image=harness_image(),
        volumes=volumes,
        cpu=16 if splunk else 8,
        memory=65536 if splunk else 32768,
        timeout=server.lifetime,
        idle_timeout=HARNESS_IDLE_SECONDS,
        readiness_probe=modal.Probe.with_exec("docker", "info", interval_ms=1000),
    )
    say(f"{tag}: harness {sandbox.object_id} on {practice_set}")
    env = {
        "PRACTICE_SET": practice_set,
        "OPENAI_API_BASE": server.url,
        "CHECKPOINT": server.served,
        "REVISION": server.revision,
        "SERVER_IMAGE": modal_eval.SERVER,
    }
    if splunk:
        env["SPLUNK_PRACTICE"] = "1"
    tail = []
    try:
        sandbox.set_tags({"run_id": run_id})
        sandbox.wait_until_ready(timeout=300)
        process = sandbox.exec(
            "bash",
            "/opt/worker.sh",
            "practice",
            modal_eval.DATASET,
            modal_eval.CASE,
            "openai/nemotron-lightning",
            env=env,
            secrets=[modal.Secret.from_dict({"OPENAI_API_KEY": server.tokens[tag]})],
            stderr=modal.stream_type.StreamType.STDOUT,
            bufsize=1,
            timeout=server.lifetime - 400,
        )
        run_dir = None
        for line in process.stdout:
            if scope is None:
                tail = (tail + [line])[-40:]
            if line.startswith("Run files: "):
                run_dir = line.removeprefix("Run files: ").strip()
            if line.startswith("all: "):
                say(f"{tag}: {line.strip()}")
        code = process.wait()
        results[tag] = {"set": practice_set, "run_dir": run_dir, "exit": code, "tail": "".join(tail)[-3000:]}
        say(f"{tag}: finished with exit {code}, run files {run_dir}")
    except Exception as error:
        results[tag] = {"set": practice_set, "run_dir": None, "exit": -1, "tail": "".join(tail)[-3000:] + repr(error)}
        say(f"{tag}: failed {error!r}")
    finally:
        sandbox.terminate(wait=scope is not None)


def run_all(sandbox_app, run_id, server, jobs, scope=None):
    results = {}
    threads = [
        threading.Thread(target=run_harness, args=(sandbox_app, run_id, server, tag, name, results, scope))
        for tag, name in jobs
    ]
    for thread in threads:
        thread.start()
        time.sleep(5)
    for thread in threads:
        thread.join()
    return results


def stop_sandboxes(sandbox_app, run_id):
    stopped = 0
    for sandbox in modal.Sandbox.list(app_id=sandbox_app.app_id, tags={"run_id": run_id}):
        sandbox.terminate()
        stopped += 1
    return stopped


def read_grades(run_dir):
    practice.reload()
    path = Path(run_dir) / "grades.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]


def score(grades):
    return {
        "correct": sum(bool(grade["correct"]) for grade in grades),
        "precise": sum(bool(grade["correct"] and grade["precise"]) for grade in grades),
        "total": len(grades),
        "blank": sum(grade.get("submitted") in (None, "") for grade in grades),
    }


@app.function(
    image=orchestrator_image,
    volumes={"/practice": practice, "/artifacts": modal_job.artifacts},
    timeout=4200,
    cpu=2,
    memory=8192,
    retries=0,
)
def run_investigation(run_id: str, scope: str, suite: str, samples: int, checkpoint: str):
    investigation.validate_request(run_id, scope, suite, samples, checkpoint)
    train = suite == investigation.TRAIN
    lifetime = 3600 if train else 1800
    sandbox_app = modal.App.lookup(SANDBOX_APP, environment_name=ENVIRONMENT, create_if_missing=True)
    modal_job.artifacts.reload()
    dest = modal_job.mount / run_id
    path = dest / "rft_summary.json"
    call_id = modal.current_function_call_id()
    summary = {
        "run_id": run_id,
        "call_id": call_id,
        "scope": scope,
        "suite": suite,
        "samples": samples,
        "temperature": 0.7 if train else 0.0,
        "lifetime_seconds": lifetime,
        "harness": modal_eval.CISCO,
        "server": modal_eval.SERVER,
        "stage": "validating",
    }
    try:
        dest.mkdir(exist_ok=False)
    except FileExistsError:
        if path.is_file() and json.loads(path.read_text()).get("call_id") == call_id:
            stop_sandboxes(sandbox_app, run_id)
        raise
    modal_job.save(path, summary)
    try:
        practice.reload()
        questions, digest = investigation.verified_inputs(Path("/practice") / scope, scope, suite)
        jobs = [(f"s{index}-{suite}", suite) for index in range(samples)]
        summary.update(stage="sampling" if train else "evaluating", archive_sha256=digest, questions=len(questions))
        modal_job.save(path, summary)
        server = Server(
            sandbox_app,
            run_id,
            checkpoint or None,
            [tag for tag, _ in jobs],
            summary["temperature"] if train else None,
            lifetime=lifetime,
            capture=train,
        )
        try:
            summary.update(checkpoint=server.label, sandbox=server.sandbox.object_id)
            modal_job.save(path, summary)
            results = run_all(sandbox_app, run_id, server, jobs, scope=scope)
            sampling = {}
            summary["sampling"] = sampling
            for tag, _ in jobs:
                result = results.get(tag, {"exit": -1, "run_dir": None})
                record = {"set": suite, "exit": result["exit"], "run_dir": result["run_dir"]}
                sampling[tag] = record
                if record["run_dir"]:
                    record["volume_path"] = str(investigation.result_path(scope, suite, record["run_dir"]))
            if any(record["exit"] or not record["run_dir"] for record in sampling.values()):
                raise RuntimeError("One or more practice runs failed")
            if len({record["run_dir"] for record in sampling.values()}) != samples:
                raise RuntimeError("Duplicate practice result directory")
            if train:
                entries = server.capture()
                if {entry["tag"] for entry in entries} != sampling.keys():
                    raise ValueError("Missing or unexpected capture tags")
                with (dest / "capture.jsonl").open("x") as stream:
                    for entry in entries:
                        stream.write(json.dumps(entry) + "\n")
                summary["captured_requests"] = len(entries)
        finally:
            server.stop()
        for tag, record in sampling.items():
            grades = read_grades("/practice" + record["volume_path"])
            investigation.verify_grades(grades, questions)
            record.update(score(grades))
            if train:
                record["grades"] = f"{tag}.jsonl"
                with (dest / record["grades"]).open("x") as stream:
                    for grade in grades:
                        stream.write(json.dumps(grade) + "\n")
        summary["stage"] = "complete"
        modal_job.save(path, summary)
        return summary
    except BaseException as error:
        summary.update(failed_at=summary["stage"], stage="failed", error=type(error).__name__)
        modal_job.save(path, summary)
        raise
    finally:
        stop_sandboxes(sandbox_app, run_id)


@app.local_entrypoint()
def investigate(run_id: str, scope: str, suite: str, samples: int, checkpoint: str = ""):
    if (
        modal.Workspace.from_context().hydrate().name != "era-compute"
        or os.environ.get("MODAL_ENVIRONMENT") != ENVIRONMENT
    ):
        raise RuntimeError("Run in era-compute / halo-competition")
    investigation.validate_request(run_id, scope, suite, samples, checkpoint)
    say(json.dumps(run_investigation.remote(run_id, scope, suite, samples, checkpoint)))


def subset(name, run_id, max_cases):
    if not max_cases:
        return name
    target = f"{run_id}--{name}"
    source = Path("/practice") / name / "defense"
    for family in sorted(source.iterdir()):
        for case in sorted(family.iterdir())[:max_cases]:
            shutil.copytree(case, Path("/practice") / target / "defense" / family.name / case.name, dirs_exist_ok=True)
    practice.commit()
    return target


@app.function(
    image=selection_image,
    volumes={**modal_job.volumes, "/practice": practice},
    timeout=1200,
    cpu=4,
    memory=16384,
    retries=0,
)
def select_rows(source_id: str, run_id: str, recipe: str, per_question: int, hybrid: bool):
    for name in (source_id, run_id):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", name):
            raise ValueError(f"Invalid run ID {name}")
    modal_job.artifacts.reload()
    practice.reload()
    source = modal_job.mount / source_id
    dest = modal_job.mount / run_id
    if source != dest:
        dest.mkdir(exist_ok=False)
    config = dest / "selection.yaml"
    with config.open("x") as stream:
        stream.write(recipe)
    command = [
        "python",
        "/opt/pilot/rebuild.py",
        str(source),
        str(dest),
        str(config),
        "--per-question",
        str(per_question),
    ]
    if hybrid:
        command += ["--teacher", "/practice/run1/train.jsonl"]
    subprocess.run(command, check=True, cwd="/workspace")
    modal_job.artifacts.commit()
    report = json.loads((dest / "selection.json").read_text())
    del report["selected"]
    return report


@app.local_entrypoint()
def rebuild(
    source_id: str,
    run_id: str,
    recipe: str = str(HERE.parent / "windows_hunt" / "train-complete.yaml"),
):
    if (
        modal.Workspace.from_context().hydrate().name != "era-compute"
        or os.environ.get("MODAL_ENVIRONMENT") != ENVIRONMENT
    ):
        raise RuntimeError("Run in era-compute / halo-competition")
    if run_id == source_id:
        raise ValueError("Rebuild into a fresh run directory")
    report = select_rows.remote(source_id, run_id, Path(recipe).read_text(), 1, True)
    say(json.dumps(report))


@app.function(
    image=orchestrator_image,
    volumes={"/practice": practice, "/artifacts": modal_job.artifacts},
    timeout=86400,
    cpu=2,
    memory=8192,
    retries=0,
)
def pipeline(
    run_id: str, recipe: str, samples: int, temperature: float, per_question: int, max_cases: int, stop_after: str
):
    sandbox_app = modal.App.lookup(SANDBOX_APP, environment_name=ENVIRONMENT, create_if_missing=True)
    dest = Path("/artifacts") / run_id
    owner = dest / "owner_call_id"
    call_id = modal.current_function_call_id()
    restarted = False
    try:
        dest.mkdir(exist_ok=False)
    except FileExistsError:
        modal_job.artifacts.reload()
        if not owner.is_file() or owner.read_text() != call_id:
            raise
        restarted = True
    owner.write_text(call_id)
    modal_job.artifacts.commit()
    try:
        if restarted:
            raise RuntimeError("Restarted after a preemption. Launch again under a new run id.")
        return run_pipeline(sandbox_app, run_id, recipe, samples, temperature, per_question, max_cases, stop_after)
    except Exception as error:
        modal_job.artifacts.reload()
        path = Path("/artifacts") / run_id / "rft_summary.json"
        summary = json.loads(path.read_text()) if path.is_file() else {"run_id": run_id}
        summary |= {"failed_at": summary.get("stage"), "stage": "failed", "error": repr(error)[-2000:]}
        path.write_text(json.dumps(summary, indent=2) + "\n")
        modal_job.artifacts.commit()
        raise
    finally:
        say(f"stopped {stop_sandboxes(sandbox_app, run_id)} leftover sandboxes")


def run_pipeline(sandbox_app, run_id, recipe, samples, temperature, per_question, max_cases, stop_after):
    dest = Path("/artifacts") / run_id
    summary = {"run_id": run_id, "samples": samples, "temperature": temperature, "per_question": per_question}

    def save():
        (dest / "rft_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
        modal_job.artifacts.commit()

    sets = [subset(name, run_id, max_cases) for name in TRAIN_SETS]
    jobs = [(f"s{index}-{name.split('--')[-1]}", name) for index in range(samples) for name in sets]
    summary["stage"] = "sampling"
    save()
    server = Server(sandbox_app, run_id, None, [tag for tag, _ in jobs], temperature)
    try:
        results = run_all(sandbox_app, run_id, server, jobs)
        entries = server.capture()
    finally:
        server.stop()
    summary["sampling"] = {
        tag: {key: value for key, value in result.items() if key != "tail"} for tag, result in results.items()
    }
    summary["captured_requests"] = len(entries)
    with (dest / "capture.jsonl").open("w") as stream:
        for entry in entries:
            stream.write(json.dumps(entry) + "\n")
    save()
    failed = {tag: result["tail"] for tag, result in results.items() if result["exit"] != 0 or not result["run_dir"]}
    if failed:
        summary["sampling_failures"] = failed
    for tag, result in results.items():
        if not result["exit"] and result["run_dir"]:
            summary["sampling"][tag] |= score(read_grades(result["run_dir"]))
    summary["stage"] = "selecting"
    save()
    del entries
    stats = select_rows.remote(run_id, run_id, recipe, per_question, False)
    modal_job.artifacts.reload()
    summary["rows"] = stats
    summary["stage"] = "rows"
    save()
    say(f"rows: {json.dumps(stats)}")
    if stop_after == "rows":
        return summary
    data = (dest / "rft_train.jsonl").read_bytes()
    train_id = f"{run_id}-sft"
    summary["train_id"] = train_id
    summary["stage"] = "training"
    save()
    modal_job.prepare.remote(train_id, data, recipe)
    modal_job.train.remote(train_id)
    modal_job.merge.remote(train_id)
    modal_job.artifacts.reload()
    trained = json.loads((Path("/artifacts") / train_id / "trained.json").read_text())
    ready = json.loads((Path("/artifacts") / train_id / "ready.json").read_text())
    summary["training"] = {
        "steps": trained["steps"],
        "first_loss": trained["losses"][0],
        "last_loss": trained["losses"][-1],
    }
    summary["checkpoint"] = ready["checkpoint"]
    summary["stage"] = "evaluating"
    save()
    say(f"merged checkpoint {ready['checkpoint']}")
    if stop_after == "train":
        return summary

    dev_jobs = [(f"dev-{name}", name) for name in modal_eval.DEV_SIZES]
    server = Server(sandbox_app, run_id, ready["checkpoint"], [tag for tag, _ in dev_jobs], None)
    try:
        dev = run_all(sandbox_app, run_id, server, dev_jobs)
    finally:
        server.stop()
    summary["dev"] = {}
    for tag, result in dev.items():
        summary["dev"][tag] = {"run_dir": result["run_dir"], "exit": result["exit"]}
        if result["run_dir"]:
            summary["dev"][tag] |= score(read_grades(result["run_dir"]))
    save()
    for tag, name in dev_jobs:
        result = summary["dev"].get(tag)
        if not result or result["exit"] or result.get("total") != modal_eval.DEV_SIZES[name]:
            raise RuntimeError(f"Incomplete development evaluation for {name}: {result}")
    summary["stage"] = "complete"
    save()
    say(f"dev: {json.dumps(summary['dev'])}")
    return summary


@app.local_entrypoint()
def main(
    run_id: str,
    recipe: str = str(HERE.parent / "windows_hunt" / "train-rft.yaml"),
    samples: int = 3,
    temperature: float = 0.7,
    per_question: int = 1,
    max_cases: int = 0,
    stop_after: str = "",
):
    if (
        modal.Workspace.from_context().hydrate().name != "era-compute"
        or os.environ.get("MODAL_ENVIRONMENT") != ENVIRONMENT
    ):
        raise RuntimeError("Run in era-compute / halo-competition")
    call = pipeline.spawn(run_id, Path(recipe).read_text(), samples, temperature, per_question, max_cases, stop_after)
    sys.stdout.write(f"Spawned {call.object_id}. Progress: {run_id}/rft_summary.json\n")


@app.local_entrypoint()
def stop(run_id: str):
    if os.environ.get("MODAL_ENVIRONMENT") != ENVIRONMENT:
        raise RuntimeError("Run in era-compute / halo-competition")
    sandbox_app = modal.App.lookup(SANDBOX_APP, environment_name=ENVIRONMENT)
    sys.stdout.write(f"Stopped {stop_sandboxes(sandbox_app, run_id)} sandboxes of {run_id}\n")
