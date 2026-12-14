import concurrent.futures
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

import httpx
import modal

here = Path(__file__).resolve().parent
repo = Path(os.environ.get("HALO_CHECKOUT", here.parents[1] / "whitecircle_comp"))
sys.path.insert(0, str(repo / "competition/incident_detective"))
import modal_eval as serving

tuned = "/artifacts/rg-grpo-mix-lr3e5-02/merged"
expected = "0838446e0685970b745455bdc41566c4516dda98bd154b5f32af08c93fe59c4d"


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2))
    temp.replace(path)


def request_one(client, item):
    for attempt in range(3):
        try:
            response = client.post("/v1/chat/completions", json=item["request"])
            if response.status_code in {429, 500, 502, 503, 504} and attempt < 2:
                time.sleep(2**attempt)
                continue
            if response.status_code != 200:
                raise RuntimeError(f"{item['id']} HTTP {response.status_code} {response.text[:220]}")
            data = response.json()
            choice = data["choices"][0]
            return dict(
                id=item["id"], choice=choice, usage=data.get("usage"), model=data["model"], attempt=attempt + 1
            )
        except httpx.TransportError:
            if attempt == 2:
                raise
            time.sleep(2**attempt)


def evaluate(label, checkpoint, app, rows, out):
    dst = out / label
    dst.mkdir(exist_ok=True)
    needed = [x for x in rows if not (dst / (x["id"] + ".json")).exists()]
    if not needed:
        return
    model, revision, local, cmd = serving.resolve_vllm_target(checkpoint)
    cmd = cmd + ["--seed", "42"]
    env = serving.ENVIRONMENT
    volumes = {"/weights": modal.Volume.from_name("sec-ace-nemotron-weights", environment_name=env)}
    if local:
        volumes["/artifacts"] = modal.Volume.from_name(serving.CHECKPOINT_VOLUME, environment_name=env)
    token = secrets.token_urlsafe(32)
    started = time.time()
    print(label, "starting", len(needed), flush=True)
    server = modal.Sandbox.create(
        *cmd,
        app=app,
        gpu=serving.EVAL_GPU,
        image=modal.Image.from_registry(serving.SERVER).entrypoint([]),
        env={"HF_HOME": "/weights"},
        volumes=volumes,
        encrypted_ports=[8000],
        secrets=[modal.Secret.from_dict({"VLLM_API_KEY": token})],
        timeout=600,
    )
    info = dict(
        label=label,
        model=model,
        revision=revision,
        command=cmd,
        image=serving.SERVER,
        started=started,
        sandbox=server.object_id,
        dataset=expected,
        gpu=serving.EVAL_GPU,
    )
    log = out / (label + "-" + server.object_id + ".json")
    try:
        save(log, info)
        print(label, "created", server.object_id, flush=True)
        probe = server.exec(
            "curl",
            "-fsS",
            "--retry",
            "115",
            "--retry-all-errors",
            "--retry-delay",
            "3",
            "http://localhost:8000/health",
            timeout=370,
        )
        if probe.wait():
            raise RuntimeError(f"{label} failed health check")
        info["ready"] = time.time()
        print(label, "ready", round(info["ready"] - started, 1), flush=True)
        url = server.tunnels()[8000].url
        with httpx.Client(
            base_url=url, headers={"Authorization": "Bearer " + token}, timeout=120.0, trust_env=False
        ) as client:
            with concurrent.futures.ThreadPoolExecutor(16) as pool:
                results = [pool.submit(request_one, client, x) for x in needed]
                errors = []
                for n, f in enumerate(concurrent.futures.as_completed(results), 1):
                    try:
                        result = f.result()
                        save(dst / (result["id"] + ".json"), result)
                    except Exception as exc:
                        errors.append(str(exc)[:300])
                    if n % 10 == 0 or n == len(needed):
                        print(label, n, "done", len(errors), "errors", round(time.time() - started, 1), flush=True)
                if errors:
                    raise RuntimeError(errors[:3])
        info["finished"] = time.time()
    except Exception:
        if server.poll() is not None:
            print(label, server.stderr.read()[-1050:], flush=True)
        raise
    finally:
        server.terminate(wait=True)
        info["terminated"] = time.time()
        save(log, info)
        print(label, "terminated", round(time.time() - started, 1), flush=True)


if __name__ == "__main__":
    frozen = here / "frozen.jsonl"
    assert hashlib.sha256(frozen.read_bytes()).hexdigest() == expected
    rows = list(map(json.loads, frozen.read_text().splitlines()))
    assert len(rows) == len({r["id"] for r in rows}) == 100
    assert modal.Workspace.from_context().hydrate().name == "era-compute"
    app = modal.App.lookup(serving.APP, environment_name=serving.ENVIRONMENT)
    out = here / "responses"
    out.mkdir(exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        tasks = [
            pool.submit(evaluate, label, model, app, rows, out)
            for label, model in [("base", None), ("cyberdef", tuned)]
        ]
        for task in tasks:
            task.result()
