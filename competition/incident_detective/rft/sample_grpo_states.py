import argparse
import concurrent.futures
import json
import os
import secrets
import sys
import urllib.request
from pathlib import Path

import modal

APP = "incident-detective-rg-sample"
ENVIRONMENT = "halo-competition"
CHECKPOINT_VOLUME = "incident-detective-pilot-results"
PRACTICE_VOLUME = "incident-detective-practice"
WEIGHTS_VOLUME = "sec-ace-nemotron-weights"
CISCO = "42492585352c91c528fed11d6b99a0b3e963ed29"
SERVER = "vllm/vllm-openai@sha256:c2f3b1b964e47809b722b5e75b61b1e7b39a50f70388cf2bf2418f16a9f31da2"
DEFAULT_CHECKPOINT = "/artifacts/rg-grpo-mix-lr3e5-02/merged"


def sample_one(api_url, token, state, n, temperature, max_tokens):
    payload = {
        "model": "nemotron-lightning",
        "messages": state["messages"],
        "tools": state["tools"],
        "n": n,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    req = urllib.request.Request(
        f"{api_url}/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            body = json.loads(resp.read().decode())
        choices = []
        for ch in body.get("choices", []):
            msg = ch.get("message") or {}
            choices.append(
                {
                    "finish_reason": ch.get("finish_reason"),
                    "content": msg.get("content") or "",
                    "reasoning_content": msg.get("reasoning_content") or msg.get("reasoning") or "",
                    "tool_calls": msg.get("tool_calls") or [],
                }
            )
        return {"state_id": state["state_id"], "ok": True, "choices": choices, "usage": body.get("usage")}
    except Exception as exc:
        return {"state_id": state["state_id"], "ok": False, "error": str(exc), "choices": []}


def run_sampling(states_path, output_path, checkpoint, n, temperature, max_tokens, concurrency):
    if modal.Workspace.from_context().hydrate().name != "era-compute":
        raise RuntimeError("Select era-compute workspace")
    states = [json.loads(line) for line in states_path.read_text().splitlines() if line.strip()]
    app = modal.App.lookup(APP, environment_name=ENVIRONMENT, create_if_missing=True)
    weights = modal.Volume.from_name(WEIGHTS_VOLUME, environment_name=ENVIRONMENT)
    ckpt_vol = modal.Volume.from_name(CHECKPOINT_VOLUME, environment_name=ENVIRONMENT)
    token = secrets.token_urlsafe(32)
    vllm_cmd = [
        "vllm",
        "serve",
        checkpoint,
        "--served-model-name",
        "nemotron-lightning",
        "--dtype",
        "bfloat16",
        "--max-model-len",
        "49152",
        "--max-num-seqs",
        "32",
        "--enable-prefix-caching",
        "--mamba-ssm-cache-dtype",
        "float16",
        "--reasoning-parser",
        "nemotron_v3",
        "--tool-call-parser",
        "qwen3_coder",
        "--enable-auto-tool-choice",
    ]
    server = modal.Sandbox.create(
        *vllm_cmd,
        app=app,
        gpu="H100!",
        image=modal.Image.from_registry(SERVER).entrypoint([]),
        env={"HF_HOME": "/weights"},
        volumes={"/weights": weights, "/artifacts": ckpt_vol},
        encrypted_ports=[8000],
        secrets=[modal.Secret.from_dict({"VLLM_API_KEY": token})],
        timeout=3600,
        idle_timeout=900,
    )
    sys.stdout.write(f"Sampler H100 {server.object_id}, states={len(states)}, n={n}\n")
    sys.stdout.flush()
    try:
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
            raise RuntimeError("vLLM health check failed")
        api_url = server.tunnels()[8000].url + "/v1"
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            futs = {
                pool.submit(sample_one, api_url, token, st, n, temperature, max_tokens): st["state_id"]
                for st in states
            }
            done = 0
            for fut in concurrent.futures.as_completed(futs):
                rec = fut.result()
                results[rec["state_id"]] = rec
                done += 1
                if done % 10 == 0 or done == len(states):
                    ok_count = sum(1 for r in results.values() if r["ok"])
                    rc_lens = [
                        len(ch["reasoning_content"])
                        for r in results.values()
                        for ch in r["choices"]
                    ]
                    avg_rc = int(sum(rc_lens) / len(rc_lens)) if rc_lens else 0
                    sys.stdout.write(f"Sampled {done}/{len(states)} (ok={ok_count}, avg_rc={avg_rc})\n")
                    sys.stdout.flush()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with output_path.open("w") as out:
            for st in states:
                rec = results[st["state_id"]]
                out.write(json.dumps({**st, "sampled": rec["choices"], "sample_ok": rec["ok"]}) + "\n")
    finally:
        server.terminate(wait=True)


def grade_windows_sql_remote(candidates_path, output_path):
    if modal.Workspace.from_context().hydrate().name != "era-compute":
        raise RuntimeError("Select era-compute workspace")
    app = modal.App.lookup(APP, environment_name=ENVIRONMENT, create_if_missing=True)
    practice = modal.Volume.from_name(PRACTICE_VOLUME, environment_name=ENVIRONMENT, version=2)
    image = (
        modal.Image.from_registry("ubuntu:24.04")
        .env({"DEBIAN_FRONTEND": "noninteractive"})
        .apt_install("ca-certificates", "git", "python3-venv")
        .run_commands(
            f"git init -q /opt/sec-ace && cd /opt/sec-ace && git fetch -q --depth=1 "
            f"https://github.com/cisco-foundation-ai/Sec-ACE.git {CISCO} && git checkout -q FETCH_HEAD",
            "python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir /opt/sec-ace",
        )
        .env({"PATH": "/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
    )
    grader_code = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from infra.scoring.query_match import grade_one\n"
        "rows = [json.loads(l) for l in sys.stdin if l.strip()]\n"
        "out = []\n"
        "for r in rows:\n"
        "    table = Path('/practice/run1-win-train') / r['case'] / r['data_file']\n"
        "    graded = []\n"
        "    for sub in r['submissions']:\n"
        "        try:\n"
        "            val, det = grade_one(r['answer'], sub, str(table), r.get('accept_queries'))\n"
        "            graded.append({'val': val, 'detail': det})\n"
        "        except Exception as exc:\n"
        "            graded.append({'val': 0, 'detail': str(exc)})\n"
        "    out.append({'state_id': r['state_id'], 'graded': graded})\n"
        "sys.stdout.write(json.dumps(out) + '\\n')\n"
    )
    box = modal.Sandbox.create(
        "python",
        "-c",
        grader_code,
        app=app,
        image=image,
        env={"PYTHONPATH": "/opt/sec-ace"},
        volumes={"/practice": practice.with_mount_options(read_only=True)},
        block_network=True,
        cpu=4,
        memory=16384,
        timeout=600,
    )
    try:
        box.stdin.write(candidates_path.read_bytes())
        box.stdin.write_eof()
        box.stdin.drain()
        stdout = box.stdout.read()
        stderr = box.stderr.read()
        box.wait()
        if box.returncode:
            raise RuntimeError(f"SQL grading failed: {stderr[-1500:]}")
        output_path.write_text(stdout)
    finally:
        box.terminate(wait=True)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_s = sub.add_parser("sample")
    p_s.add_argument("--states", type=Path, required=True)
    p_s.add_argument("--output", type=Path, required=True)
    p_s.add_argument("--checkpoint", default=DEFAULT_CHECKPOINT)
    p_s.add_argument("--n", type=int, default=16)
    p_s.add_argument("--temperature", type=float, default=0.9)
    p_s.add_argument("--max-tokens", type=int, default=4096)
    p_s.add_argument("--concurrency", type=int, default=8)

    p_g = sub.add_parser("grade-sql")
    p_g.add_argument("--input", type=Path, required=True)
    p_g.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    if args.cmd == "sample":
        run_sampling(args.states, args.output, args.checkpoint, args.n, args.temperature, args.max_tokens, args.concurrency)
    else:
        grade_windows_sql_remote(args.input, args.output)


if __name__ == "__main__":
    main()
