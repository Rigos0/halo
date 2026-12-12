"""Run a paired Lightning diagnostic on the final turn of training-only investigations."""

import argparse
import json
import os
import re
import secrets
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import investigation
import modal
import rft_job
import timing


def complete(server, payload):
    request = urllib.request.Request(
        server.url + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Authorization": "Bearer " + server.tokens["probe"], "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=150) as response:
        result = json.load(response)
    (choice,) = result["choices"]
    return choice


def probe(server, task, event, explicit):
    return timing.decision(task, complete(server, timing.request(task, event, explicit)))


def run(practice, review, output, run_id):
    if (
        os.environ.get("MODAL_ENVIRONMENT") != rft_job.ENVIRONMENT
        or modal.Workspace.from_context().hydrate().name != "era-compute"
        or not re.fullmatch(investigation.RUN_NAME, run_id)
    ):
        raise ValueError("Check workspace, review and checkpoint")
    checkpoint = "" if run_id == "base" else f"/artifacts/{run_id}/merged"
    items = timing.reviewed(practice, review)
    if output.exists() or len(items) != 20:
        raise ValueError("Expected 20 reviewed prefixes and a fresh destination")
    app = modal.App.lookup(rft_job.SANDBOX_APP, environment_name=rft_job.ENVIRONMENT, create_if_missing=True)
    tag = "time-" + secrets.token_hex(5)
    server = rft_job.Server(app, tag, checkpoint, ["probe"], 0.0, capture=False, lifetime=900)
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            jobs = {
                (qid, explicit): pool.submit(probe, server, task, events[-1], explicit)
                for qid, (task, events, _) in items.items()
                for explicit in (False, True)
            }
            results = {key: job.result() for key, job in jobs.items()}
    finally:
        server.stop()
    report = {
        "checkpoint": server.label,
        "server": server.image,
        "review_sha256": timing.REVIEW,
        "replay_sha256": timing.REPLAY,
    }
    pairs = {}
    for case in sorted(timing.CASES):
        ids = sorted(q for q, (_, history, _) in items.items() if history[-1]["case"] == case)
        neutral = {q: results[q, False] for q in ids}
        explicit = {q: results[q, True] for q in ids}
        report[case] = timing.paired(neutral, explicit)
        pairs[case] = {"neutral": neutral, "explicit": explicit}
    output.mkdir()
    (output / "pairs.json").write_text(json.dumps(pairs, indent=2) + "\n")
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    sys.stdout.write(json.dumps(report) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("practice", "review", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--run-id", default="base")
    run(**vars(parser.parse_args()))
