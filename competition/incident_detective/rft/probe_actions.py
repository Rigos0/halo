"""Compare first, intermediate and closing decisions on frozen training contexts."""

import argparse
import json
import os
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import decisions
import investigation
import modal
import probe_time
import rft_job


def run(hard, teacher, output, run_id):
    if (
        os.environ.get("MODAL_ENVIRONMENT") != rft_job.ENVIRONMENT
        or modal.Workspace.from_context().hydrate().name != "era-compute"
        or not re.fullmatch(investigation.RUN_NAME, run_id)
    ):
        raise ValueError("Check workspace and checkpoint")
    tasks = decisions.inputs(hard, teacher)
    if output.exists():
        raise FileExistsError(output)
    checkpoint = "" if run_id == "base" else f"/artifacts/{run_id}/merged"
    app = modal.App.lookup(rft_job.SANDBOX_APP, environment_name=rft_job.ENVIRONMENT, create_if_missing=True)
    tag = "hand-" + secrets.token_hex(5)
    server = rft_job.Server(app, tag, checkpoint, ["probe"], 0.0, capture=False, lifetime=1100)
    try:
        with ThreadPoolExecutor(max_workers=10) as pool:
            jobs = {
                (group, qid, stage): (pool.submit(probe_time.complete, server, request), answer, index)
                for group, qid, stage, _, answer, index, request in tasks
            }
            results = {
                key: decisions.classify(job.result(), answer, index) for key, (job, answer, index) in jobs.items()
            }
    finally:
        server.stop()
    if len(results) != len(tasks):
        raise ValueError("Incomplete action probe")
    report = {
        "checkpoint": server.label,
        "server": server.image,
        "sha256": decisions.PREFIXES,
        "counts": decisions.summarize(results),
    }
    output.mkdir()
    with (output / "private.jsonl").open("x") as stream:
        for key, decision in results.items():
            stream.write(json.dumps(["/".join(key), decision]) + "\n")
    (output / "summary.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hard", "teacher", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--run-id", default="base")
    run(**vars(parser.parse_args()))
