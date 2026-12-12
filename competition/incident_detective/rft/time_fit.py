"""Teach the last decision on reviewed Cloud histories and reserve PAWS for diagnosis."""

import argparse
import hashlib
import json
import re
import sys
from copy import deepcopy
from pathlib import Path

import compare_dev
import legacy
import rows
import timing

PARENT = "1ff43234984c9ee86c0c1b638da834e6e70ce1225cae0e3ee702ba076e457aa7"
CLOUD = "defense/splunk-practice/cloud-data-exfil"


def canonical_submission(response):
    updated = deepcopy(response)
    function, note = legacy.replay_action(updated)
    if function["name"] != "submit":
        raise ValueError("Expected a final submission")
    stamp = compare_dev.whole_second(json.loads(function["arguments"])["answer"])
    if stamp is None:
        raise ValueError("Expected an unambiguous UTC instant")
    answer = stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
    function["arguments"] = json.dumps({"answer": answer})
    updated["reasoning_content"] = note.rstrip() + " I will report the time in UTC to whole seconds."
    return updated, answer


def prepare(practice, review, dest, name):
    if not re.fullmatch("decision-legacy-[a-z0-9][a-z0-9-]{0,62}", name):
        raise ValueError("Select an isolated replay name")
    cases, _, _ = timing.training_cases(practice)
    selected = {}
    for qid, (task, events, _) in timing.reviewed(practice, review).items():
        if events[-1]["case"] != Path(CLOUD).name:
            continue
        closing, answer = canonical_submission(events[-1]["response"])
        if answer not in task["accept"]:
            raise ValueError(f"Unverified timestamp for {qid}")
        steps = [e | {"finish_reason": "tool_calls"} for e in events]
        steps[-1]["response"] = closing
        expected = {"case": CLOUD, "question": qid, "kind": task["kind"], "submitted": answer}
        attempt, reason = rows.normalize_attempt(steps, expected)
        if reason:
            raise ValueError(f"{qid} failed the history check: {reason}")
        selected[CLOUD, qid] = {
            "case": CLOUD,
            "question": qid,
            "kind": task["kind"],
            "steps": [len(attempt) - 1],
            "rows": attempt,
        }
    if len(selected) != 11:
        raise ValueError("Expected the eleven reviewed Cloud timestamps")
    legacy.write_replay({CLOUD: cases[CLOUD]}, selected, dest, name)


def build(parent, prepared, replay, dest):
    if timing.sha(parent) != PARENT:
        raise ValueError("Expected the original teacher fit")
    records = legacy.verified_replay(prepared / "legacy_candidates.jsonl", replay)
    if len(records) != 11 or any(r["case"] != CLOUD or r["kind"] != "attack_timing" for r in records):
        raise ValueError("Only Cloud timestamps can enter the fit")
    baseline = parent.read_bytes()
    if not baseline.endswith(b"\n") or len(baseline.splitlines()) != 137:
        raise ValueError("Incomplete teacher rows")
    additions = [r["rows"][-1] | {"source": "cloud_utc"} for r in records]
    dataset = baseline + b"".join((json.dumps(row) + "\n").encode() for row in additions)
    report = {
        "parent_sha256": PARENT,
        "teacher_replay_sha256": timing.REPLAY,
        "review_sha256": timing.REVIEW,
        "replay": replay.name,
        "new_submissions": len(additions),
        "dataset_sha256": hashlib.sha256(dataset).hexdigest(),
    }
    dest.mkdir()
    (dest / "train.jsonl").write_bytes(dataset)
    (dest / "selection.json").write_text(json.dumps(report, indent=2) + "\n")
    sys.stdout.write(json.dumps(report) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    create = commands.add_parser("prepare")
    create.set_defaults(action=prepare)
    for key in ("practice", "review", "dest"):
        create.add_argument(key, type=Path)
    create.add_argument("name")
    verify = commands.add_parser("build")
    verify.set_defaults(action=build)
    for key in ("parent", "prepared", "replay", "dest"):
        verify.add_argument(key, type=Path)
    options = vars(parser.parse_args())
    options.pop("action")(**options)
