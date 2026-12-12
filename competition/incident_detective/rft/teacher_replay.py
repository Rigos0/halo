"""Replay reviewed teacher investigations against their original training indexes."""

import argparse
import hashlib
import json
import shutil
import sys
from collections import Counter, defaultdict
from functools import partial
from pathlib import Path

import compare_dev
import fresh
import hosted
import investigation
import legacy
import rows


def captures(path):
    report = json.loads((path.parent / "training.json").read_text())
    tag = path.stem
    if (
        tag not in {"super", *hosted.GUIDES}
        or report["archive_sha256"] != hosted.TRAIN_SHA256
        or report[tag].get("reminder_sha256") != hosted.GUIDE_HASHES.get(tag)
        or report[tag]["eligible_sha256"] != hashlib.sha256(path.read_bytes()).hexdigest()
    ):
        raise ValueError(f"Unverified teacher file {path}")
    for line in path.read_text().splitlines():
        item = json.loads(line)
        if item["tag"] != hosted.ROUTES[hosted.GUIDE_MODELS.get(tag, tag)].model:
            raise ValueError("Unexpected teacher")
        yield item | {"tag": tag}


def rank(item):
    return -min(len(item["steps"]), 4), len(item["misses"]), len(item["rows"]), item["tag"]


def select(candidates, reviews):
    keys = {(item["tag"], item["question"]) for item in candidates}
    if len(keys) != len(candidates):
        raise ValueError("Duplicate teacher candidate")
    groups = defaultdict(list)
    for record in fresh.reviewed(candidates, reviews):
        groups[record["case"], record["question"]].append(record)
    return {key: min(group, key=rank) for key, group in groups.items()}


def build(practice, files, reviews, dest):
    hosted.check_training_cases(practice)
    _, tasks = fresh.training_cases(practice, 42, 42)
    selected = select([item for path in files for item in captures(path)], reviews)
    if not selected.keys() <= tasks.keys():
        raise ValueError("Unknown teacher question")
    dest.mkdir()
    shutil.copytree(practice / investigation.TRAIN / "defense", dest / "defense")
    with (dest / "selected.jsonl").open("x") as stream:
        for (case, qid), question in sorted(tasks.items()):
            record = selected.get((case, qid))
            plan = {"steps": [], "closing": "No reviewed example.", "answer": "unavailable"}
            if record:
                turns = [r["messages"][-1] for r in record["rows"]]
                if record["kind"] != question["kind"] or any(
                    len(turns[i]["tool_calls"]) != 1 for i in record["steps"]
                ):
                    raise ValueError("Expected reviewed single-action targets")
                plan = {"turns": turns}
                stream.write(json.dumps(record) + "\n")
            folder = dest / "attempts" / Path(case).name / qid
            folder.mkdir(parents=True)
            (folder / "attempt.json").write_text(json.dumps(plan) + "\n")
    return {"selected": len(selected), "skipped": len(tasks) - len(selected)}


def matching_history(before, after):
    if len(before) != len(after):
        return False
    for original, replay in zip(before, after, strict=True):
        if original == replay:
            continue
        if original["role"] != "tool" or original | {"content": replay["content"]} != replay:
            return False
        opening = {call["id"]: call["function"] for call in before[2]["tool_calls"]}
        function = opening.get(original["tool_call_id"])
        if not function or not all(legacy.empty_listing(0, function, m["content"]) for m in (original, replay)):
            return False
    return True


def check_record(item, events, grade):
    if not grade["correct"] or not grade["precise"] or grade["kind"] != item["kind"]:
        return "failed grade"
    if [e["step"] for e in events] != list(range(len(item["rows"]))) or [e["final"] for e in events] != [False] * (
        len(item["rows"]) - 1
    ) + [True]:
        return "incomplete replay"
    attempt, reason = rows.normalize_attempt(
        [event | {"finish_reason": "tool_calls"} for event in events],
        grade,
        partial(fresh.scoped, Path(item["case"]).name),
        parallel=True,
    )
    if reason:
        return reason
    for source, replay in zip(item["rows"], attempt, strict=True):
        if source | {"messages": replay["messages"]} != replay:
            return "changed tool schema or metadata"
        if not matching_history(source["messages"], replay["messages"]):
            return "changed history or evidence"
    return None


def training_row(row):
    history, target = row["messages"][:-1], row["messages"][-1]
    return row | {"messages": [*history, target | {"content": target["content"].rstrip()}]}


def verify(dest, replay, output):
    protocol = (replay / "protocol.txt").read_text().splitlines()
    if f"Dataset practice/{dest.name}" not in protocol or "Model openai/recorded-attempts" not in protocol:
        raise ValueError("Unexpected replay")
    events = defaultdict(list)
    for line in (replay / "replay.jsonl").read_text().splitlines():
        event = json.loads(line)
        events["defense/splunk-practice/" + event["case"], event["question"]].append(event)
    grades = compare_dev.load_grades(replay)
    if len(grades) != 42 or grades.keys() != events.keys():
        raise ValueError("Incomplete practice replay")
    rejected = Counter()
    verified = 0
    with output.open("x") as stream:
        for line in (dest / "selected.jsonl").read_text().splitlines():
            item = json.loads(line)
            key = item["case"], item["question"]
            reason = check_record(item, events[key], grades[key])
            if reason:
                rejected[reason] += 1
                continue
            item["rows"] = [training_row(row) for row in item["rows"]]
            stream.write(json.dumps(item) + "\n")
            verified += 1
    return {"verified": verified, "rejected": dict(rejected)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    prepare = commands.add_parser("prepare")
    prepare.set_defaults(action=build)
    prepare.add_argument("practice", type=Path)
    prepare.add_argument("reviews", type=Path)
    prepare.add_argument("dest", type=Path)
    prepare.add_argument("files", nargs="+", type=Path)
    check = commands.add_parser("verify")
    check.set_defaults(action=verify)
    for name in ("dest", "replay", "output"):
        check.add_argument(name, type=Path)
    options = vars(parser.parse_args())
    result = options.pop("action")(**options)
    sys.stdout.write(json.dumps(result) + "\n")
