"""Recheck reviewed hard training investigations with their original Splunk queries."""

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

import legacy
import rows
import timing

HYBRID = "4c13d94659282a47928010ee7f992a281db2d822e23897d5a494a59b62e9d5a9"
REVIEWS = {
    "cloud": "ad6c89cf70c0e6b858cbf5e08650b5a9339f747aee38862a9b6bc92ff35a0300",
    "paws": "c8cab341c63a88fdc49a31020c82bd219252010ab5120f1a95dd4fdacd479ad8",
}
KINDS = {"attack_count", "attack_entity"}


def reviewed(source, folder):
    if timing.sha(source / "complete-rm-01/hybrid.jsonl") != HYBRID:
        raise ValueError("Unexpected investigation archive")
    results = defaultdict(list)
    for index in range(3):
        path = source / f"s{index}-{legacy.TRAIN_SET}.jsonl"
        seen = set()
        for line in path.read_text().splitlines():
            if not line.startswith("{"):
                continue
            row = json.loads(line)
            if row["kind"] not in KINDS:
                continue
            key = row["case"], row["question"]
            if key in seen or not isinstance(row["correct"], bool):
                raise ValueError("Duplicate or incomplete training grade")
            seen.add(key)
            results[key].append(row["correct"])
        if seen != results.keys():
            raise ValueError("Incomplete grade coverage")
    misses = {qid for (case, qid), scores in results.items() if not any(scores) and len(scores) == 3}
    audits = {}
    for site, sha in REVIEWS.items():
        path = folder / f"{site}-review.jsonl"
        if timing.sha(path) != sha:
            raise ValueError("Review differs from the original hard-case audit")
        for line in path.read_text().splitlines():
            review = json.loads(line)
            qid = review["question"]
            if not qid.startswith(site + "-") or qid in audits:
                raise ValueError("Incorrect site or duplicate review")
            audits[qid] = review
    if len(misses) != 42 or audits.keys() != misses:
        raise ValueError("Review every entity or count missed in all three attempts")
    return {qid: item for qid, item in audits.items() if item["approved"]}


def validate(attempt, review):
    end = len(attempt) - 1
    steps = review["steps"]
    if (
        end < 1
        or not steps
        or steps != sorted(set(steps))
        or steps[-1] != end
        or not review["explanation"].strip()
        or not review["decisive"]
        or not set(review["decisive"]) <= set(steps[:-1]) <= set(range(end))
    ):
        raise ValueError("Require a reviewed retrieval and final submission")
    for pos, row in enumerate(attempt):
        function, _ = legacy.replay_action(row["messages"][-1])
        if pos != row["step"] or row["kind"] not in KINDS:
            raise ValueError("Unexpected training turn")
        if pos == end:
            if function["name"] != "submit" or not json.loads(function["arguments"])["answer"]:
                raise ValueError("Missing submission")
            continue
        output = legacy.verify_history(attempt[pos + 1]["messages"][:-1], row["messages"])
        if function["name"] != "splunk_query" or not rows.in_scope(row["case"], function, output):
            raise ValueError("Expected a query scoped to one training index")
        if pos in steps and not re.match(r"Found [1-9]\d* results?:", output):
            raise ValueError("A failed search cannot be a training target")


def candidates(source, folder):
    reviews = reviewed(source, folder)
    groups = defaultdict(list)
    with (source / "complete-rm-01/hybrid.jsonl").open() as stream:
        for line in stream:
            row = json.loads(line)
            if row["source"] == "splunk_hunt" and row["question"] in reviews:
                groups[row["question"]].append(row)
    if groups.keys() != reviews.keys() or len(groups) != 25:
        raise ValueError("Expected every approved training attempt")
    for qid, attempt in sorted(groups.items()):
        review = reviews[qid]
        attempt.sort(key=lambda r: r["step"])
        validate(attempt, review)
        case = attempt[0]["case"]
        if case not in rows.SEARCH_DATES or not qid.startswith(case.split("-")[0] + "-"):
            raise ValueError("Unknown training case")
        yield {
            "case": f"defense/splunk-practice/{case}",
            "question": qid,
            "kind": attempt[0]["kind"],
            "steps": review["steps"],
            "decisive": review["decisive"],
            "rows": attempt,
        }


def prepare(source, folder, practice, dest, name):
    if not re.fullmatch("decision-legacy-[a-z0-9][a-z0-9-]{0,62}", name):
        raise ValueError("Use an isolated training replay")
    cases, _, _ = timing.training_cases(practice)
    selected = {(r["case"], r["question"]): r for r in candidates(source, folder)}
    legacy.write_replay(cases, selected, dest, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "folder", "practice", "dest"):
        parser.add_argument(key, type=Path)
    parser.add_argument("name")
    prepare(**vars(parser.parse_args()))
