"""Match a teacher dataset to the measured Lightning supervision budget."""

import argparse
import hashlib
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

import decision_tokens
import fresh
import legacy
import rows
import select_decisions
import yaml


def partition(records, counts, limit):
    required, optional = [], []
    for item in records:
        attempt = item["rows"]
        last = len(attempt) - 1
        mandatory = {last, *item["decisive"], *item["recovery"]}
        if (
            not item["decisive"]
            or not mandatory <= set(item["steps"])
            or item["steps"] != sorted(set(item["steps"]))
            or fresh.action(attempt[-1])[0] != "submit"
            or any(
                row["step"] != i
                or row["case"] != Path(item["case"]).name
                or row["question"] != item["question"]
                or row["kind"] != item["kind"]
                or counts[decision_tokens.row_id(row)][0] > limit
                for i, row in enumerate(attempt)
            )
        ):
            raise ValueError(f"Invalid demonstration {item['question']}")
        for step in item["steps"]:
            row = attempt[step]
            if len(row["messages"][-1]["tool_calls"]) != 1 or (
                step != last
                and (step not in item["eligible"] or fresh.action(row)[0] not in {"splunk_search", "splunk_query"})
            ):
                raise ValueError("Expected reviewed single-action searches and a submission")
            (required if step in mandatory else optional).append(row)
    return required, optional


def match(required, optional, counts, budget):
    slots = budget["rows"] - len(required)
    if not 0 <= slots <= len(optional):
        raise ValueError("Insufficient room or examples for the reviewed turns")
    needed = [budget["tokens"], budget["labels"]]
    for row in required:
        tokens, labels = counts[decision_tokens.row_id(row)]
        needed[0] -= tokens
        needed[1] -= labels
    costs = [counts[decision_tokens.row_id(row)] for row in optional]

    def distance(indices):
        context = sum(costs[i][0] for i in indices)
        labels = sum(costs[i][1] for i in indices)
        return abs(labels - needed[1]), abs(context - needed[0])

    chosen = min(itertools.combinations(range(len(optional)), slots), key=distance)
    return [*required, *(optional[i] for i in chosen)]


def build(control, counts_path, verified, dest):
    if (
        hashlib.sha256(control.read_bytes()).hexdigest() != select_decisions.CONTROL
        or hashlib.sha256(legacy.RECIPE.read_bytes()).hexdigest() != select_decisions.RECIPE
    ):
        raise ValueError("Changed Lightning control or recipe")
    config = yaml.safe_load(legacy.RECIPE.read_text())
    lines = control.read_bytes().splitlines(keepends=True)
    records = [json.loads(line) for line in verified.read_text().splitlines()]
    counts = json.loads(counts_path.read_text())
    if (
        {Path(item["case"]).name for item in records} != fresh.SITES
        or len(records) < 24
        or len({item["question"] for item in records}) != len(records)
    ):
        raise ValueError("Expected one reviewed attempt per question across all three sites")
    original = [json.loads(line) for line in lines]
    summary = select_decisions.summary
    budget = summary([row for row in original if row["case"] in rows.SEARCH_DATES], counts)
    if (budget["rows"], budget["labels"], summary(original, counts)["tokens"]) != (92, 17229, 1060740):
        raise ValueError("Control costs differ from the original audit")
    required, optional = partition(records, counts, config["max_length"])
    targets = match(required, optional, counts, budget)
    dataset = select_decisions.replace_splunk(lines, targets, config["seed"])
    selected = [json.loads(line) for line in dataset.splitlines()]
    measured = summary(targets, counts)
    if (
        len({decision_tokens.row_id(row) for row in selected}) != 137
        or abs(measured["labels"] / budget["labels"] - 1) > 0.05
    ):
        raise ValueError("Duplicate rows or unmatched label budget")
    report = {
        "dataset_sha256": hashlib.sha256(dataset).hexdigest(),
        "control_sha256": select_decisions.CONTROL,
        "recipe_sha256": select_decisions.RECIPE,
        "verified_sha256": hashlib.sha256(verified.read_bytes()).hexdigest(),
        "control_splunk": budget,
        "teacher_splunk": measured,
        "candidate": summary(selected, counts),
        "required_turns": len(required),
        "reviewed_turns": len(required) + len(optional),
        "recovery_questions": sum(bool(item["recovery"]) for item in records),
        "sources": dict(Counter(item["tag"] for item in records)),
    }
    dest.mkdir()
    (dest / "train.jsonl").write_bytes(dataset)
    (dest / "selection.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "counts_path", "verified", "dest"):
        parser.add_argument(name, type=Path)
    sys.stdout.write(json.dumps(build(**vars(parser.parse_args()))) + "\n")
