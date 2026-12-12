"""Choose evidence-backed decisions under the measured Lightning control budget."""

import argparse
import hashlib
import itertools
import json
import random
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import decision_tokens
import fresh
import legacy
import numpy as np
import rows
import yaml
from scipy.optimize import Bounds, LinearConstraint, milp

CONTROL = "e0a33ad47c388478693bc5b9dc4f93a217c3657eb7049d7e34a3cb9a049f15d6"
RECIPE = "8b5305711367ac009160293d0851d4ebddce626c12f8689844958af5ccde79ce"


@dataclass(frozen=True)
class Choice:
    record: int
    case: str
    question: str
    kind: str
    steps: tuple[int, ...]
    labels: int
    tokens: int
    recoveries: int
    prefix: str | None = None

    @property
    def score(self):
        return (
            6 * (self.kind != "background")
            + 2 * (self.recoveries > 0)
            + 2 * (len(self.steps) >= 3)
            + (self.steps[-2] >= 3)
        )


def options(records, counts, config, budget):
    for number, item in enumerate(records):
        case = Path(item["case"]).name
        if case not in fresh.SITES | rows.SEARCH_DATES.keys():
            raise ValueError(f"Outside the training cases: {case}")
        trial = item["rows"]
        lengths = [counts[decision_tokens.row_id(row)] for row in trial]
        if max(x for x, _ in lengths) > config["max_length"]:
            continue
        last = len(trial) - 1
        mandatory = {*item["decisive"], last}
        if (
            not item["decisive"]
            or not mandatory <= set(item["steps"])
            or fresh.action(trial[-1])[0] != "submit"
            or any(
                row["step"] != i
                or row["case"] != case
                or row["question"] != item["question"]
                or row["kind"] != item["kind"]
                for i, row in enumerate(trial)
            )
        ):
            raise ValueError(f"Inconsistent review for {item['question']}")
        optional = sorted(set(item["steps"]) - mandatory)
        for size in range(min(5 - len(mandatory), len(optional)) + 1):
            for more in itertools.combinations(optional, size):
                steps = tuple(sorted(mandatory.union(more)))
                labels = sum(lengths[i][1] for i in steps)
                if labels > budget * 0.09:
                    continue
                yield Choice(
                    number,
                    case,
                    item["question"],
                    item["kind"],
                    steps,
                    labels,
                    sum(lengths[i][0] for i in steps),
                    len(set(item["recovery"]).intersection(steps[:-1])),
                    item.get("prefix"),
                )


def choose(choices, slots, labels, tokens):
    if not choices:
        raise ValueError("No complete choices within the supervision budget")
    constraints = []

    def bound(values, low, high):
        constraints.append(LinearConstraint(np.array([*values, 0, 0], dtype=float), low, high))

    for case, qid in sorted({(x.case, x.question) for x in choices}):
        bound([x.case == case and x.question == qid for x in choices], 0, 1)
    for site in sorted(fresh.SITES | rows.SEARCH_DATES.keys()):
        bound([x.case == site for x in choices], 2, 14)
    for kind, floor in (("attack_entity", 8), ("attack_count", 8), ("attack_timing", 7)):
        bound([x.kind == kind for x in choices], floor, 16)
    bound([x.kind == "background" for x in choices], 2, 4)
    bound([x.recoveries > 0 for x in choices], 10, 18)
    bound([x.steps[0] == 0 for x in choices], 5, 12)
    bound([x.prefix == "empty_directory" for x in choices], 3, 5)
    bound([x.prefix == "observation" for x in choices], 3, 7)
    bound([len(x.steps) == 2 for x in choices], 0, 10)
    bound([len(x.steps) for x in choices], slots, slots)
    bound([x.case in fresh.SITES for x in choices], 15, 30)
    for position, (values, target) in enumerate(
        (([x.labels for x in choices], labels), ([x.tokens for x in choices], tokens))
    ):
        for sign in (-1, 1):
            slack = [0, 0]
            slack[position] = -1
            constraints.append(LinearConstraint([*(sign * v for v in values), *slack], -np.inf, sign * target))
    objective = [-x.score for x in choices] + [1 / 100, 1 / 20000]
    bounds = Bounds(0, [*([1] * len(choices)), 1643, 0.15 * tokens])
    result = milp(
        objective,
        integrality=[*([1] * len(choices)), 0, 0],
        bounds=bounds,
        constraints=constraints,
        options={"time_limit": 90},
    )
    if not result.success:
        raise ValueError(f"No certified selection under the control constraints: {result.message}")
    selected = result.x.copy()
    selected[:-2] = np.rint(selected[:-2])
    for constraint in [*constraints, bounds]:
        if any(min(delta) < -1e-6 for delta in constraint.residual(selected)):
            raise ValueError("Rounded selection violates constraints")
    return [x for x, keep in zip(choices, selected[:-2], strict=True) if keep]


def summary(dataset, counts):
    lengths = [counts[decision_tokens.row_id(row)] for row in dataset]
    calls = Counter()
    by_source = Counter()
    by_case = Counter()
    questions = {}
    for row, (_, labels) in zip(dataset, lengths, strict=True):
        name, _ = fresh.action(row)
        calls[name] += labels
        by_source[row["source"]] += labels
        by_case[row["case"]] += labels
        questions[row["case"], row["question"]] = row["kind"]
    return {
        "rows": len(dataset),
        "tokens": sum(t for t, _ in lengths),
        "labels": sum(n for _, n in lengths),
        "longest": max(t for t, _ in lengths),
        "questions": len(questions),
        "questions_by_kind": dict(Counter(questions.values())),
        "labels_by_call": dict(calls),
        "labels_by_source": dict(by_source),
        "labels_by_case": dict(by_case),
    }


def replace_splunk(lines, replacements, seed):
    if len(replacements) != sum(json.loads(line)["case"] in rows.SEARCH_DATES for line in lines):
        raise ValueError("Expected one replacement per original Splunk position")
    values = list(replacements)
    random.Random(seed).shuffle(values)
    result = []
    for line in lines:
        if json.loads(line)["case"] in rows.SEARCH_DATES:
            line = (json.dumps(values.pop()) + "\n").encode()
        result.append(line)
    return b"".join(result)


def build(control, counts_path, legacy_path, replay, captures, approved, guided, destination):
    config = yaml.safe_load(legacy.RECIPE.read_text())
    original = control.read_bytes()
    if (
        hashlib.sha256(original).hexdigest() != CONTROL
        or hashlib.sha256(legacy.RECIPE.read_bytes()).hexdigest() != RECIPE
    ):
        raise ValueError("Expected the frozen control and recipe")
    counts = json.loads(counts_path.read_text())
    samples = [json.loads(line) for line in captures.read_text().splitlines()]
    candidates = legacy.verified_replay(legacy_path, replay)
    if approved:
        candidates += fresh.reviewed(samples, approved)
    candidates += [json.loads(line) for line in guided.read_text().splitlines()]
    lines = original.splitlines(keepends=True)
    raw = [json.loads(line) for line in lines]
    base = summary(raw, counts)
    splunk = summary([row for row in raw if row["case"] in rows.SEARCH_DATES], counts)
    if (base["rows"], base["labels"], base["tokens"], splunk["rows"], splunk["labels"]) != (
        137,
        32870,
        1060740,
        92,
        17229,
    ):
        raise ValueError("Token counts differ from the audited control")
    choices = list(options(candidates, counts, config, splunk["labels"]))
    selected = choose(choices, splunk["rows"], splunk["labels"], splunk["tokens"])
    targets = []
    provenance = []
    for option in sorted(selected, key=lambda x: (x.case, x.question)):
        item = candidates[option.record]
        chosen = [item["rows"][i] for i in option.steps]
        targets.extend(chosen)
        provenance.append(
            {
                "case": option.case,
                "question": option.question,
                "kind": option.kind,
                "tag": item["tag"],
                "source": chosen[0]["source"],
                "prefix": item.get("prefix"),
                "steps": option.steps,
                "decisive": item["decisive"],
                "recovery": sorted(set(option.steps[:-1]).intersection(item["recovery"])),
                "full_steps": len(item["rows"]),
                "labels": option.labels,
                "tokens": option.tokens,
                "row_ids": [decision_tokens.row_id(r) for r in chosen],
            }
        )
    output = replace_splunk(lines, targets, config["seed"])
    records = [json.loads(line) for line in output.splitlines()]
    trained = summary(records, counts)
    if (
        len({decision_tokens.row_id(r) for r in records}) != len(records)
        or abs(trained["labels"] / base["labels"] - 1) > 0.05
    ):
        raise ValueError("Duplicate rows or drift from the supervision budget")
    report = {
        "control": base,
        "control_splunk": splunk,
        "candidate": trained,
        "candidate_splunk": summary(targets, counts),
        "control_sha256": CONTROL,
        "recipe_sha256": RECIPE,
        "dataset_sha256": hashlib.sha256(output).hexdigest(),
        "recoveries": sum(bool(item["recovery"]) for item in provenance),
        "selected": provenance,
    }
    destination.mkdir(parents=True)
    (destination / "train.jsonl").write_bytes(output)
    (destination / "selection.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "counts_path", "legacy_path", "replay", "captures", "guided", "destination"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--approved", type=Path)
    report = build(**vars(parser.parse_args()))
    del report["selected"]
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
