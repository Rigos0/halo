"""Rebuild paired datasets from a captured training run inside the Halo image."""

import argparse
import hashlib
import json
import random
import sys
from collections import Counter
from pathlib import Path

import audit
import replay_server
import rows
import yaml

TRAIN_SETS = ("run1-win-train", "run1-splunk-train")
DEV_SETS = ("run1-win-dev", "run1-splunk-dev")
RUN1_SHA256 = "65971c647d0b7c681f7d2447f5ba9efa381a1a942508aeace6cc1ce4faa5b4d3"


def catalog(practice, names):
    scenarios = {}
    questions = set()
    techniques = set()
    for name in names:
        for case, _, config in replay_server.iter_cases(practice / name):
            scenario = config["scenario"].strip()
            if scenario in scenarios:
                raise ValueError(f"Duplicate scenario in {case}")
            scenarios[scenario] = case
            questions.update((case, q["id"]) for q in config["questions"])
            provenance = config.get("provenance", {})
            runs = provenance.get("attack_runs", []) or [provenance.get("attack_run")]
            techniques.update(run.split("-")[0].split(".")[0] for run in runs if run)
    if not questions:
        raise ValueError(f"No cases for {names}")
    return scenarios, questions, techniques


def training_inputs(practice, summary):
    sets, grades = set(), {}
    for tag, run in summary["sampling"].items():
        name = run["set"]
        if Path(name).name != name or name.split("--")[-1] not in TRAIN_SETS:
            raise ValueError(f"Unexpected sampling set {name}")
        sets.add(name)
        if run["exit"] or not run["run_dir"]:
            continue
        folder = Path(run["run_dir"])
        if folder.parent != Path("/practice") / name / "results":
            raise ValueError(f"Unexpected grade directory for {tag}")
        path = practice / name / "results" / folder.name / "grades.jsonl"
        grades[tag] = [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]
        if not grades[tag] or len(grades[tag]) != run["total"]:
            raise ValueError(f"Missing grades for {tag}")
    train, questions, techniques = catalog(practice, sorted(sets))
    dev, held_out, dev_techniques = catalog(practice, DEV_SETS)
    if train.keys() & dev.keys() or questions & held_out or techniques & dev_techniques:
        raise ValueError("Overlapping train and dev scenarios, questions or target techniques")
    for tag, records in grades.items():
        if any((g["case"], g["question"]) not in questions for g in records):
            raise ValueError(f"Non-training question in {tag}")
    return train, grades


def load_teacher(path, scenarios):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != RUN1_SHA256:
        raise ValueError("Expected the audited Run 1 dataset")
    teacher = []
    for line in data.splitlines():
        row = json.loads(line)
        if row["source"] not in {"windows_hunt", "splunk_hunt"}:
            continue
        key = rows.locate(scenarios, row["messages"])
        if not key or (key[0].split("/")[-1], key[1]) != (row["case"], row["question"]):
            raise ValueError("Teacher row outside the training split")
        teacher.append(row)
    if len(teacher) != 808:
        raise ValueError("Incomplete Run 1 teacher data")
    return teacher


def write_dataset(path, dataset):
    records = "".join(json.dumps(row) + "\n" for row in dataset).encode()
    with path.open("xb") as stream:
        stream.write(records)
    return {
        "rows": len(dataset),
        "sources": dict(Counter(row["source"] for row in dataset)),
        "sha256": hashlib.sha256(records).hexdigest(),
    }


def rebuild(source, dest, practice, config, per_question, teacher):
    summary = json.loads((source / "rft_summary.json").read_text())
    scenarios, grades = training_inputs(practice, summary)
    _, _, _, encode = audit.load_rendering(config)

    def token_count(row):
        return len(encode(row)["input_ids"])

    with (source / "capture.jsonl").open() as stream:
        entries = [json.loads(line) for line in stream]
    if len(entries) != summary["captured_requests"]:
        raise ValueError("Incomplete request capture")
    clean, report = rows.build(
        entries, scenarios, grades, token_count, config["max_length"], per_question, config["seed"]
    )
    if not clean:
        raise ValueError(f"No complete attempts: {report['dropped']}")
    report["source"] = summary["run_id"]
    report["graded_samples"] = sorted(grades)
    report["domains"] = dict(Counter(item["case"].split("/")[1] for item in report["selected"]))
    report["clean"] = write_dataset(dest / "rft_train.jsonl", clean)
    if teacher:
        hybrid = clean + load_teacher(teacher, scenarios)
        random.Random(config["seed"]).shuffle(hybrid)
        report["hybrid"] = write_dataset(dest / "hybrid.jsonl", hybrid)
    with (dest / "selection.json").open("x") as stream:
        json.dump(report, stream, indent=2)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument("recipe", type=Path)
    parser.add_argument("--practice", type=Path, default=Path("/practice"))
    parser.add_argument("--per-question", type=int, default=1)
    parser.add_argument("--teacher", type=Path)
    args = parser.parse_args()
    config = yaml.safe_load(args.recipe.read_text())
    report = rebuild(args.source, args.dest, args.practice, config, args.per_question, args.teacher)
    sys.stdout.write(json.dumps({key: value for key, value in report.items() if key != "selected"}) + "\n")


if __name__ == "__main__":
    main()
