"""Compare unassisted Lightning on the frozen 42 practice investigations used for training."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import compare_dev
import compare_training
import direct
import hosted
import investigation
import rows
import timing

TAG = "s0-decision-train"


def clean_submission(attempt):
    final = attempt[-1]
    calls = final["response"].get("tool_calls") or []
    return final["finish_reason"] == "tool_calls" and [c["function"]["name"] for c in calls] == ["submit"]


def behavior(grades, attempts):
    counts = Counter()
    clean = {}
    for key, grade in grades.items():
        attempt = attempts[key]
        first = [call["function"]["name"] for call in attempt[0]["response"].get("tool_calls") or []]
        single = clean_submission(attempt)
        clean[key] = grade | {"correct": grade["correct"] and single}
        counts.update(
            requests=len(attempt),
            shell_first=int("bash_exec" in first),
            keyword_first=int("splunk_search" in first),
            query_first=int("splunk_query" in first),
            early_stats=int(compare_training.early_summary(attempt)),
            correct_single_submission=int(single and grade["correct"]),
            correct_without_observation=int(grade["correct"] and len(attempt) == 1),
            capped_last_turn=int(attempt[-1]["finish_reason"] == "length"),
            over_training_limit=sum(item["usage"]["prompt_tokens"] > 16384 for item in attempt),
            shell_calls=sum(
                c["function"]["name"] == "bash_exec" for item in attempt for c in item["response"].get("tool_calls") or []
            ),
        )
    return dict(counts), clean


def load(folder, openings):
    summary = json.loads((folder / "rft_summary.json").read_text())
    if (
        summary["suite"] != investigation.TRAIN
        or summary["scope"] != "decision-training-rm-04"
        or summary["archive_sha256"] != hosted.TRAIN_SHA256
        or summary["stage"] != "complete"
        or not summary["diagnose"]
        or summary["temperature"] != 0
        or summary["samples"] != 1
        or set(summary["sampling"]) != {TAG}
    ):
        raise ValueError("Expected one greedy diagnostic on the frozen training set")
    sampling = summary["sampling"][TAG]
    records = [json.loads(s) for s in (folder / f"{TAG}.jsonl").read_text().splitlines() if s.startswith("{")]
    investigation.verify_grades(records, set(openings))
    grades = {(r["case"], r["question"]): r for r in records}
    scenarios = {row["messages"][1]["content"]: case for (case, _), row in openings.items()}
    with (folder / "capture.jsonl").open() as stream:
        raw = rows.conversations(map(json.loads, stream), scenarios)
    if set(raw) != {(TAG, *key) for key in openings}:
        raise ValueError("Different training questions or sampling tags")
    attempts = {(case, qid): values for (_, case, qid), values in raw.items()}
    for key, row in openings.items():
        first = attempts[key][0]
        if (
            row["messages"][:-1] != first["messages"]
            or json.loads(row["tools_json"]) != first["tools"]
            or grades[key]["kind"] != row["kind"]
        ):
            raise ValueError("Different training prompt, tools or task")
    counts, clean = behavior(grades, attempts)
    totals = compare_dev.totals(grades)
    if (
        sampling["exit"] != 0
        or summary["captured_requests"] != counts["requests"]
        or sampling["total"] != len(openings)
        or any(totals[k] != sampling[k] for k in ("correct", "blank", "precise"))
    ):
        raise ValueError("The diagnostic disagrees with its grades or capture")
    report = {
        "run": folder.name,
        "checkpoint": summary["checkpoint"],
        "questions": len(grades),
        "wrong_nonblank": len(grades) - totals["correct"] - totals["blank"],
        **totals,
        **counts,
    }
    return (summary["server"], summary["harness"]), grades, clean, report


def compare(opening, folders):
    if timing.sha(opening) != direct.DIGESTS["open"]:
        raise ValueError("Unexpected practice guide")
    with opening.open() as stream:
        prompts = {(r["case"], r["question"]): r["rows"][0] for r in map(json.loads, stream)}
    versions, base, _, first = load(folders[0], prompts)
    runs = [first]
    for folder in folders[1:]:
        pair, grades, clean, report = load(folder, prompts)
        if pair != versions:
            raise ValueError("Different harness or inference server")
        report["vs_base"] = compare_dev.paired_changes(base, grades)
        if len(runs) == 1:
            misses = {key for key, record in grades.items() if not record["correct"]}
        report["clean_on_first_fit_misses"] = sum(clean[key]["correct"] for key in misses)
        runs.append(report)
    return {
        "server": versions[0],
        "harness": versions[1],
        "guides": direct.DIGESTS["open"],
        "archive": hosted.TRAIN_SHA256,
        "runs": runs,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("opening", type=Path)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidates", type=Path, nargs="+")
    args = parser.parse_args()
    sys.stdout.write(json.dumps(compare(args.opening, [args.base, *args.candidates]), indent=2) + "\n")
