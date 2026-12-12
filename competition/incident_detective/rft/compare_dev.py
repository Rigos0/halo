"""Pair complete practice runs by case and question and report regressions alongside gains."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import yaml

RECIPE = Path(__file__).resolve().parents[1] / "windows_hunt/train-complete.yaml"


def load_grades(folder):
    grades = {}
    for line in (folder / "grades.jsonl").read_text().splitlines():
        if line.startswith("{"):
            row = json.loads(line)
            key = row["case"], row["question"]
            if key in grades or row.get("excluded"):
                raise ValueError(f"Duplicated or excluded question {key}")
            if not isinstance(row["correct"], bool) or not isinstance(row["precise"], bool):
                raise ValueError(f"Unresolved grade for {key}")
            grades[key] = row
    if not grades:
        raise ValueError(f"No grades in {folder}")
    answers = {}
    for line in (folder / "results.jsonl").read_text().splitlines():
        result = json.loads(line)
        if result["outcome"] in ("env_error", "agent_error"):
            raise ValueError(f"Failed evaluation of {result['challenge_id']}")
        for question, item in result["graded_per_item"].items():
            key = result["challenge_id"], question
            if key in answers:
                raise ValueError(f"Duplicate result for {key}")
            answers[key] = item["submitted"] or ""
    if answers != {key: row["submitted"] or "" for key, row in grades.items()}:
        raise ValueError(f"Grades and recorded answers differ in {folder}")
    return grades


def trace_metrics(folder, grades):
    counts = Counter(loop_detected=0)
    prompts = {}
    cases = set()
    loops = set()
    forced = set()
    for path in sorted((folder / "trajectories/jsonl").rglob("*.jsonl")):
        events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        if not events or events[0]["kind"] != "task_start" or events[-1]["kind"] != "task_end":
            raise ValueError(f"Incomplete trace {path}")
        case = events[0]["challenge_id"]
        if case in cases:
            raise ValueError(f"Duplicate trace for {case}")
        cases.add(case)
        for event in events:
            if event["kind"] == "system_prompt":
                key = case, event["question_id"]
                if key in prompts:
                    raise ValueError(f"Duplicate system prompt for {key}")
                prompts[key] = event["content"]
            elif event["kind"] == "forced_final_turn_offered":
                forced.add((case, event["question_id"]))
            elif event["kind"] == "error":
                counts[event["error_kind"]] += 1
                if event["error_kind"] == "loop_detected":
                    loops.add((case, event["question_id"]))
            elif event["kind"] == "tool_call" and event["tool"] in {"splunk_search", "splunk_query"}:
                counts["splunk_calls"] += 1
                reply = event["observation"].lstrip().lower()
                if reply.startswith("[error]"):
                    counts["splunk_errors"] += 1
                    counts["splunk_timeouts"] += int("timed out" in reply or "timeout" in reply)
    if prompts.keys() != grades.keys() or not (loops | forced) <= prompts.keys():
        raise ValueError(f"Trace coverage differs from grades in {folder}")
    counts["questions_with_loop"] = len(loops)
    counts["blank_with_loop"] = sum(blank(grades[key]) for key in loops)
    counts["forced_final_offers"] = len(forced)
    counts["correct_after_offer"] = sum(grades[key]["correct"] for key in forced)
    return dict(counts), prompts


def protocol(folder):
    lines = (folder / "protocol.txt").read_text().splitlines()
    (checkpoint,) = [line.removeprefix("Checkpoint ") for line in lines if line.startswith("Checkpoint ")]
    request = json.loads((folder / "run_request.json").read_text())
    for name in ("main_phase_list", "splunk_phase_list"):
        request[name] = Path(request[name]).name
    return checkpoint, [line for line in lines if not line.startswith("Checkpoint ")], request


def blank(row):
    return not (row["submitted"] or "").strip()


def totals(grades):
    return {
        "correct": sum(row["correct"] for row in grades.values()),
        "precise": sum(row["correct"] and row["precise"] for row in grades.values()),
        "blank": sum(blank(row) for row in grades.values()),
        "correct_by_kind": dict(Counter(row["kind"] for row in grades.values() if row["correct"])),
    }


def compare(base, candidate, size, suite):
    baseline, *before = protocol(base)
    checkpoint, *after = protocol(candidate)
    if before != after:
        raise ValueError("Evaluation protocols differ")
    if f"Dataset practice/{suite}" not in before[0] or "Provider Modal H100" not in before[0]:
        raise ValueError(f"Expected {suite} on Modal H100")
    left, right = load_grades(base), load_grades(candidate)
    if len(left) != size or left.keys() != right.keys() or any(left[k]["kind"] != right[k]["kind"] for k in left):
        raise ValueError("Incomplete or different questions")
    base_trace, base_prompts = trace_metrics(base, left)
    candidate_trace, candidate_prompts = trace_metrics(candidate, right)
    if base_prompts != candidate_prompts:
        raise ValueError("System prompts differ")
    return {
        "base": {"run": base.name, "checkpoint": baseline, **totals(left), "trace": base_trace},
        "candidate": {
            "run": candidate.name,
            "checkpoint": checkpoint,
            **totals(right),
            "trace": candidate_trace,
        },
        "gained": sum(right[k]["correct"] and not left[k]["correct"] for k in left),
        "lost": sum(left[k]["correct"] and not right[k]["correct"] for k in left),
        "blank_to_correct": sum(right[k]["correct"] and blank(left[k]) for k in left),
        "correct_to_blank": sum(left[k]["correct"] and blank(right[k]) for k in left),
        "questions": size,
    }


def paired_eval(win_base, win_candidate, splunk_base, splunk_candidate):
    windows = compare(win_base, win_candidate, 48, "run1-win-dev")
    splunk = compare(splunk_base, splunk_candidate, 45, "run1-splunk-dev")
    for arm in ("base", "candidate"):
        if windows[arm]["checkpoint"] != splunk[arm]["checkpoint"]:
            raise ValueError(f"Mismatched {arm} checkpoint")
    config = yaml.safe_load(RECIPE.read_text())
    expected = f"{config['model_name_or_path']} {config['model_revision']}"
    if windows["base"]["checkpoint"] != expected or windows["candidate"]["checkpoint"] == expected:
        raise ValueError("Expected the pinned base and a different candidate")
    repeat = all(
        suite["candidate"]["correct"] >= floor and suite["candidate"]["correct"] > suite["base"]["correct"]
        for suite, floor in ((windows, 14), (splunk, 19))
    )
    return {"windows": windows, "splunk": splunk, "repeat": repeat}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("win_base", "win_candidate", "splunk_base", "splunk_candidate"):
        parser.add_argument(name, type=Path)
    json.dump(paired_eval(**vars(parser.parse_args())), sys.stdout, indent=2)
    sys.stdout.write("\n")
