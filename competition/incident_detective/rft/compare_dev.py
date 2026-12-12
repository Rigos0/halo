"""Pair complete practice runs by case and question and report regressions alongside gains."""

import argparse
import json
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import yaml

RECIPE = Path(__file__).resolve().parents[1] / "windows_hunt/train-complete.yaml"
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z| UTC|[+-]\d{2}:?\d{2})")


def whole_second(value):
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value.strip()):
        return None
    try:
        stamp = datetime.fromisoformat(value.strip().replace(" UTC", "+00:00"))
        return stamp.astimezone(UTC).replace(microsecond=0)
    except (ValueError, OverflowError):
        return None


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
            if key in grades and grades[key]["kind"] == "attack_timing":
                grades[key]["reference_second"] = whole_second(item.get("expected"))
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
            elif event["kind"] == "llm_call":
                counts["llm_calls"] += 1
            elif event["kind"] == "forced_final_turn_offered":
                forced.add((case, event["question_id"]))
            elif event["kind"] == "error":
                counts[event["error_kind"]] += 1
                if event["error_kind"] == "loop_detected":
                    loops.add((case, event["question_id"]))
            elif event["kind"] == "tool_call" and event["tool"] in {"splunk_search", "splunk_query"}:
                counts["splunk_calls"] += 1
                reply = event["observation"].lstrip().lower()
                if reply.startswith(("[error]", f"[{event['tool']} error]")):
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


def timing_diagnostic(grades):
    timing = [row for row in grades.values() if row["kind"] == "attack_timing"]
    comparable = [row for row in timing if row["reference_second"] is not None]
    matches = [row for row in comparable if row["reference_second"] == whole_second(row["submitted"])]
    return {
        "questions": len(timing),
        "timestamp_references": len(comparable),
        "same_second": len(matches),
        "same_second_graded_wrong": sum(not row["correct"] for row in matches),
    }


def changes(left, right):
    return {
        "gained": sum(right[k]["correct"] and not left[k]["correct"] for k in left),
        "lost": sum(left[k]["correct"] and not right[k]["correct"] for k in left),
        "blank_to_correct": sum(right[k]["correct"] and blank(left[k]) for k in left),
        "correct_to_blank": sum(left[k]["correct"] and blank(right[k]) for k in left),
        "questions": len(left),
    }


def paired_changes(left, right):
    kinds = sorted({row["kind"] for row in left.values()})
    groups = {kind: {kind} for kind in kinds}
    if {"attack_entity", "attack_count"}.intersection(kinds):
        groups["entity_count"] = {"attack_entity", "attack_count"}
    breakdown = {}
    for name, members in groups.items():
        subset = {key: row for key, row in left.items() if row["kind"] in members}
        breakdown[name] = changes(subset, right)
    return {**changes(left, right), "by_kind": breakdown}


def compare(base, candidate, size, suite, control=None, *, provider="Modal H100", detailed=False):
    folders = {"base": base, "candidate": candidate}
    if control is not None:
        folders["control"] = control
    report, grades, protocols, questions, prompts = {}, {}, {}, {}, {}
    for arm, folder in folders.items():
        checkpoint, lines, request = protocol(folder)
        protocols[arm] = lines, request
        if not checkpoint.strip() or protocols[arm] != protocols["base"]:
            raise ValueError("Evaluation protocols differ")
        if f"Dataset practice/{suite}" not in lines or f"Provider {provider}" not in lines:
            raise ValueError(f"Expected {suite} on {provider}")
        rows = load_grades(folder)
        grades[arm] = rows
        questions[arm] = {key: (row["kind"], row.get("reference_second")) for key, row in rows.items()}
        if len(rows) != size or questions[arm] != questions["base"]:
            raise ValueError("Incomplete or different questions")
        trace, prompts[arm] = trace_metrics(folder, rows)
        if prompts[arm] != prompts["base"]:
            raise ValueError("System prompts differ")
        report[arm] = {"run": folder.name, "checkpoint": checkpoint, **totals(rows), "trace": trace}
        if detailed and suite != "run1-win-dev":
            report[arm]["timing_diagnostic"] = timing_diagnostic(rows)
    if detailed:
        return {**report, "changes": paired_changes(grades["base"], grades["candidate"])}
    report.update(changes(grades["base"], grades["candidate"]))
    if control is not None:
        for arm in ("base", "control"):
            report[f"vs_{arm}"] = paired_changes(grades[arm], grades["candidate"])
        if suite == "run1-splunk-dev":
            report["timing_diagnostic"] = {arm: timing_diagnostic(rows) for arm, rows in grades.items()}
    return report


def paired_eval(
    win_base,
    win_candidate,
    splunk_base,
    splunk_candidate,
    *,
    control_win=None,
    control_splunk=None,
    transfer_base=None,
    transfer_control=None,
    transfer_candidate=None,
    transfer_size=None,
):
    if (control_win is None) != (control_splunk is None):
        raise ValueError("Provide both control directories")
    transfer = (transfer_base, transfer_control, transfer_candidate, transfer_size)
    if any(value is not None for value in transfer) and (
        control_win is None or None in transfer or transfer_size <= 0
    ):
        raise ValueError("Transfer needs both controls, three transfer runs and a positive transfer size")
    windows = compare(win_base, win_candidate, 48, "run1-win-dev", control_win)
    splunk = compare(splunk_base, splunk_candidate, 45, "run1-splunk-dev", control_splunk)
    suites = {"windows": windows, "splunk": splunk}
    if transfer_size is not None:
        suites["transfer"] = compare(
            transfer_base, transfer_candidate, transfer_size, "decision-transfer", transfer_control
        )
    arms = ("base", "candidate") if control_win is None else ("base", "candidate", "control")
    for arm in arms:
        if len({suite[arm]["checkpoint"] for suite in suites.values()}) != 1:
            raise ValueError(f"Mismatched {arm} checkpoint")
    config = yaml.safe_load(RECIPE.read_text())
    expected = f"{config['model_name_or_path']} {config['model_revision']}"
    if windows["base"]["checkpoint"] != expected or windows["candidate"]["checkpoint"] == expected:
        raise ValueError("Expected the pinned base and a different candidate")
    if len({windows[arm]["checkpoint"] for arm in arms}) != len(arms):
        raise ValueError("Control must be distinct from both base and candidate")
    repeat = all(
        suite["candidate"]["correct"] >= floor and suite["candidate"]["correct"] > suite["base"]["correct"]
        for suite, floor in ((windows, 14), (splunk, 19))
    )
    return {**suites, "repeat": repeat}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("win_base", "win_candidate", "splunk_base", "splunk_candidate"):
        parser.add_argument(name, type=Path)
    for name in ("control-win", "control-splunk", "transfer-base", "transfer-control", "transfer-candidate"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--transfer-size", type=int)
    json.dump(paired_eval(**vars(parser.parse_args())), sys.stdout, indent=2)
    sys.stdout.write("\n")
