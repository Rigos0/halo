"""Compare tool choice, time spent and submission behavior without exporting case text."""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import compare_dev


def episode(events):
    calls = [e for e in events if e["kind"] == "llm_call"]
    tools = [e["tool"] for e in events if e["kind"] == "tool_call"]
    offered = any(e["kind"] == "forced_final_turn_offered" for e in events)
    return {
        "questions": 1,
        "requests": len(calls),
        "shell_calls": tools.count("bash_exec"),
        "at_least_five_shell_calls": tools.count("bash_exec") >= 5,
        "opens_with_shell": tools[:1] == ["bash_exec"],
        "opens_with_query": tools[:1] == ["splunk_query"],
        "query_in_first_three_actions": "splunk_query" in tools[:3],
        "no_query": "splunk_query" not in tools,
        "above_16k": any(e["tokens_in"] > 16384 for e in calls),
        "last_output_at_cap": bool(calls and calls[-1]["tokens_out"] == 4096),
        "forced_offer": offered,
        "forced_submission": any(e["kind"] == "submit_answer" and e["forced_final"] for e in events),
        "repeated_call_stop": any(e["kind"] == "error" and e["error_kind"] == "loop_detected" for e in events),
        "unsupported_limit": sum(
            e["kind"] == "tool_call" and e["tool"] == "splunk_query" and "max_results" in e["args"] for e in events
        ),
    }


def observations(folder):
    grades = compare_dev.load_grades(folder)
    trace, _ = compare_dev.trace_metrics(folder, grades)
    cases = {}
    for path in (folder / "trajectories/jsonl").rglob("*.jsonl"):
        with path.open() as stream:
            case = json.loads(next(stream))["challenge_id"]
            groups = defaultdict(list)
            for line in stream:
                item = json.loads(line)
                if "question_id" in item:
                    groups[item["question_id"]].append(item)
        for qid, events in groups.items():
            cases[case, qid] = episode(events)
    if cases.keys() != grades.keys() or sum(x["requests"] for x in cases.values()) != trace["llm_calls"]:
        raise ValueError("Incomplete episode metadata")
    return grades, cases


def totals(metrics, keys):
    result = Counter()
    for key in keys:
        result.update(metrics[key])
    return dict(result)


def compare(baseline, candidate):
    base, before = observations(baseline)
    trained, after = observations(candidate)
    if base.keys() != trained.keys() or any(base[key]["kind"] != trained[key]["kind"] for key in base):
        raise ValueError("Mismatched practice questions")
    groups = {"all": list(base)}
    for label, direction in (("losses", True), ("gains", False)):
        changed = [key for key in base if base[key]["correct"] == direction and trained[key]["correct"] != direction]
        groups[label] = changed
        groups[label + "_entities"] = [key for key in changed if base[key]["kind"] == "attack_entity"]
    return {
        "base_run": baseline.name,
        "candidate_run": candidate.name,
        "groups": {
            name: {"base": totals(before, keys), "candidate": totals(after, keys)} for name, keys in groups.items()
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    json.dump(compare(**vars(args)), sys.stdout, indent=2)
    sys.stdout.write("\n")
