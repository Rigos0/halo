"""Extract intact, precisely graded student attempts for evidence review."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from functools import partial
from pathlib import Path

import investigation
import legacy
import replay_server
import rows
import yaml

SITES = frozenset({"northstar", "alderbrook", "cedar"})


def scoped(site, step, function, observation):
    if site not in SITES:
        return False
    if function["name"] == "bash_exec":
        return legacy.empty_listing(step, function, observation)
    args = json.loads(function["arguments"])
    if function["name"] == "splunk_search" and set(args) <= {"keywords", "max_results"}:
        search = args.get("keywords", "")
        if "|" in search or "[" in search:
            return False
    elif function["name"] == "splunk_query" and set(args) == {"query"}:
        search = args["query"]
    else:
        return False
    if not search.strip() or chr(96) in search:
        return False
    if re.search(r"(?i)\|\s*(?:inputlookup|outputlookup|rest|collect|loadjob|savedsearch|delete)\b", search):
        return False
    selector = rf'\bindex=(?:"{site}"|{site})(?=[\s|)\]]|$)'
    if re.search(r"(?i)\bindex\b", re.sub(selector, "", search, flags=re.IGNORECASE)):
        return False
    return not re.search(rf"\[(?!\s*search\s+{selector})", search, re.IGNORECASE)


def action(row, position=0):
    call = row["messages"][-1]["tool_calls"][position]["function"]
    return call["name"], json.loads(call["arguments"])


def diagnostics(attempt):
    actions, outputs, eligible, misses = set(), set(), [], []
    for step, row in enumerate(attempt[:-1]):
        count = len(row["messages"][-1]["tool_calls"])
        following = attempt[step + 1]["messages"]
        for position, event in enumerate(following[-count - 1 : -1]):
            name, args = action(row, position)
            feedback = event["content"]
            key = name, json.dumps(args, sort_keys=True, separators=(",", ":"))
            if name == "bash_exec":
                continue
            found = re.match(r"Found [1-9]\d* results?:", feedback) and re.search(r"--- Result \d+ ---", feedback)
            if not found and step not in misses:
                misses.append(step)
            if found and key not in actions and feedback not in outputs and step not in eligible:
                eligible.append(step)
            actions.add(key)
            outputs.add(feedback)
    return eligible, misses


def extract(source, practice, manifest):
    summary = json.loads((source / "rft_summary.json").read_text())
    config = yaml.safe_load(legacy.RECIPE.read_text())
    pinned = f"{config['model_name_or_path']}@{config['model_revision']}"
    expected = json.loads(manifest.read_text())
    suite = investigation.TRAIN
    investigation.validate_request(summary["run_id"], summary["scope"], summary["suite"], summary["samples"], "")
    tags = {f"s{i}-{suite}" for i in range(summary["samples"])}
    if (
        summary["suite"] != suite
        or summary["stage"] != "complete"
        or summary["checkpoint"] != pinned
        or summary["temperature"] != 0.7
        or summary["sampling"].keys() != tags
        or expected["split"] != "train"
        or expected["archive_sha256"] != summary["archive_sha256"]
        or expected["scope"] != summary["scope"]
        or set(expected["verified_counts"]) != SITES
    ):
        raise ValueError("Expected complete samples from the pinned base and verified training snapshot")
    scenarios, questions = training_cases(practice, summary["questions"], expected["reference_checks"])
    grades = legacy.training_grades(source, tags, questions, suite)
    with (source / "capture.jsonl").open() as stream:
        groups = rows.conversations((json.loads(line) for line in stream), scenarios)
    if sum(map(len, groups.values())) != summary["captured_requests"] or any(
        tag not in tags or (case, qid) not in questions for tag, case, qid in groups
    ):
        raise ValueError("Capture count or scope differs from training manifest")
    return eligible_attempts(
        groups,
        questions,
        grades,
        lambda entries, row: entries[row["step"]]["usage"]["total_tokens"],
        config["max_length"],
    )


def training_cases(practice, count, checks):
    suite = investigation.TRAIN
    scenarios, questions = {}, {}
    for case, folder, cfg in replay_server.iter_cases(practice / suite):
        if case != f"defense/splunk-practice/{folder.name}" or cfg["datasets"][0]["splunk_index"] != folder.name:
            raise ValueError("Unexpected investigation or index")
        scenarios[cfg["scenario"].strip()] = case
        questions.update({(case, q["id"]): q for q in cfg["questions"]})
    if (
        {Path(case).name for case in scenarios.values()} != SITES
        or len(questions) != count
        or len(questions) != checks
    ):
        raise ValueError("Incomplete training casebook")
    return scenarios, questions


def eligible_attempts(groups, questions, grades, token_count, max_length, *, parallel=False):
    candidates, dropped = [], Counter()
    for (tag, case, qid), grade in sorted(grades.items()):
        entries = groups[tag, case, qid]
        task = questions[case, qid]
        if (
            not entries
            or grade["kind"] != task["kind"]
            or task["question"] not in replay_server.text_of(entries[0]["messages"][1])
            or grade["submitted"].strip().casefold()
            not in {str(answer).strip().casefold() for answer in task.get("accept", [task["answer"]])}
        ):
            raise ValueError(f"Question or grade mismatch for {qid}")
        attempt, reason = rows.attempt_rows(
            entries,
            grade,
            partial(token_count, entries),
            max_length,
            partial(scoped, Path(case).name),
            parallel=parallel,
        )
        if reason:
            dropped[reason] += 1
            continue
        eligible, misses = diagnostics(attempt)
        if not eligible:
            dropped["no productive search"] += 1
            continue
        candidates.append(
            {
                "case": case,
                "question": qid,
                "kind": grade["kind"],
                "tag": tag,
                "eligible": eligible,
                "misses": misses,
                "rows": attempt,
                "capture_sha256": hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest(),
            }
        )
    return candidates, {
        "passing": len(grades),
        "dropped": dict(dropped),
        "eligible": len(candidates),
        "questions": len({r["question"] for r in candidates}),
        "by_kind": dict(Counter(r["kind"] for r in candidates)),
    }


def reviewed(candidates, path):
    catalog = {(r["tag"], r["question"]): r for r in candidates}
    selected = []
    for line in path.read_text().splitlines():
        item = json.loads(line)
        key = item["tag"], item["question"]
        record = catalog.pop(key, None)
        if not record or record["capture_sha256"] != item["capture_sha256"]:
            raise ValueError(f"Unknown, duplicate or changed review {key}")
        steps = item["steps"]
        last = len(record["rows"]) - 1
        if (
            not steps
            or not item["why"].strip()
            or steps != sorted(set(steps))
            or steps[-1] != last
            or not set(steps[:-1]) <= set(record["eligible"])
            or not item["decisive"]
            or not set(item["decisive"]) <= set(steps[:-1])
            or not set(item["recovery"]) <= set(steps[:-1])
            or any(i - 1 not in record["misses"] for i in item["recovery"])
        ):
            raise ValueError(f"Invalid evidence review {key}")
        selected.append(record | {k: item[k] for k in ("steps", "decisive", "recovery", "why")})
    if not selected:
        raise ValueError("No reviewed training attempts")
    return selected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "practice", "manifest", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    attempts, report = extract(args.source, args.practice, args.manifest)
    with args.output.open("x") as stream:
        for record in attempts:
            stream.write(json.dumps(record) + "\n")
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
