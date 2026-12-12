"""Replay paired investigations from fictional training streams and verify the evidence on each turn."""

import argparse
import hashlib
import itertools
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

import investigation
import legacy
import rows
import yaml
from splunk_hunt import build_cases, decision_index

SITES = {"bayport", "redwood", "elmhurst", "highplain", "brookfield", "westmere"}
KINDS = {"count": "attack_count", "entity": "attack_entity", "time": "attack_timing"}
STAGES = {
    "stats",
    "eventstats",
    "sort",
    "table",
    "eval",
    "fields",
    "head",
    "rename",
    "where",
    "search",
    "dedup",
    "fillnull",
    "fieldsummary",
    "mvexpand",
    "bin",
    "streamstats",
}


def records(file):
    lines = file.read_text().splitlines()
    if file.name == "grades.jsonl" and lines and re.fullmatch(r"all: \d+/\d+ correct", lines[-1]):
        lines.pop()
    return [json.loads(line) for line in lines]


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validate_query(query, site, kinds):
    bare = re.sub(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', "_", query)
    head, *pipes = bare.split("|")
    if (
        site not in SITES
        or not query.startswith(f"index={site} ")
        or re.search(r"\bindex\b", bare.split(" ", 1)[1], re.I)
        or any(c in query for c in "[]`;\n\r\x00")
        or re.search(r"(?i)\b(?:or|not)\b", head.split("(", 1)[0].split(" ", 1)[1])
        or '"' in bare
        or "'" in bare
        or len(query) > 2500
        or not pipes
        or any(not part.strip() or part.split()[0].lower() not in STAGES for part in pipes)
    ):
        raise ValueError(f"Unscoped or unsupported search for {site}")
    sources = re.findall(r'\bsourcetype\s*=\s*"?([a-z0-9_:]+)"?(?=[\s)]|$)', query.split("|")[0])
    if not sources or not set(sources) <= kinds or len(sources) != len(re.findall(r"\bsourcetype\b", head, re.I)):
        raise ValueError(f"Expected a known source for {site}")


def answer_pattern(answer):
    return re.compile(rf"(?<![\w-])(?<!\w\.){re.escape(answer)}(?![\w-]|\.\w)", re.I)


def pairs_for(tasks, site):
    pairs = defaultdict(list)
    ids, prompts = set(), set()
    for task in tasks:
        q, pair, question = task["id"], task["pair"], " ".join(task["question"].lower().split())
        if (
            q in ids
            or question in prompts
            or not question
            or not re.fullmatch(rf"{site}-\d{{3}}", q)
            or not re.fullmatch(rf"{site}-p\d{{2}}", pair)
            or task["kind"] not in KINDS
            or not task["distinction"].strip()
            or not task["skill"].strip()
            or not isinstance(task["answer"], str)
            or not task["answer"].strip()
        ):
            raise ValueError(f"Bad or repeated training question {q}")
        ids.add(q)
        prompts.add(question)
        pairs[pair].append(task)
    for pair, items in pairs.items():
        if (
            len(items) != 2
            or len({r["answer"].casefold() for r in items}) != 2
            or len({(r["skill"], r["kind"]) for r in items}) != 1
            or len({r["distinction"].strip() for r in items}) != 2
        ):
            raise ValueError(f"Expected two distinct outcomes for {pair}")
        for task in items:
            answer = task["answer"]
            if len(answer) > 160 or answer.strip() != answer:
                raise ValueError(f"Missing scalar for {task['id']}")
            if task["kind"] == "time" and not build_cases.ISO_TIMESTAMP_PATTERN.fullmatch(answer):
                raise ValueError(f"Invalid timestamp for {task['id']}")
            if task["kind"] == "count" and not re.fullmatch("[1-9][0-9]*", answer):
                raise ValueError(f"Invalid count for {task['id']}")
            pattern = answer_pattern(answer)
            if any(pattern.search(t["question"]) for t in items):
                raise ValueError(f"Answer in a question of {pair}")
    if not pairs:
        raise ValueError("Empty casebook")
    return pairs


def check_guide(task, site, kinds):
    steps = task["steps"]
    if not 2 <= len(steps) <= 5 or len({s["query"] for s in steps}) != len(steps) or not task["closing"].strip():
        raise ValueError(f"Invalid steps for {task['id']}")
    for s in steps:
        validate_query(s["query"], site, kinds)
        if (
            not s["note"].strip()
            or not s["expect"]
            or any(
                not values
                or not isinstance(values, dict)
                or not all(isinstance(v, str) and v for v in values.values())
                for values in s["expect"]
            )
        ):
            raise ValueError(f"Missing evidence for {task['id']}")
        if answer_pattern(task["answer"]).search(s["note"] + " " + s["query"]):
            raise ValueError(f"Answer in a target search for {task['id']}")
    matches = steps[-1]["expect"]
    if len(matches) != 1 or list(matches[0].values()) != [task["answer"]]:
        raise ValueError(f"Final step must isolate the answer for {task['id']}")
    field = next(iter(matches[0]))
    if not re.fullmatch(r"[a-zA-Z]\w*", field):
        raise ValueError("Expected a single named output")
    return steps[-1]["query"] + (f" | rename {field} AS answer" if field != "answer" else "") + " | table answer"


def practice(source, target):
    site = source.name
    if site not in SITES or source.is_symlink() or (source / "events").is_symlink():
        raise ValueError("Expected a fictional training site")
    scenario = (source / "scenario.txt").read_text().strip()
    if f"index={site}" not in scenario:
        raise ValueError("Missing site context")
    files = {}
    for file in sorted((source / "events").iterdir()):
        if (
            file.is_symlink()
            or not file.is_file()
            or not re.fullmatch(r"[a-z][a-z0-9_]*__[a-z][a-z0-9_]*\.jsonl", file.name)
        ):
            raise ValueError("Expected one ordinary file per event stream")
        files[site, file.stem.replace("__", ":")] = file
    tasks = records(source / "cases.jsonl")
    pairs_for(tasks, site)
    checks, facts = [], []
    for task in tasks:
        query = check_guide(task, site, {kind for _, kind in files})
        checks.append({"id": task["id"], "index": site, "query": query, "answer": task["answer"]})
        facts.append({k: task[k] for k in ("id", "question", "answer")} | {"kind": KINDS[task["kind"]]})
    spec = build_cases.CaseSpec(site, site.title(), "", site, site, scenario, len(tasks))
    config = build_cases.build_challenge_config(spec, facts, {})
    config["license"] = "MIT"
    target.mkdir()
    folder = target / "defense" / build_cases.SOURCE_DIR_NAME / site
    folder.mkdir(parents=True)
    path = folder / "challenge.yaml"
    path.write_text(yaml.safe_dump(config, sort_keys=False, width=120))
    refs = target / "checks.json"
    refs.write_text(json.dumps(checks))
    verified = decision_index.read_references(refs, {site})
    for task in tasks:
        steps = [
            {"tool": "splunk_query", "arguments": {"query": s["query"]}, "thought": s["note"]} for s in task["steps"]
        ]
        plan = {"steps": steps, "answer": task["answer"], "closing": task["closing"]}
        dest = target / "attempts" / site / task["id"]
        dest.mkdir(parents=True)
        (dest / "attempt.json").write_text(json.dumps(plan) + "\n")
    return files, verified, [path]


def index(source, target):
    if not re.fullmatch(f"decision-replay-{source.name}-[a-z0-9-]+", target.name):
        raise ValueError("Use a new private training replay name")
    files, checks, tasks = practice(source, target)
    scope = target.name.replace("decision-replay-", "decision-training-")
    decision_index.publish(scope, "train", target / "manifest.json", files, checks, tasks)


def displayed_rows(output):
    lines = output.splitlines()
    if not lines or not re.fullmatch(r"Found [1-6] results?:", lines[0]) or "... [" in output:
        return []
    found = []
    for line in lines[1:]:
        if not line:
            continue
        if line == f"--- Result {len(found) + 1} ---":
            found.append({})
            continue
        field = re.fullmatch(r"  ([^:]+): (.+)", line)
        if not field or not found or field[1] in found[-1] or len(field[2]) >= 200:
            return []
        found[-1][field[1]] = field[2]
    if len(found) != int(lines[0].split()[1]) or not all(found):
        return []
    return found


def supports(output, expect, final):
    seen = displayed_rows(output)
    if final:
        return len(seen) == 1 and len(seen[0]) == 1 and seen == expect
    if not expect or not all(expect) or len(expect) > len(seen):
        return False
    return any(
        all(a.items() <= b.items() for a, b in zip(expect, order, strict=True))
        for order in itertools.permutations(seen, len(expect))
    )


def checked_turns(task, events, grade):
    steps = task["steps"]
    if len(events) != len(steps) + 1 or any(
        e["step"] != j or e["final"] != (j == len(steps)) for j, e in enumerate(events)
    ):
        raise ValueError(f"Unexpected turn order for {task['id']}")
    if not grade["correct"] or not grade["precise"] or grade["submitted"] != task["answer"]:
        return [], "grade"
    prompt = events[0]["messages"][1]["content"]
    if (
        grade["kind"] != KINDS[task["kind"]]
        or grade["question"] != task["id"]
        or f"(id={task['id']})\n" not in prompt
        or f"\n\n{task['question']}\n\n**Answer type:**" not in prompt
        or any(e["question"] != task["id"] or e["tools"] != events[0]["tools"] for e in events)
    ):
        raise ValueError("Question or type changed")
    for j, step in enumerate(steps):
        event = events[j]
        fn, note = legacy.replay_action(event["response"])
        if (
            fn["name"] != "splunk_query"
            or json.loads(fn["arguments"]) != {"query": step["query"]}
            or note != step["note"]
        ):
            raise ValueError("Search or plan changed during replay")
        text = legacy.verify_history(events[j + 1]["messages"], [*event["messages"], event["response"]])
        if not supports(text, step["expect"], j + 1 == len(steps)):
            return [], f"unsupported step {j + 1}"
    final, note = legacy.replay_action(events[-1]["response"])
    if (
        final["name"] != "submit"
        or json.loads(final["arguments"]) != {"answer": task["answer"]}
        or note != task["closing"]
    ):
        raise ValueError("Submission changed during replay")
    return rows.normalize_attempt([e | {"finish_reason": "tool_calls"} for e in events], grade, allowed_search)


def allowed_search(step, function, output):
    return function["name"] == "splunk_query" and bool(displayed_rows(output))


def verify(source, replay, dest):
    site = source.name
    if site not in SITES:
        raise ValueError("Training sites only")
    tasks = records(source / "cases.jsonl")
    pairs_for(tasks, site)
    case = "defense/splunk-practice/" + site
    grades = records(replay / "grades.jsonl")
    investigation.verify_grades(grades, {(case, r["id"]) for r in tasks})
    by_id = {r["question"]: r for r in grades}
    grouped = defaultdict(list)
    for event in records(replay / "replay.jsonl"):
        if event["case"] != site:
            raise ValueError("Unexpected replay site")
        grouped[event["question"]].append(event)
    if grouped.keys() != by_id.keys():
        raise ValueError("Unexpected replay coverage")
    kinds = {path.stem.replace("__", ":") for path in (source / "events").glob("*.jsonl")}
    passed, failures = [], {}
    for task in tasks:
        check_guide(task, site, kinds)
        qid = task["id"]
        events = sorted(grouped[qid], key=lambda e: e["step"])
        scenario = (source / "scenario.txt").read_text().strip()
        if not events[0]["messages"][1]["content"].startswith(f"## Background scenario\n{scenario}\n\n## Question "):
            raise ValueError("Unexpected scenario")
        turns, reason = checked_turns(task, events, by_id[qid])
        if reason:
            failures[qid] = reason
        else:
            passed.append({"task": task, "rows": [r | {"source": "paired"} for r in turns]})
    dest.mkdir()
    with (dest / "checked.jsonl").open("x") as f:
        for record in passed:
            f.write(json.dumps(record) + "\n")
    report = {
        "site": site,
        "cases": fingerprint(tasks),
        "replay": replay.name,
        "questions": len(tasks),
        "confirmed": len(passed),
        "searches": sum(len(r["rows"]) - 1 for r in passed),
        "failures": failures,
    }
    (dest / "evidence.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    build = modes.add_parser("index")
    build.add_argument("source", type=Path)
    build.add_argument("target", type=Path)
    check = modes.add_parser("verify")
    check.add_argument("source", type=Path)
    check.add_argument("replay", type=Path)
    check.add_argument("dest", type=Path)
    args = parser.parse_args()
    if args.mode == "index":
        index(args.source, args.target)
    else:
        sys.stdout.write(json.dumps(verify(args.source, args.replay, args.dest)) + "\n")
