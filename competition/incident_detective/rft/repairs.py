"""Replay a reviewed continuation from the student's observed training state."""

import argparse
import hashlib
import json
import re
import shutil
import sys
from collections import Counter, defaultdict
from functools import partial
from pathlib import Path

import fresh
import investigation
import legacy
import replay_server
import rows

STAGES = {
    "stats",
    "sort",
    "table",
    "eventstats",
    "eval",
    "fields",
    "head",
    "rename",
    "where",
    "timechart",
    "search",
    "top",
    "dedup",
    "rex",
    "spath",
    "join",
    "chart",
    "fillnull",
    "fieldsummary",
    "regex",
    "mvexpand",
}


def safe_search(site, index, function, output):
    if not fresh.scoped(site, index, function, output):
        return False
    if function["name"] != "splunk_query":
        return True
    stages = json.loads(function["arguments"])["query"].split("|")
    return all(stage.strip() and stage.split()[0].lower() in STAGES for stage in stages[1:])


def continuations(site, entries):
    steps, evidence = [], []
    for pos, (entry, after) in enumerate(zip(entries, entries[1:], strict=False)):
        calls = entry["response"].get("tool_calls") or []
        history = after["messages"]
        if (
            len(calls) != 1
            or entry["finish_reason"] != "tool_calls"
            or len(history) != 4 + 2 * pos
            or history[:-2] != entry["messages"]
            or history[-2].get("tool_calls") != calls
            or history[-1].get("tool_call_id") != calls[0]["id"]
            or history[-1]["role"] != "tool"
            or after["usage"]["prompt_tokens"] > 12500
            or pos >= 5
        ):
            break
        output = history[-1]["content"]
        fn = calls[0]["function"]
        if not safe_search(site, pos, fn, output):
            break
        step = {
            "tool": fn["name"],
            "arguments": json.loads(fn["arguments"]),
            "thought": "Check the available evidence.",
        }
        if step in steps:
            break
        steps.append(step)
        evidence.append(output)
        if output.startswith(("No results", "[ERROR]")):
            outcome = "miss"
        elif fn["name"] == "bash_exec":
            outcome = "empty_directory"
        elif output.startswith("Found "):
            outcome = "observation"
        else:
            break
        yield outcome, list(steps), list(evidence)


def prefix(site, groups, position=None):
    if position == 0:
        groups = []
    elif position is not None:
        if len(groups) != 1 or type(position) is not int or position < 1:
            raise ValueError("A reviewed position needs one training attempt and a positive step")
        tag, entries = groups[0]
        for outcome, steps, evidence in continuations(site, entries):
            if len(steps) == position:
                return {"outcome": outcome, "tag": tag, "steps": steps, "evidence": evidence}
        raise ValueError("The reviewed position is outside the verified prefix")
    ranked = []
    for tag, entries in groups:
        for outcome, steps, evidence in continuations(site, entries):
            quality = {"miss": 3, "observation": 2, "empty_directory": 1}[outcome]
            record = {"outcome": outcome, "tag": tag, "steps": steps, "evidence": evidence}
            ranked.append((quality, -abs(3 - len(steps)), tag, len(steps), record))
    if not ranked:
        return {"outcome": "initial", "tag": None, "steps": [], "evidence": []}
    return max(ranked, key=lambda x: x[:-1])[-1]


def guided_steps(site, guide, answer):
    result = []
    for step in guide["steps"]:
        query = step["query"]
        args = {"query": query}
        fn = {"name": "splunk_query", "arguments": json.dumps(args)}
        if (
            not safe_search(site, 0, fn, "")
            or not query.startswith(f"index={site} ")
            or not step["expect"]
            or not step["note"].strip()
            or re.search(rf"(?<![\w.]){re.escape(answer)}(?![\w.])", query + " " + step["note"], re.IGNORECASE)
        ):
            raise ValueError(f"Unscoped or leaking guide for {site}")
        result.append({"tool": "splunk_query", "arguments": args, "thought": step["note"]})
    if len(result) < 2 or not guide["closing"].strip() or answer not in guide["steps"][-1]["expect"]:
        raise ValueError("Missing evidence or final result")
    return result


def build(practice, guides, dest, capture=None, positions=None):
    cases = {case: cfg for case, _, cfg in replay_server.iter_cases(practice / investigation.TRAIN)}
    if set(cases) != {f"defense/splunk-practice/{site}" for site in fresh.SITES}:
        raise ValueError("Training cases only")
    scenarios = {cfg["scenario"].strip(): case for case, cfg in cases.items()}
    if positions is not None:
        positions = json.loads(positions.read_text())
        questions = {q["id"] for cfg in cases.values() for q in cfg["questions"]}
        if not positions or not positions.keys() <= questions or capture is None:
            raise ValueError("Expected reviewed positions in the training capture")
        if any(type(n) is not int or n < 1 for n in positions.values()):
            raise ValueError("Reviewed positions must be positive integers")
    student = defaultdict(list)
    if capture is not None:
        with capture.open() as stream:
            groups = rows.conversations((json.loads(line) for line in stream), scenarios)
        for (tag, case, qid), entries in groups.items():
            if tag not in {"s0-decision-train", "s1-decision-train"}:
                raise ValueError("Training samples only")
            student[case, qid].append((tag, entries))
    shutil.copytree(practice / investigation.TRAIN / "defense", dest / "defense")
    sources = {}
    for case, cfg in sorted(cases.items()):
        site = Path(case).name
        book = json.loads((guides / f"{site}.json").read_text())
        if set(book) != {q["id"] for q in cfg["questions"]}:
            raise ValueError(f"Incomplete guide for {site}")
        for task in cfg["questions"]:
            qid = task["id"]
            before = prefix(site, student[case, qid], None if positions is None else positions.get(qid, 0))
            guide = book[qid]
            answer = str(task["answer"])
            steps = guided_steps(site, guide, answer)
            attempt = {"steps": before["steps"] + steps, "answer": answer, "closing": guide["closing"]}
            folder = dest / "attempts" / site / qid
            folder.mkdir(parents=True)
            data = (json.dumps(attempt) + "\n").encode()
            (folder / "attempt.json").write_bytes(data)
            sources[qid] = {
                "case": case,
                "kind": task["kind"],
                "tag": before["tag"],
                "outcome": before["outcome"],
                "evidence": before["evidence"],
                "expect": [s["expect"] for s in guide["steps"]],
                "sha256": hashlib.sha256(data).hexdigest(),
            }
    (dest / "sources.json").write_text(json.dumps(sources, indent=2) + "\n")
    return Counter(record["outcome"] for record in sources.values())


def check_evidence(output, expected):
    if not re.match(r"Found [1-9]\d* results?:", output) or "... [" in output:
        return False
    values = {match.group(1).strip() for match in re.finditer(r"(?m)^  [^:\n]+: (.+)$", output)}
    return bool(expected) and all(str(value) in values for value in expected)


def entity_in_single_result(output, answer):
    if not output.startswith("Found 1 result"):
        return False
    return check_evidence(output, [answer]) or bool(re.search(rf'":\s*"{re.escape(answer)}"(?=[,}}])', output))


def checked_record(qid, source, plan, events, grade):
    prefix_size = len(source["evidence"])
    steps = plan["steps"]
    if len(events) != len(steps) + 1 or len(steps) != len(source["expect"]) + prefix_size:
        raise ValueError(f"Incomplete replay for {qid}")
    if not grade["correct"] or not grade["precise"] or grade["submitted"] != plan["answer"]:
        return None, "submission"
    site = Path(source["case"]).name
    for i, event in enumerate(events):
        if event["step"] != i or event["final"] is not (i == len(steps)):
            raise ValueError(f"Unordered replay for {qid}")
        function, note = legacy.replay_action(event["response"])
        if i == len(steps):
            if note != plan["closing"] or function["name"] != "submit":
                raise ValueError(f"Closing differs for {qid}")
            continue
        step = steps[i]
        if (function["name"], json.loads(function["arguments"]), note) != (
            step["tool"],
            step["arguments"],
            step["thought"],
        ):
            raise ValueError(f"Different action for {qid}")
        output = legacy.verify_history(events[i + 1]["messages"], [*event["messages"], event["response"]])
        if i < prefix_size:
            before = source["evidence"][i]
            if function["name"] == "bash_exec":
                if not all(legacy.empty_listing(i, function, text) for text in (before, output)):
                    return None, "listing changed"
            elif output != before:
                return None, "student observation changed"
        elif not check_evidence(output, source["expect"][i - prefix_size]):
            return None, f"unconfirmed evidence {i - prefix_size}"
        if i == len(steps) - 1 and (
            not output.startswith("Found 1 result") or re.findall(r"(?m)^  result: (.+)$", output) != [plan["answer"]]
        ):
            return None, "answer not uniquely shown"
    attempt, reason = rows.normalize_attempt(
        [event | {"finish_reason": "tool_calls"} for event in events],
        grade,
        partial(safe_search, site),
    )
    if reason:
        return None, reason
    if (
        prefix_size
        and source["kind"] == "attack_entity"
        and entity_in_single_result(source["evidence"][-1], plan["answer"])
    ):
        return None, "student already found the entity"
    for row in attempt:
        row["source"] = "guided_replay"
    targets = list(range(prefix_size, len(events)))
    return {
        "tag": source["tag"] or "initial",
        "case": source["case"],
        "question": qid,
        "kind": source["kind"],
        "steps": targets,
        "decisive": targets[:-1],
        "recovery": targets[:1] if source["outcome"] == "miss" else [],
        "prefix": source["outcome"],
        "rows": attempt,
    }, None


def verify(dest, replay, output):
    sources = json.loads((dest / "sources.json").read_text())
    events = defaultdict(list)
    for line in (replay / "replay.jsonl").read_text().splitlines():
        event = json.loads(line)
        events["defense/splunk-practice/" + event["case"], event["question"]].append(event)
    grades = [json.loads(line) for line in (replay / "grades.jsonl").read_text().splitlines() if line.startswith("{")]
    keys = {(item["case"], qid) for qid, item in sources.items()}
    investigation.verify_grades(grades, keys)
    if events.keys() != keys:
        raise ValueError("Incomplete replay coverage")
    rejected, candidates = {}, []
    for grade in grades:
        qid = grade["question"]
        source = sources[qid]
        if grade["kind"] != source["kind"]:
            raise ValueError(f"Changed question type for {qid}")
        plan = (dest / "attempts" / Path(source["case"]).name / qid / "attempt.json").read_bytes()
        if hashlib.sha256(plan).hexdigest() != source["sha256"]:
            raise ValueError(f"Changed replay plan for {qid}")
        attempt, reason = checked_record(qid, source, json.loads(plan), events[source["case"], qid], grade)
        if reason:
            rejected[qid] = reason
        else:
            candidates.append(attempt)
    with output.open("x") as stream:
        for record in sorted(candidates, key=lambda x: x["question"]):
            stream.write(json.dumps(record) + "\n")
    return {
        "verified": len(candidates),
        "prefix": dict(Counter(c["prefix"] for c in candidates)),
        "rejected": rejected,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    for action in ("prepare", "opening"):
        prepare = commands.add_parser(action)
        prepare.set_defaults(run=build)
        if action == "prepare":
            prepare.add_argument("capture", type=Path)
            prepare.add_argument("--positions", type=Path)
        for key in ("practice", "guides", "dest"):
            prepare.add_argument(key, type=Path)
    check = commands.add_parser("verify")
    check.set_defaults(run=verify)
    for key in ("dest", "replay", "output"):
        check.add_argument(key, type=Path)
    args = vars(parser.parse_args())
    sys.stdout.write(json.dumps(args.pop("run")(**args)) + "\n")
