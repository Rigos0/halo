"""Verify reviewed Splunk training captures and prepare one recorded replay per question."""

import argparse
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

import replay_server
import rows
import yaml

TRAIN_SET = "run1-splunk-train"
RECIPE = Path(__file__).resolve().parents[1] / "windows_hunt/train-complete.yaml"


def empty_listing(index, function, observation):
    if index != 0 or function["name"] != "bash_exec":
        return False
    args = json.loads(function["arguments"])
    command = args.get("command", "")
    return (
        command in ("ls -la /workspace", "ls -la /workspace/")
        and set(args) == {"command"}
        and re.fullmatch(
            r"\$ " + re.escape(command) + r"\ntotal 8\ndrwx------ 2 root root 4096 [A-Z][a-z]{2} +\d+ \d\d:\d\d \.\n"
            r"drwxr-xr-x 1 root root 4096 [A-Z][a-z]{2} +\d+ \d\d:\d\d \.\.\n",
            observation,
        )
        is not None
    )


def reviewed(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Review checksum mismatch for {path}")
    records = {}
    for line in data.splitlines():
        item = json.loads(line)
        key = item["tag"], item["case"], item["question"]
        if key in records or not re.fullmatch(r"s\d+-run1-splunk-train", key[0]):
            raise ValueError(f"Duplicate or invalid review key {key}")
        records[key] = item
    return records


def training_grades(source, tags, questions, suite=TRAIN_SET):
    sampling = json.loads((source / "rft_summary.json").read_text())["sampling"]
    grades = {}
    for tag in tags:
        run = sampling[tag]
        lines = (source / f"{tag}.jsonl").read_text().splitlines()
        records = [json.loads(line) for line in lines if line.startswith("{")]
        if (
            run["set"] != suite
            or run["exit"] != 0
            or not run["run_dir"]
            or len(records) != run["total"]
            or len(records) != len(questions)
            or any(g.get("excluded") for g in records)
            or {(g["case"], g["question"]) for g in records} != questions.keys()
            or sum(g["correct"] for g in records) != run["correct"]
        ):
            raise ValueError(f"Invalid training grades for {tag}")
        for key, grade in rows.passed(records).items():
            grades[tag, *key] = grade
    return grades


def candidate(item, audit, entries, grade, question, limit):
    key = item["tag"], item["case"], item["question"]
    accepted = {answer.strip().casefold() for answer in question.get("accept", [question["answer"]])}
    if (
        not entries
        or hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest() != audit["capture_sha256"]
    ):
        raise ValueError(f"Missing or changed capture for {key}")
    if (
        not grade
        or grade["correct"] is not True
        or grade["precise"] is not True
        or grade.get("excluded")
        or grade["kind"] != item["kind"]
        or question["kind"] != item["kind"]
        or question["question"] not in replay_server.text_of(entries[0]["messages"][1])
        or grade["submitted"].strip().casefold() not in accepted
    ):
        raise ValueError(f"Grade or question mismatch for {key}")
    normalized, reason = rows.attempt_rows(
        entries,
        grade,
        lambda row: entries[row["step"]]["usage"]["total_tokens"],
        limit,
        lambda index, function, observation: (
            rows.in_scope(Path(item["case"]).name, function, observation)
            or empty_listing(index, function, observation)
        ),
    )
    if reason:
        raise ValueError(f"Invalid attempt {key}: {reason}")
    steps = item["steps"]
    blocked = set(audit["repeated_call"] + audit["repeated_output"] + audit["unsuccessful"])
    if (
        not steps
        or not item["decisive"]
        or not set(item["decisive"]) <= set(steps[:-1])
        or not set(item["recovery"]) <= set(steps)
        or steps != sorted(set(steps))
        or steps[0] < 0
        or steps[-1] != len(entries) - 1
        or blocked.intersection(steps)
        or any(entries[i]["response"]["tool_calls"][0]["function"]["name"] == "bash_exec" for i in steps)
    ):
        raise ValueError(f"Invalid supervised steps for {key}")
    return item | {"rows": normalized}


def select(source, cases, approved):
    review = json.loads(approved.with_name("summary.json").read_text())
    labels = reviewed(approved, review["approved_sha256"])
    audits = reviewed(approved.with_name("diagnostics.jsonl"), review["diagnostics_sha256"])
    if not labels or labels.keys() != audits.keys() or len(labels) != review["approved_conversations"]:
        raise ValueError("Incomplete review")
    scenarios = {cfg["scenario"].strip(): case for case, cfg in cases.items()}
    questions = {(case, q["id"]): q for case, cfg in cases.items() for q in cfg["questions"]}
    tags = {tag for tag, _, _ in labels}
    grades = training_grades(source, tags, questions)
    with (source / "capture.jsonl").open() as stream:
        groups = rows.conversations((e for line in stream if (e := json.loads(line))["tag"] in tags), scenarios)
    limit = yaml.safe_load(RECIPE.read_text())["max_length"]
    choices = defaultdict(list)
    for key, item in labels.items():
        tag, case, qid = key
        entries = groups.get(key)
        audit = audits[key]
        record = candidate(item, audit, entries, grades.get(key), questions[case, qid], limit)
        failures = len(audit["unsuccessful"]) + len(audit["repeated_call"])
        tokens = sum(entries[i]["usage"]["completion_tokens"] for i in item["steps"])
        choices[case, qid].append((failures, tokens, len(entries), tag, record))
    return {key: min(options)[-1] for key, options in choices.items()}


def attempt(record):
    steps = []
    for row in record["rows"]:
        target = row["messages"][-1]
        function = target["tool_calls"][0]["function"]
        steps.append(
            {
                "tool": function["name"],
                "arguments": json.loads(function["arguments"]),
                "thought": target["reasoning_content"],
            }
        )
    final = steps.pop()
    return {"steps": steps, "answer": final["arguments"]["answer"], "closing": final["thought"]}


def replay_prompt(messages):
    system, user = messages[:2]
    if system["role"] != "system" or user["role"] != "user":
        raise ValueError("Expected a system prompt and a training question")
    return (
        re.sub(r"(?m)^- Resource budget: (~\d+ turns) / ~\d+ minutes\.", r"- Resource budget: \1.", system["content"]),
        re.sub(r"(?m)^## Question \d+ of \d+  \(id=", "## Question (id=", user["content"]),
    )


def replay_action(message):
    calls = message.get("tool_calls") or []
    if message["role"] != "assistant" or len(calls) != 1 or not message["reasoning_content"].strip():
        raise ValueError("Expected one assistant action with a note")
    return calls[0]["function"], message["reasoning_content"]


def verify_history(history, previous):
    assistant, observation = history[-2:]
    call = previous[-1]["tool_calls"][0]
    if (
        history[:-2] != previous[:-1]
        or assistant["role"] != "assistant"
        or assistant["tool_calls"] != [call]
        or (assistant.get("content") or "") != (previous[-1].get("content") or "")
        or observation["role"] != "tool"
        or observation["tool_call_id"] != call["id"]
    ):
        raise ValueError("Discontinuous replay history")
    return observation["content"]


def verify_conversation(record, events, grade):
    key = record["case"], record["question"]
    original = record["rows"]
    if not original or len(original) != len(events):
        raise ValueError(f"Incomplete replay for {key}")
    for i, (row, event) in enumerate(zip(original, events, strict=True)):
        history, target = row["messages"][:-1], row["messages"][-1]
        replay, response = event["messages"], event["response"]
        final = i == len(original) - 1
        function, note = replay_action(target)
        if (
            row["step"] != i
            or event["step"] != i
            or event["final"] is not final
            or (row["case"], row["question"], row["kind"]) != (Path(key[0]).name, key[1], record["kind"])
            or len(history) != 2 + i * 2
            or len(replay) != len(history)
            or (i == 0 and replay_prompt(history) != replay_prompt(replay))
            or json.loads(row["tools_json"]) != event["tools"]
            or replay_action(response) != (function, note)
            or (function["name"] == "bash_exec" and i in record["steps"])
            or (function["name"] == "submit") != final
        ):
            raise ValueError(f"Replay differs for {key} at step {i}")
        if i:
            prior = events[i - 1]
            expected = verify_history(history, original[i - 1]["messages"])
            actual = verify_history(replay, [*prior["messages"], prior["response"]])
            action = prior["response"]["tool_calls"][0]["function"]
            if action["name"] == "bash_exec":
                if not all(empty_listing(i - 1, action, text) for text in (expected, actual)):
                    raise ValueError(f"Invalid workspace listing for {key}")
            elif expected != actual:
                raise ValueError(f"Observation differs for {key} at step {i - 1}")
    if (
        grade["correct"] is not True
        or grade["precise"] is not True
        or grade.get("excluded")
        or grade["kind"] != record["kind"]
        or grade["submitted"] != json.loads(function["arguments"])["answer"]
    ):
        raise ValueError(f"Replay grade mismatch for {key}")


def verified_replay(candidates_path, replay_dir):
    """Return original training records after checking every recorded replay turn and grade."""
    records = [json.loads(line) for line in candidates_path.read_text().splitlines()]
    keys = {(r["case"], r["question"]) for r in records}
    grades = [
        json.loads(line) for line in (replay_dir / "grades.jsonl").read_text().splitlines() if line.startswith("{")
    ]
    passing = rows.passed(grades)
    grouped = defaultdict(list)
    for line in (replay_dir / "replay.jsonl").read_text().splitlines():
        event = json.loads(line)
        grouped["defense/splunk-practice/" + event["case"], event["question"]].append(event)
    if (
        not keys
        or len(records) != len(keys)
        or len(grades) != len(keys)
        or keys != passing.keys()
        or keys != grouped.keys()
    ):
        raise ValueError("Replay coverage or passing grades differ from candidate questions")
    for record in records:
        key = record["case"], record["question"]
        verify_conversation(record, grouped[key], passing[key])
    return records


def prepare(source, practice, approved, dest):
    cases = {case: cfg for case, _, cfg in replay_server.iter_cases(practice / TRAIN_SET)}
    if not cases or not cases.keys() <= {f"defense/splunk-practice/{slug}" for slug in rows.SEARCH_DATES}:
        raise ValueError("Expected Splunk training cases")
    selected = select(source, cases, approved)
    write_replay(cases, selected, dest, "decision-legacy")


def write_replay(cases, selected, dest, name):
    root = dest / name
    if root.exists() or (dest / "legacy_candidates.jsonl").exists():
        raise FileExistsError(f"Replay already exists in {dest}")
    root.mkdir(parents=True)
    for case, config in cases.items():
        questions = [q for q in config["questions"] if (case, q["id"]) in selected]
        if questions:
            folder = root / case
            folder.mkdir(parents=True)
            (folder / "challenge.yaml").write_text(yaml.safe_dump(config | {"questions": questions}, sort_keys=False))
    with (dest / "legacy_candidates.jsonl").open("x") as stream:
        for (case, qid), record in sorted(selected.items()):
            folder = root / "attempts" / Path(case).name / qid
            folder.mkdir(parents=True)
            (folder / "attempt.json").write_text(json.dumps(attempt(record)) + "\n")
            stream.write(json.dumps(record) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "practice", "approved", "dest"):
        parser.add_argument(name, type=Path)
    prepare(**vars(parser.parse_args()))
