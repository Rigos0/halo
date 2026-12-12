"""Test one timestamp decision on reviewed training histories with and without a format cue."""

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import compare_dev
import legacy
import replay_server
import rows

CASES = {
    "cloud-data-exfil": "826b077f0ec0381834f715087691019db6fbfb81e14e491316feec6c94874091",
    "paws-yarn-ball": "995c74acfe214a057dba4dbf1e70ac29f01479849287723aea8ca1d4f53acd5d",
}
REPLAY = "b892a6479e5874e44ff89e1d8340669374ddb8a36be8de498a8ef367499dd976"
REVIEW = "f33ed3cfa9d1a28290564a1b617f7563b50dfb1c108c4f861b52d81a09ab49ff"
CUE = "Give the time in UTC, in ISO 8601 format to whole seconds."


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def training_cases(practice):
    root = practice / legacy.TRAIN_SET
    files = sorted((root / "defense").glob("*/*/challenge.yaml"))
    if len(files) != len(CASES) or {p.parent.name: sha(p) for p in files} != CASES:
        raise ValueError("Unexpected EchoLake training inputs")
    replay = practice / f"{legacy.TRAIN_SET}-replay" / "replay.jsonl"
    if sha(replay) != REPLAY:
        raise ValueError("Unexpected training replay")
    cases = {case: cfg for case, _, cfg in replay_server.iter_cases(root)}
    questions = {
        q["id"]: (case, q) for case, cfg in cases.items() for q in cfg["questions"] if q["kind"] == "attack_timing"
    }
    events = defaultdict(list)
    for line in replay.read_text().splitlines():
        event = json.loads(line)
        if event["question"] in questions:
            events[event["question"]].append(event)
    if len(questions) != 22 or events.keys() != questions.keys():
        raise ValueError("Incomplete training histories")
    return cases, questions, events


def reviewed(practice, path):
    if sha(path) != REVIEW:
        raise ValueError("Unexpected timestamp review")
    _, questions, events = training_cases(practice)
    items = [json.loads(line) for line in path.read_text().splitlines()]
    if len(items) != len(questions) or {item["question"] for item in items} != questions.keys():
        raise ValueError("Review every training timestamp once")
    result = {}
    for review in items:
        if not review["approved"]:
            continue
        qid = review["question"]
        case, task = questions[qid]
        history = events[qid]
        last = history[-1]
        answer = json.loads(legacy.replay_action(last["response"])[0]["arguments"])["answer"]
        expected = compare_dev.whole_second(task["answer"])
        if (
            not expected
            or compare_dev.whole_second(answer) != expected
            or not last["final"]
            or last["case"] != Path(case).name
            or not review["why"].strip()
            or not review["decisive"]
            or not set(review["decisive"]) <= set(review["useful"]) <= set(range(len(history) - 1))
        ):
            raise ValueError(f"Unverified evidence for {qid}")
        for event, after in zip(history[:-1], history[1:], strict=True):
            output = legacy.verify_history(after["messages"], [*event["messages"], event["response"]])
            function, _ = legacy.replay_action(event["response"])
            if not rows.in_scope(last["case"], function, output):
                raise ValueError(f"Out-of-scope search in {qid}")
        result[qid] = task, history, review
    return result


def request(task, event, explicit):
    system, user, *rest = event["messages"]
    text = user["content"]
    question = task["question"]
    if system["role"] != "system" or user["role"] != "user" or text.count(question) != 1:
        raise ValueError("Expected one question in the original prompt")
    if explicit:
        user = user | {"content": text.replace(question, question + " " + CUE)}
    return {
        "model": "nemotron-lightning",
        "temperature": 0,
        "max_tokens": 4096,
        "messages": [system, user, *rest],
        "tools": event["tools"],
    }


def decision(task, choice):
    calls = choice["message"].get("tool_calls") or []
    if not calls or choice["finish_reason"] != "tool_calls":
        return "missing"
    if len(calls) != 1 or calls[0]["function"]["name"] != "submit":
        return "continued"
    try:
        submitted = json.loads(calls[0]["function"]["arguments"])["answer"].strip()
    except (ValueError, KeyError, TypeError, AttributeError):
        return "missing"
    if not submitted:
        return "missing"
    if submitted.casefold() in {v.casefold() for v in task["accept"]}:
        return "accepted"
    if compare_dev.whole_second(submitted) == compare_dev.whole_second(task["answer"]):
        return "same_second_rejected"
    return "other"


def paired(before, after):
    if not before or before.keys() != after.keys():
        raise ValueError("Incomplete timestamp pairs")
    return {
        "questions": len(before),
        "neutral": dict(Counter(before.values())),
        "explicit": dict(Counter(after.values())),
        "gained": sum(after[k] == "accepted" and before[k] != "accepted" for k in before),
        "lost": sum(after[k] != "accepted" and before[k] == "accepted" for k in before),
    }
