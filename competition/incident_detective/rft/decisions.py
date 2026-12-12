"""Freeze the same training prefixes and count one model action without executing it."""

import hashlib
import json
import re
from collections import Counter, defaultdict

import direct
import legacy
import timing

TEACHER = "c4f30f375eac58c160f8f7bc241d39eee050a1490aa0d0084607d80ed0039afc"
PREFIXES = "21561f882dbb07af41be792b9d8c56dcf7c1fa62adc5c3b4baf28b9e6370bd14"


def points(group, record):
    rows = record["rows"]
    last = len(rows) - 1
    retrieval = max(record["decisive"])
    call, _ = legacy.replay_action(rows[last]["messages"][-1])
    if not 0 <= retrieval < last or call["name"] != "submit" or record["steps"][-1] != last:
        raise ValueError("Missing a decisive retrieval or a reviewed final answer")
    answer = json.loads(call["arguments"])["answer"]
    for stage, index in (("open", 0), ("pivot", retrieval), ("end", last)):
        if stage == "pivot" and index == 0:
            continue
        row = rows[index]
        request = {
            "model": "nemotron-lightning",
            "messages": row["messages"][:-1],
            "tools": json.loads(row["tools_json"]),
            "temperature": 0,
            "max_tokens": 4096,
        }
        yield group, record["question"], stage, index, answer, row["case"].split("-")[0], request


def inputs(hard, teacher):
    if timing.sha(hard) != direct.DIGESTS["hard"] or timing.sha(teacher) != TEACHER:
        raise ValueError("Expected the two reviewed training sets")
    tasks = []
    for group, source in (("hard", hard), ("teacher", teacher)):
        for line in source.read_text().splitlines():
            tasks.extend(points(group, json.loads(line)))
    if len(tasks) != 161 or hashlib.sha256(json.dumps(tasks, sort_keys=True).encode()).hexdigest() != PREFIXES:
        raise ValueError("Unexpected action prompts")
    return tasks


def classify(choice, answer, index):
    calls = choice["message"].get("tool_calls") or []
    if choice["finish_reason"] != "tool_calls" or len(calls) != 1:
        return {"action": "other"}
    function = calls[0]["function"]
    action = function["name"]
    try:
        args = json.loads(function["arguments"])
    except (TypeError, ValueError):
        return {"action": "malformed"}
    if not isinstance(args, dict):
        return {"action": "malformed"}
    result = {"action": action}
    if action == "submit":
        value = args.get("answer")
        result["exact"] = isinstance(value, str) and value.strip().casefold() == str(answer).strip().casefold()
    elif action == "splunk_query":
        query = args.get("query", "")
        if not isinstance(query, str):
            return {"action": "malformed"}
        result["indexed"] = set(args) == {"query"} and bool(
            re.search(r'\bindex\s*=\s*"?' + re.escape(index) + r"\b", query, re.I)
        )
        result["aggregation"] = bool(re.search(r"\|\s*(event)?stats\b", query, re.I))
    return result


def summarize(results):
    groups = defaultdict(Counter)
    for (group, _, stage), decision in results.items():
        counts = groups[group + "-" + stage]
        counts["n"] += 1
        counts[decision["action"]] += 1
        for key in ("exact", "indexed", "aggregation"):
            if decision.get(key):
                counts[key] += 1
    return dict(groups)
