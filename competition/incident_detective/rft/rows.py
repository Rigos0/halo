"""Select complete graded attempts before expanding their turns into supervised rows."""

import json
import random
import re
from collections import Counter, defaultdict
from functools import partial

import replay_server
import training_rows

SEARCH_DATES = {
    "cloud-data-exfil": {"2026-10-11", "2026-10-12", "2026-10-13", "2026-10-14"},
    "paws-yarn-ball": {"2026-03-18"},
}


def locate(scenarios, messages):
    prompt = next((replay_server.text_of(m) for m in messages if m["role"] == "user"), "")
    matches = [name for scenario, name in scenarios.items() if scenario in prompt]
    asked = replay_server.QUESTION.search(prompt)
    if len(matches) == 1 and asked:
        return matches[0], asked.group(1)
    return None


def passed(grades):
    keep = {}
    seen = set()
    for grade in grades:
        key = grade["case"], grade["question"]
        if key in seen:
            raise ValueError(f"Duplicate grade for {key}")
        seen.add(key)
        if grade["correct"] and grade.get("precise") and grade["submitted"]:
            keep[key] = grade
    return keep


def conversations(entries, scenarios):
    grouped = defaultdict(list)
    for entry in entries:
        place = locate(scenarios, entry["messages"])
        if not place:
            raise ValueError(f"Unknown or ambiguous training prompt in {entry['tag']}")
        grouped[entry["tag"], *place].append(entry)
    for steps in grouped.values():
        steps.sort(key=lambda entry: len(entry["messages"]))
    return grouped


def in_scope(case, function, observation):
    if case not in SEARCH_DATES:
        return function["name"] == "bash_exec"
    args = json.loads(function["arguments"])
    index = case.split("-")[0]
    if function["name"] == "splunk_query":
        return re.findall(r"(?i)\bindex\s*=\s*([^\s|]+)", args["query"]) == [index]
    if function["name"] != "splunk_search":
        return False
    if observation.startswith("No results found for keywords:"):
        return True
    dates = re.findall(r"_time: (\d{4}-\d{2}-\d{2})", observation)
    return bool(dates) and len(dates) == observation.count("--- Result ") and set(dates) <= SEARCH_DATES[case]


def check_observations(history, calls, following, allowed):
    offset = len(history)
    if len(following) != offset + len(calls) + 1 or following[:offset] != history:
        return "discontinuous history"
    assistant = following[offset]
    if assistant["role"] != "assistant" or assistant.get("tool_calls") != calls:
        return "discontinuous history"
    ids = [call.get("id") for call in calls]
    if not all(ids) or len(set(ids)) != len(calls):
        return "unmatched observation"
    for call, observation in zip(calls, following[offset + 1 :], strict=True):
        if observation["role"] != "tool" or observation.get("tool_call_id") != call["id"]:
            return "unmatched observation"
        if not allowed(call["function"], observation["content"]):
            return "out of scope observation"
    return None


def normalize_attempt(steps, grade, allow_observation=None, *, parallel=False):
    case = grade["case"].rsplit("/", 1)[-1]
    result = []
    for index, entry in enumerate(steps):
        response = entry["response"]
        calls = response.get("tool_calls") or []
        final = index + 1 == len(steps)
        if entry["finish_reason"] != "tool_calls" or not calls or ((not parallel or final) and len(calls) != 1):
            return [], "incomplete tool turn"
        if not response.get("reasoning_content", "").strip():
            return [], "empty reasoning"
        history = entry["messages"]
        if (index == 0 and len(history) != 2) or (not parallel and len(history) != 2 + 2 * index):
            return [], "missing or repeated step"
        raw = {
            "case": case,
            "question": grade["question"],
            "kind": grade["kind"],
            "step": index,
            "messages": [*history, response],
            "tools_json": json.dumps(entry["tools"]),
        }
        row, reason = training_rows.validate_and_normalize_row(raw, "rft")
        if reason:
            return [], reason
        if final:
            function = row["messages"][-1]["tool_calls"][0]["function"]
            if function["name"] != "submit" or json.loads(function["arguments"]).get("answer") != grade["submitted"]:
                return [], "submission differs from grade"
        else:
            allowed = partial(allow_observation, index) if allow_observation else partial(in_scope, case)
            reason = check_observations(history, calls, steps[index + 1]["messages"], allowed)
            if reason:
                return [], reason
        result.append(row)
    return result, None


def attempt_rows(steps, grade, token_count, max_length, allow_observation=None, *, parallel=False):
    result, reason = normalize_attempt(steps, grade, allow_observation, parallel=parallel)
    if any(token_count(row) > max_length for row in reversed(result)):
        return [], "over token limit"
    return result, reason


def build(entries, scenarios, grades_by_tag, token_count, max_length, per_question=1, seed=42):
    """Choose the shortest eligible attempts for each question, breaking ties by sample tag."""
    if per_question < 1:
        raise ValueError("per_question must be positive")
    grouped = conversations(entries, scenarios)
    passing = {tag: passed(grades) for tag, grades in grades_by_tag.items()}
    candidates = defaultdict(list)
    dropped = Counter()
    for (tag, case, question), steps in grouped.items():
        grade = passing.get(tag, {}).get((case, question))
        if not grade:
            dropped["failed or ungraded"] += 1
            continue
        candidates[case, question].append((len(steps), tag, steps, grade))
    rows, selected = [], []
    for (case, question), attempts in sorted(candidates.items()):
        kept = 0
        for _, tag, steps, grade in sorted(attempts):
            if kept == per_question:
                dropped["per question cap"] += 1
                continue
            attempt, reason = attempt_rows(steps, grade, token_count, max_length)
            if reason:
                dropped[reason] += 1
                continue
            rows.extend(attempt)
            selected.append({"case": case, "question": question, "tag": tag, "steps": len(attempt)})
            kept += 1
    random.Random(seed).shuffle(rows)
    return rows, {
        "conversations": len(grouped),
        "questions_solved": len(candidates),
        "kept_conversations": len(selected),
        "rows": len(rows),
        "dropped": dict(dropped),
        "selected": selected,
    }
