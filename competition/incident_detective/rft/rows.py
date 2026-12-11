"""Training rows from the model's own graded attempts, recorded by the capture proxy.

A conversation makes rows only when Cisco's grader passed its answer. Each step becomes one row: the
conversation the harness sent, then the model's own reasoning and tool call.
"""

import json
import random
from collections import Counter, defaultdict

import replay_server
import training_rows

MAX_ROW_CHARS = 50000


def locate(scenarios, messages):
    texts = [replay_server.text_of(message) for message in messages]
    case = next((name for scenario, name in scenarios.items() if any(scenario in text for text in texts)), None)
    asked = next(
        (
            replay_server.QUESTION.search(text)
            for message, text in zip(messages, texts, strict=True)
            if message["role"] == "user"
        ),
        None,
    )
    if case is None or asked is None:
        return None
    return case, asked.group(1)


def passed(grades):
    keep = set()
    for grade in grades:
        if grade["correct"] and grade.get("precise", True):
            keep.add((grade["case"].rsplit("/", 1)[-1], grade["question"]))
    return keep


def conversations(entries, scenarios):
    grouped = defaultdict(list)
    unplaced = 0
    for entry in entries:
        place = locate(scenarios, entry["messages"])
        if place is None:
            unplaced += 1
            continue
        grouped[entry["tag"], *place].append(entry)
    for steps in grouped.values():
        steps.sort(key=lambda entry: len(entry["messages"]))
    return grouped, unplaced


def ends_in_submit(steps):
    calls = steps[-1]["response"].get("tool_calls") or []
    return any(call.get("function", {}).get("name", "").startswith("submit") for call in calls)


def build(entries, scenarios, grades_by_tag, per_question=2, seed=42):
    """Return (rows, stats) from captured entries and each tagged run's grades."""
    grouped, unplaced = conversations(entries, scenarios)
    passing = {tag: passed(grades) for tag, grades in grades_by_tag.items()}
    stats = Counter(unplaced_requests=unplaced, conversations=len(grouped))
    by_question = defaultdict(list)
    for (tag, case, question), steps in grouped.items():
        if (case, question) not in passing.get(tag, set()):
            stats["failed_conversations"] += 1
            continue
        if not ends_in_submit(steps):
            stats["unfinished_conversations"] += 1
            continue
        if any(not step["response"]["reasoning_content"].strip() for step in steps):
            stats["steps_without_reasoning"] += 1
        by_question[case, question].append(steps)
    rng = random.Random(seed)
    rows, dropped = [], Counter()
    for (case, question), attempts in sorted(by_question.items()):
        rng.shuffle(attempts)
        for steps in attempts[:per_question]:
            stats["kept_conversations"] += 1
            for index, entry in enumerate(steps):
                raw = {
                    "source": "rft",
                    "case": case,
                    "question": question,
                    "kind": "rft",
                    "step": index,
                    "messages": [*entry["messages"], entry["response"]],
                    "tools_json": json.dumps(entry["tools"]),
                }
                if len(json.dumps(raw)) > MAX_ROW_CHARS:
                    dropped["row too long"] += 1
                    continue
                row, reason = training_rows.validate_and_normalize_row(raw, "rft")
                if reason:
                    dropped[reason] += 1
                    continue
                rows.append(row)
    stats["questions_solved"] = len(by_question)
    stats["rows"] = len(rows)
    stats.update({f"dropped: {reason}": count for reason, count in dropped.items()})
    rng.shuffle(rows)
    return rows, dict(stats)
