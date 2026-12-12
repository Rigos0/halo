import json
from copy import deepcopy

import direct
import hard_cases
import matched
import pytest


def attempt(result="Found 1 result:\n--- Result 1 ---\n  count: 8"):
    query = {"name": "splunk_query", "arguments": json.dumps({"query": "index=cloud | stats count"})}
    submit = {"name": "submit", "arguments": json.dumps({"answer": "8"})}
    info = {"case": "cloud-data-exfil", "question": "cloud-001", "kind": "attack_count"}
    messages = [{"role": "system", "content": "Tool"}, {"role": "user", "content": "How many?"}]
    rows = []
    for step, f in enumerate((query, submit)):
        action = {"role": "assistant", "content": "", "tool_calls": [{"function": f, "id": str(step)}]}
        rows.append(info | {"step": step, "messages": [*messages, action | {"reasoning_content": "check"}]})
        messages.extend([action, {"role": "tool", "content": result, "tool_call_id": str(step)}])
    return rows


def test_bad_calls_and_incomplete_reviews_do_not_create_training_targets():
    review = {"explanation": "A complete count.", "steps": [0, 1], "decisive": [0]}
    hard_cases.validate(attempt(), review)
    for change in ({"steps": [1]}, {"steps": [0]}, {"decisive": []}, {"explanation": ""}):
        with pytest.raises(ValueError):
            hard_cases.validate(attempt(), review | change)
    with pytest.raises(ValueError, match="failed search"):
        hard_cases.validate(attempt("No results found"), review)
    steps = attempt()
    steps[0]["messages"][-1]["tool_calls"][0]["function"]["arguments"] = '{"query":"index=outside"}'
    with pytest.raises(ValueError, match="scoped"):
        hard_cases.validate(steps, review)


def test_only_first_recovery_is_a_new_target():
    course = attempt("No results found.")
    correction = deepcopy(course[1])
    correction["messages"][-1] = course[0]["messages"][-1]
    record = {"question": "cloud-001", "prefix": "miss", "steps": [1, 2], "rows": [course[0], correction]}
    assert list(direct.select({"repair": [record]})) == [correction | {"source": "repair"}]
    assert not direct.repair_steps(record | {"prefix": "observation"})
    with pytest.raises(ValueError, match="observation"):
        direct.repair_steps(record | {"steps": [0]})
    with pytest.raises(ValueError, match="query"):
        direct.repair_steps(record | {"rows": course})


def test_dataset_catches_duplicate_prefix_and_missing_submission():
    data = [r | {"source": "example"} for r in attempt()]
    report = direct.summarize(data)
    assert report["openings"] == {"splunk_query": 1}
    assert report["actions"] == {"splunk_query": 1, "submit": 1}
    with pytest.raises(ValueError, match="Repeated prefix"):
        direct.summarize([*data, data[0]])
    with pytest.raises(ValueError, match="closing"):
        direct.summarize(data[:1])
    with pytest.raises(ValueError, match="Only Cloud"):
        list(direct.select({"time": [{"kind": "attack_timing", "question": "paws-001"}]}))


def test_matched_recovery_changes_only_the_reviewed_step():
    first, last = [r | {"source": "open", "tools_json": "[]"} for r in attempt()]
    replacement = deepcopy(last)
    replacement["messages"][-2]["content"] = "No results found"
    replacement["messages"][-1] = first["messages"][-1]
    record = {
        "question": first["question"],
        "prefix": "miss",
        "tag": "s0-decision-train",
        "steps": [1, 2],
        "rows": [first, replacement, last],
    }
    original = deepcopy(replacement)
    original["source"] = "repair"
    original["messages"][-2]["content"] = "An empty result"
    rows = [first, original, last]
    pairs = list(matched.corrections([record], "early"))
    assert matched.replace(rows, pairs) == [first, replacement | {"source": "repair"}, last]
    assert rows[1] == original
    with pytest.raises(ValueError, match="slot"):
        matched.replace(rows, pairs * 2)
    with pytest.raises(ValueError, match="task type"):
        matched.replace(rows, [(first["question"], replacement | {"kind": "attack_entity"})])
    with pytest.raises(ValueError, match="query target"):
        matched.replace(rows, [(first["question"], last)])
    with pytest.raises(ValueError, match="student history"):
        list(matched.corrections([record | {"steps": [0]}], "early"))
