import json

import decisions
import pytest


def choice(name, args):
    function = {"name": name, "arguments": json.dumps(args)}
    return {"message": {"tool_calls": [{"function": function}]}, "finish_reason": "tool_calls"}


def test_probe_skips_duplicate_pivots_and_removes_the_training_target():
    first = {"role": "assistant", "reasoning_content": "read"}
    last = first | choice("submit", {"answer": "example"})["message"]
    prompt = [{"role": "user", "content": "question"}]
    row = {"case": "sample-dataset", "tools_json": "[]"}
    response = {"role": "tool", "content": "evidence"}
    record = {
        "question": "q",
        "steps": [0, 1],
        "decisive": [0],
        "rows": [row | {"messages": [*prompt, first]}, row | {"messages": [*prompt, first, response, last]}],
    }
    start, end = decisions.points("hard", record)
    assert start[2] == "open" and start[-1]["messages"] == prompt
    assert end[2] == "end" and end[-1]["messages"][-1] == response
    assert "example" not in json.dumps(end[-1])
    with pytest.raises(ValueError):
        list(decisions.points("hard", record | {"decisive": [1]}))


def test_one_tool_call_and_exact_matching_only():
    value = choice("submit", {"answer": " EXAMPLE "})
    assert decisions.classify(value, "example", "lab")["exact"]
    assert not decisions.classify(value, "examples", "lab")["exact"]
    value["message"]["tool_calls"] *= 2
    assert decisions.classify(value, "example", "lab") == {"action": "other"}
    query = {"query": "index=lab | stats count"}
    result = decisions.classify(choice("splunk_query", query), "5", "lab")
    assert result == {"action": "splunk_query", "indexed": True, "aggregation": True}
    assert not decisions.classify(choice("splunk_query", query), "5", "la")["indexed"]
    assert not decisions.classify(choice("splunk_query", query | {"max_results": 1}), "5", "lab")["indexed"]
    assert decisions.summarize({("hard", "q", "pivot"): result}) == {
        "hard-pivot": {"n": 1, "splunk_query": 1, "indexed": 1, "aggregation": 1}
    }
