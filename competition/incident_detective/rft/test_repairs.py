import json

import pytest
import repairs


def test_intermediate_values_must_appear_as_fields():
    result = "Found 1 results:\n\n--- Result 1 ---\n  client: 10.1.1.10\n  bytes: 103"
    assert repairs.check_evidence(result, ["10.1.1.10", "103"])
    assert not repairs.check_evidence(result, ["10.1.1.1"])
    assert not repairs.check_evidence(result, ["03"])
    assert not repairs.check_evidence(result + "\n... [8 bytes truncated]", ["103"])
    assert not repairs.check_evidence("No results for 103", ["103"])
    assert repairs.entity_in_single_result(result, "10.1.1.10")
    assert not repairs.entity_in_single_result(result.replace("1 results", "2 results"), "10.1.1.10")
    assert repairs.entity_in_single_result('Found 1 results:\n  _raw: {"client":"10.1.1.10"}', "10.1.1.10")


def test_failed_search_can_be_replayed_but_cannot_be_a_target():
    args = {"keywords": "alias"}
    fn = {"name": "splunk_search", "arguments": json.dumps(args)}
    call = {"id": "c1", "function": fn}
    observation = {"role": "tool", "content": "No results found", "tool_call_id": "c1"}
    first = {
        "response": {"tool_calls": [call]},
        "messages": [{"role": "system"}, {"role": "user"}],
        "finish_reason": "tool_calls",
    }
    second = {
        "messages": [*first["messages"], {"role": "assistant", "tool_calls": [call]}, observation],
        "usage": {"prompt_tokens": 400},
    }
    record = repairs.prefix("cedar", [("student", [first, second])])
    assert record["outcome"] == "miss" and record["steps"][0]["arguments"] == args
    assert record["evidence"] == ["No results found"]
    group = [("student", [first, second])]
    assert repairs.prefix("cedar", group, 1) == record
    assert repairs.prefix("cedar", group, 0)["outcome"] == "initial"
    with pytest.raises(ValueError, match="outside"):
        repairs.prefix("cedar", group, 2)
    with pytest.raises(ValueError, match="one training attempt"):
        repairs.prefix("cedar", group * 2, 1)
    assert repairs.prefix("juniper", [("student", [first, second])])["outcome"] == "initial"
    second["usage"]["prompt_tokens"] = 16000
    assert repairs.prefix("cedar", [("student", [first, second])])["outcome"] == "initial"


def test_replay_rejects_repeated_answer_and_wrong_index():
    guide = {
        "steps": [
            {"query": "index=cedar | head 1", "note": "Check the sensor.", "expect": ["desk"]},
            {
                "query": "index=cedar sensor=desk | stats count as result",
                "note": "Count observations.",
                "expect": ["45"],
            },
        ],
        "closing": "45 records match.",
    }
    assert len(repairs.guided_steps("cedar", guide, "45")) == 2
    with pytest.raises(ValueError):
        repairs.guided_steps("juniper", guide, "45")
    guide["steps"][0]["note"] = "Find all 45 records."
    with pytest.raises(ValueError, match="leaking"):
        repairs.guided_steps("cedar", guide, "45")
