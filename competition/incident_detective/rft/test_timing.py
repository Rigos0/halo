import json

import pytest
import time_fit
import timing

TASK = {
    "question": "When did the trial start?",
    "answer": "2026-03-12T03:04:05Z",
    "accept": ["2026-03-12T03:04:05Z", "2026-03-12 03:04:05 UTC"],
}


def choice(answer, name="submit"):
    function = {"name": name, "arguments": json.dumps({"answer": answer})}
    return {"message": {"tool_calls": [{"function": function}]}, "finish_reason": "tool_calls"}


def test_investigation_is_fixed_except_for_the_format_sentence():
    event = {
        "messages": [
            {"role": "system", "content": "Investigate the logs."},
            {"role": "user", "content": "Trial. " + TASK["question"]},
            {"role": "assistant", "tool_calls": [{"id": "c1"}]},
            {"role": "tool", "content": "start time", "tool_call_id": "c1"},
        ],
        "tools": [{"function": {"name": "submit"}}],
    }
    neutral = timing.request(TASK, event, False)
    explicit = timing.request(TASK, event, True)
    assert neutral["messages"] == event["messages"]
    assert timing.CUE not in neutral["messages"][1]["content"]
    explicit["messages"][1]["content"] = explicit["messages"][1]["content"].removesuffix(" " + timing.CUE)
    assert explicit == neutral
    with pytest.raises(ValueError):
        timing.request(TASK | {"question": "Another question"}, event, True)


def test_same_second_does_not_change_the_grade_or_turn_a_search_into_a_submission():
    assert timing.decision(TASK, choice("2026-03-12 03:04:05 UTC")) == "accepted"
    assert timing.decision(TASK, choice("2026-03-12 03:04:05.151 UTC")) == "same_second_rejected"
    assert timing.decision(TASK, choice("2026-03-12T03:04:06Z")) == "other"
    assert timing.decision(TASK, choice(TASK["answer"], name="splunk_search")) == "continued"
    assert timing.decision(TASK, choice(None)) == "missing"
    assert timing.decision(TASK, choice("") | {"finish_reason": "length"}) == "missing"


def test_changes_use_the_same_training_questions_and_keep_both_directions():
    result = timing.paired({"a": "continued", "b": "accepted"}, {"a": "accepted", "b": "missing"})
    assert result["gained"] == result["lost"] == 1
    assert result["questions"] == 2
    with pytest.raises(ValueError):
        timing.paired({"a": "continued"}, {"b": "accepted"})


def test_training_only_replay_is_pinned(tmp_path):
    with pytest.raises(ValueError, match="training inputs"):
        timing.training_cases(tmp_path)


def test_replay_preserves_the_original_teacher_answer_and_checks_the_utc_offset():
    original = "2026-03-12T05:04:05.151+02:00"
    response = choice(original)["message"] | {"role": "assistant", "reasoning_content": "Check the latest result."}
    fixed, answer = time_fit.canonical_submission(response)
    assert answer == TASK["answer"]
    assert json.loads(fixed["tool_calls"][0]["function"]["arguments"]) == {"answer": answer}
    assert json.loads(response["tool_calls"][0]["function"]["arguments"]) == {"answer": original}
    for bad in (choice("2026-03-12T03:04:05"), choice(original, "splunk_query")):
        with pytest.raises(ValueError):
            time_fit.canonical_submission(response | bad["message"])


def test_timestamp_rows_cannot_attach_to_a_different_fit(tmp_path):
    source = tmp_path / "source"
    source.write_text("changed")
    with pytest.raises(ValueError, match="original teacher"):
        time_fit.build(source, tmp_path, tmp_path, tmp_path / "data")
