import hashlib
import json

import compare_training
import diagnose
import hosted
import pytest


def test_submission_audit_keeps_official_grades_and_separates_repeated_calls():
    call = {"function": {"name": "submit", "arguments": '{"answer":"12"}'}}
    first = {
        "response": {"tool_calls": [{"function": {"name": "splunk_query", "arguments": '{"query":"| stats count"}'}}]},
        "usage": {"prompt_tokens": 4000},
    }
    final = {"response": {"tool_calls": [call]}, "finish_reason": "tool_calls", "usage": {"prompt_tokens": 16500}}
    capped = final | {"response": {"tool_calls": [call, call]}, "finish_reason": "length"}
    grades = {i: {"correct": True} for i in range(3)}
    before = json.dumps(grades)
    stats, clean = diagnose.behavior(grades, {0: [first, final], 1: [first, capped], 2: [final]})
    assert stats["requests"] == 5 and stats["over_training_limit"] == 3
    assert stats["early_stats"] == stats["query_first"] == 2
    assert stats["correct_without_observation"] == stats["capped_last_turn"] == 1
    assert stats["correct_single_submission"] == 2
    assert clean[0]["correct"] and not clean[1]["correct"]
    assert json.dumps(grades) == before


def test_receipts_pin_input_order_and_teacher_intervention(tmp_path):
    route = hosted.ROUTES["super"]
    response = {
        "tag": route.model,
        "finish_reason": "tool_calls",
        "response": {"tool_calls": [{"index": 0, "id": "only"}]},
    }
    receipt = {
        "archive_sha256": hosted.TRAIN_SHA256,
        "model": route.model,
        "finish": response["finish_reason"],
        "reminder_sha256": hosted.GUIDE_HASHES["reminder"],
    }

    def write():
        line = json.dumps(response)
        receipt["sample_sha256"] = hashlib.sha256(line.encode()).hexdigest()
        (tmp_path / "capture.jsonl").write_text(line + "\n")
        (tmp_path / "usage.jsonl").write_text(json.dumps(receipt))

    def captured():
        return list(compare_training.verified_samples(tmp_path, route, hosted.GUIDE_HASHES["reminder"]))

    write()
    with pytest.raises(ValueError, match="archive"):
        list(compare_training.verified_samples(tmp_path, route))
    assert captured()[0]["response"]["tool_calls"] == [{"id": "only"}]
    response["response"]["tool_calls"][0]["index"] = 1
    write()
    with pytest.raises(ValueError, match="order"):
        captured()
    (tmp_path / "capture.jsonl").write_text("{}\n")
    with pytest.raises(ValueError, match="archive"):
        captured()


def test_training_gate_counts_episodes_once_and_requires_three_sites():
    function = {"name": "splunk_query", "arguments": '{"query":"index=site","max_results":10}'}
    steps = [{"response": {"tool_calls": [{"function": function}]}}]
    assert compare_training.extra_limit(steps)
    assert not compare_training.extra_limit([{"response": {"tool_calls": []}}])
    function["name"] = "splunk_search"
    assert not compare_training.extra_limit(steps)
    metrics = {"eligible": 26, "by_site": dict.fromkeys(hosted.TRAIN_CASES, 9), "correct_with_invalid_limit": 3}
    arm = {"correct": 36, "eligibility": metrics}
    assert compare_training.accepts_reminder(arm)
    assert not compare_training.accepts_reminder({**arm, "correct": 35})
    for change in ({"by_site": {"cedar": 26}}, {"eligible": 25}, {"correct_with_invalid_limit": 4}):
        assert not compare_training.accepts_reminder({**arm, "eligibility": {**metrics, **change}})
    base = {"correct": 28, "eligibility": {"by_site": {"alderbrook": 4, "cedar": 5, "northstar": 2}}}
    assert compare_training.screen(base, arm)
    assert not compare_training.screen(arm, base)


def test_procedure_requires_early_summaries_and_entity_or_count_improvement():
    f = {"name": "splunk_query", "arguments": '{"query":"index=site | EventStats count"}'}
    query = {"response": {"tool_calls": [{"function": f}]}}
    empty = {"response": {"tool_calls": []}}
    assert compare_training.early_summary([empty, empty, query])
    assert not compare_training.early_summary([empty, empty, empty, query])
    f["name"] = "splunk_search"
    assert not compare_training.early_summary([query])
    candidate = {"correct": 33, "eligibility": {"early_summary": 18}, "usage": {"requests": 405}}
    pair = {"by_kind": {"entity_count": {"gained": 4, "lost": 1}}}
    base = {"usage": {"requests": 810}}
    assert compare_training.accepts_procedure(base, candidate, pair)
    for change in ({"correct": 32}, {"eligibility": {"early_summary": 17}}, {"usage": {"requests": 406}}):
        assert not compare_training.accepts_procedure(base, candidate | change, pair)
    pair["by_kind"]["entity_count"]["lost"] = 2
    assert not compare_training.accepts_procedure(base, candidate, pair)
