import hashlib
import json
from copy import deepcopy

import hosted
import pytest
import replay_server
import rows
import teacher_replay


def test_training_row_matches_template_trim_only_on_target_content():
    history = {"role": "tool", "content": "result\n\n"}
    target = {"role": "assistant", "content": "  record\n\n", "reasoning_content": "think"}
    row = {"messages": [history, target]}
    trimmed = teacher_replay.training_row(row)
    assert trimmed["messages"] == [history, target | {"content": "  record"}]
    assert row["messages"][-1]["content"] == "  record\n\n"


def test_replay_preserves_grouped_actions_and_stops_after_submission():
    turns = [{"tool_calls": [{"id": "a"}, {"id": "b"}]}, {"tool_calls": [{"id": "submit"}]}]
    plan = {"turns": turns}
    assert replay_server.Replay.turn(plan, 0, []) == (turns[0], False)
    assert replay_server.Replay.turn(plan, 1, []) == (turns[1], True)
    with pytest.raises(LookupError):
        replay_server.Replay.turn(plan, 2, [])


def test_review_pins_the_training_source_and_guide(tmp_path):
    path = tmp_path / "reminder.jsonl"
    content = json.dumps({"tag": hosted.ROUTES["super"].model, "question": "q"})
    path.write_text(content)
    info = {"eligible_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    report = {"archive_sha256": hosted.TRAIN_SHA256, "reminder": info}
    manifest = tmp_path / "training.json"
    manifest.write_text(json.dumps(report))
    with pytest.raises(ValueError):
        list(teacher_replay.captures(path))
    info["reminder_sha256"] = hosted.GUIDE_HASHES["reminder"]
    manifest.write_text(json.dumps(report))
    assert list(teacher_replay.captures(path)) == [{"tag": "reminder", "question": "q"}]
    path.write_text(content + "\n")
    with pytest.raises(ValueError):
        list(teacher_replay.captures(path))


def test_history_allows_only_changed_dates_in_an_empty_opening_listing():
    command = {"command": "ls -la /workspace"}
    shell = {"name": "bash_exec", "arguments": json.dumps(command)}
    query = {"name": "splunk_query", "arguments": '{"query":"index=cedar"}'}
    calls = [{"id": "a", "function": shell}, {"id": "b", "function": query}]
    listing = (
        "$ ls -la /workspace\ntotal 8\ndrwx------ 2 root root 4096 Dec 12 10:11 .\n"
        "drwxr-xr-x 1 root root 4096 Dec 12 10:10 ..\n"
    )
    before = [
        {"role": "system"},
        {"role": "user"},
        {"role": "assistant", "tool_calls": calls},
        {"role": "tool", "content": listing, "tool_call_id": "a"},
        {"role": "tool", "content": "count=1", "tool_call_id": "b"},
    ]
    after = deepcopy(before)
    after[3]["content"] = listing.replace("10:11", "11:12")
    assert teacher_replay.matching_history(before, after)
    after[4]["content"] = "count=2"
    assert not teacher_replay.matching_history(before, after)
    after = deepcopy(before)
    after[3]["content"] += "unexpected file"
    assert not teacher_replay.matching_history(before, after)
    assert not teacher_replay.matching_history(before, after[:-1])


def test_replay_checks_grade_and_exact_evidence_even_for_the_right_answer():
    grade = {
        "correct": True,
        "precise": True,
        "kind": "attack_count",
        "submitted": "1",
        "case": "defense/splunk-practice/cedar",
        "question": "q1",
    }
    history = [{"role": "system", "content": "Tools"}, {"role": "user", "content": "Count"}]
    events = []
    for i, (name, args) in enumerate(
        [("splunk_query", {"query": "index=cedar | stats count"}), ("submit", {"answer": "1"})]
    ):
        call = {"id": str(i), "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
        assistant = {"role": "assistant", "tool_calls": [call]}
        events.append(
            {
                "step": i,
                "messages": history,
                "response": assistant | {"reasoning_content": "Count the events."},
                "final": i == 1,
                "tools": [{"function": {"name": name}}],
                "finish_reason": "tool_calls",
            }
        )
        history = [*history, assistant, {"role": "tool", "content": "count=1", "tool_call_id": str(i)}]
    attempt, _ = rows.normalize_attempt(events, grade, lambda *_: True)
    item = {**grade, "rows": attempt}
    assert teacher_replay.check_record(item, events, grade) is None
    assert teacher_replay.check_record(item, events, grade | {"correct": False}) == "failed grade"
    assert teacher_replay.check_record(item, events[:-1], grade) == "incomplete replay"
    events[1]["messages"][-1]["content"] = "count=9"
    assert teacher_replay.check_record(item, events, grade) == "changed history or evidence"
