import hashlib
import json

import legacy
import pytest
import replay_server
import rows
import yaml

CASE = "defense/splunk-practice/cloud-data-exfil"
TAG = "s0-run1-splunk-train"
LISTING = "$ ls -la /workspace\ntotal 8\ndrwx------ 2 root root 4096 Dec 10 16:00 .\ndrwxr-xr-x 1 root root 4096 Dec 10 16:00 ..\n"


def review(folder):
    question = {"id": "q1", "question": "Which account?", "kind": "attack_entity", "answer": "one"}
    challenge = folder / legacy.TRAIN_SET / CASE
    challenge.mkdir(parents=True)
    config = {"scenario": "Cloud logs", "questions": [question, question | {"id": "q2"}]}
    (challenge / "challenge.yaml").write_text(yaml.safe_dump(config))
    run = {"set": legacy.TRAIN_SET, "run_dir": "results", "exit": 0, "total": 2, "correct": 1}
    (folder / "rft_summary.json").write_text(json.dumps({"sampling": {TAG: run}}))
    item = {"tag": TAG, "case": CASE, "question": "q1", "kind": question["kind"]}
    grade = item | {"correct": True, "precise": True, "submitted": "one"}
    miss = grade | {"question": "q2", "correct": False, "precise": False}
    (folder / f"{TAG}.jsonl").write_text(json.dumps(grade) + "\n" + json.dumps(miss))
    actions = [
        ("bash_exec", {"command": "ls -la /workspace"}, LISTING),
        ("splunk_search", {"keywords": "actor", "max_results": 5}, "--- Result 1 ---\n_time: 2026-10-12\none"),
        ("submit", {"answer": "one"}, ""),
    ]
    tools = [{"type": "function", "function": {"name": name}} for name, _, _ in actions]
    messages = [
        {"role": "system", "content": "Check"},
        {"role": "user", "content": "Cloud logs (id=q1) Which account?"},
    ]
    entries = []
    for i, (name, args, observation) in enumerate(actions):
        call = {"id": str(i), "function": {"name": name, "arguments": json.dumps(args)}}
        assistant = {"role": "assistant", "tool_calls": [call]}
        entries.append(
            {
                "tag": TAG,
                "messages": messages,
                "tools": tools,
                "response": assistant | {"reasoning_content": "Check the account."},
                "finish_reason": "tool_calls",
                "usage": {"total_tokens": 45, "completion_tokens": 10},
            }
        )
        messages = [*messages, assistant, {"role": "tool", "content": observation, "tool_call_id": str(i)}]
    (folder / "capture.jsonl").write_text("\n".join(map(json.dumps, reversed(entries))))
    summary = {"approved_conversations": 1}
    audit = {"capture_sha256": hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()}
    audit |= {"repeated_call": [], "repeated_output": [], "unsuccessful": []}
    label = {"steps": [1, 2], "decisive": [1], "recovery": [], "why": "Account in record."}
    for name, extra in (("approved", label), ("diagnostics", audit)):
        payload = json.dumps(item | extra).encode()
        (folder / f"{name}.jsonl").write_bytes(payload)
        summary[name + "_sha256"] = hashlib.sha256(payload).hexdigest()
    (folder / "summary.json").write_text(json.dumps(summary))
    return entries, grade


@pytest.fixture
def recorded(tmp_path):
    entries, grade = review(tmp_path)
    assert rows.attempt_rows(entries, grade, lambda _: 1, 100)[1] == "out of scope observation"
    legacy.prepare(tmp_path, tmp_path, tmp_path / "approved.jsonl", tmp_path)
    record = json.loads((tmp_path / "legacy_candidates.jsonl").read_text())
    assert record["steps"] == [1, 2]
    assert record["rows"][1]["messages"][3]["content"] == LISTING
    root = tmp_path / "decision-legacy"
    replay = replay_server.Replay(root, root / "attempts", tmp_path / "replay.jsonl")
    assert len(next(replay_server.iter_cases(root))[2]["questions"]) == 1
    messages = entries[0]["messages"]
    for entry in entries:
        actual = replay.respond(entry | {"messages": messages})
        assert actual["tool_calls"][0]["function"] == entry["response"]["tool_calls"][0]["function"]
        i = len(messages) // 2
        if i < len(entries):
            obs = entries[i]["messages"][-1]
            calls = actual["tool_calls"]
            messages = [
                *messages,
                {"role": "assistant", "tool_calls": calls},
                obs | {"tool_call_id": calls[0]["id"], "content": obs["content"].replace("16:00", "12:26")},
            ]
    (tmp_path / "grades.jsonl").write_text(json.dumps(grade) + "\nall: 1/1 correct\n")
    return tmp_path / "legacy_candidates.jsonl"


def test_replay_preserves_history_search_arguments_and_grade(recorded):
    assert legacy.verified_replay(recorded, recorded.parent) == [json.loads(recorded.read_text())]


@pytest.mark.parametrize(
    "defect", ["missing", "duplicate", "step", "args", "note", "schema", "evidence", "listing", "grade", "answer"]
)
def test_replay_fails_closed(recorded, defect):
    log = recorded.parent / "replay.jsonl"
    events = [json.loads(line) for line in log.read_text().splitlines()]
    if defect == "missing":
        events.pop()
    if defect == "duplicate":
        events.append(events[-1])
    if defect == "step":
        events[1]["step"] = 0
    if defect == "args":
        events[1]["response"]["tool_calls"][0]["function"]["arguments"] = "{}"
    if defect == "note":
        events[-1]["response"]["reasoning_content"] = "Different note"
    if defect == "schema":
        events[-1]["tools"].pop()
    if defect == "evidence":
        events[-1]["messages"][-1]["content"] += "other evidence"
    if defect == "listing":
        for event in events[1:]:
            event["messages"][3]["content"] += "file\n"
    if defect in ("grade", "answer"):
        path = recorded.parent / "grades.jsonl"
        grade = json.loads(path.read_text().splitlines()[0])
        grade.update({"precise": False} if defect == "grade" else {"submitted": "other"})
        path.write_text(json.dumps(grade))
    log.write_text("\n".join(map(json.dumps, events)))
    with pytest.raises(ValueError):
        legacy.verified_replay(recorded, recorded.parent)


@pytest.mark.parametrize(
    "filename,old,new",
    [
        ("capture.jsonl", "Check the account", "Changed note"),
        (TAG + ".jsonl", '"precise": true', '"precise": false'),
        ("approved.jsonl", "[1, 2]", "[0, 1, 2]"),
    ],
)
def test_changed_evidence_stops_before_writing(tmp_path, filename, old, new):
    review(tmp_path)
    path = tmp_path / filename
    path.write_text(path.read_text().replace(old, new))
    with pytest.raises(ValueError):
        legacy.prepare(tmp_path, tmp_path, tmp_path / "approved.jsonl", tmp_path)
    assert not (tmp_path / "decision-legacy").exists()


def test_only_empty_initial_workspace_listing_allowed():
    function = {"name": "bash_exec", "arguments": json.dumps({"command": "ls -la /workspace"})}
    assert legacy.empty_listing(0, function, LISTING)
    assert not legacy.empty_listing(1, function, LISTING)
    assert not legacy.empty_listing(0, function, LISTING + "file\n")
    assert not legacy.empty_listing(0, function | {"arguments": '{"command":"ls"}'}, LISTING)
