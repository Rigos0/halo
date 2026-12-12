import json

import pytest
import rows

SCENARIOS = {"Scenario: the alpha case.": "defense/Fam/alpha"}


def attempt(tag, steps, answer="yes", question="q1"):
    messages = [
        {"role": "system", "content": "Investigate the record"},
        {"role": "user", "content": f"Scenario: the alpha case. Find it (id={question})"},
    ]
    entries = []
    for index in range(steps):
        final = index == steps - 1
        function = {
            "name": "submit" if final else "bash_exec",
            "arguments": json.dumps({"answer": answer} if final else {"command": "ls"}),
        }
        call = {"id": f"c{index}", "type": "function", "function": function}
        response = {"role": "assistant", "reasoning_content": "Check the records.", "tool_calls": [call]}
        entries.append(
            {
                "tag": tag,
                "messages": messages,
                "response": response,
                "finish_reason": "tool_calls",
                "tools": [{"type": "function", "function": {"name": name}} for name in ("submit", "bash_exec")],
            }
        )
        messages = [
            *messages,
            {"role": "assistant", "tool_calls": [call]},
            {"role": "tool", "content": "data", "tool_call_id": call["id"]},
        ]
    return entries


def grade(**changes):
    return {
        "case": "defense/Fam/alpha",
        "question": "q1",
        "submitted": "yes",
        "correct": True,
        "precise": True,
        "kind": "tactic",
    } | changes


def test_shortest_complete_attempt_uses_stable_tiebreak_and_preserves_every_turn():
    entries = attempt("s0", 3) + attempt("s2", 2) + attempt("s1", 2)
    grades = {tag: [grade()] for tag in ("s0", "s1", "s2")}
    built, report = rows.build(reversed(entries), SCENARIOS, grades, lambda row: len(row["messages"]), 7)
    assert [item["tag"] for item in report["selected"]] == ["s1"]
    assert sorted(row["step"] for row in built) == [0, 1]
    assert all(row["messages"][-1]["reasoning_content"] for row in built)
    assert sum(row["messages"][-1]["tool_calls"][0]["function"]["name"] == "submit" for row in built) == 1
    assert rows.build(entries, SCENARIOS, grades, lambda row: len(row["messages"]), 7) == (built, report)
    assert len(rows.build(entries, SCENARIOS, grades, lambda row: 1, 7, per_question=2)[0]) == 4


@pytest.mark.parametrize("long_step", [0, 1])
def test_one_overlong_turn_drops_the_whole_attempt_before_selection(long_step):
    entries = attempt("s0", 2) + attempt("s1", 3)
    entries[long_step]["response"]["reasoning_content"] = "Long response"

    def count(row):
        return 17 if row["messages"][-1]["reasoning_content"] == "Long response" else 16

    built, report = rows.build(entries, SCENARIOS, {"s0": [grade()], "s1": [grade()]}, count, 16)
    assert report["dropped"] == {"over token limit": 1}
    assert [item["tag"] for item in report["selected"]] == ["s1"]
    assert len(built) == 3


@pytest.mark.parametrize(
    "changes",
    [
        {"correct": False},
        {"precise": False},
        {"case": "defense/Other/alpha"},
        {"question": "q2"},
        {"submitted": "no"},
        {"precise": None},
    ],
)
def test_only_same_tag_and_exact_pass_get_supervision(changes):
    attempts = attempt("s0", 2) + attempt("ungraded", 2)
    assert not rows.build(attempts, SCENARIOS, {"s0": [grade(**changes)]}, lambda row: 1, 10)[0]


def test_ambiguous_or_unplaced_grades_are_rejected():
    with pytest.raises(ValueError, match="Duplicate grade"):
        rows.passed([grade(), grade()])
    with pytest.raises(ValueError, match="Unknown or ambiguous"):
        rows.build(attempt("s0", 1), {}, {"s0": [grade()]}, lambda row: 1, 10)


@pytest.mark.parametrize(
    "defect", ["interrupted", "duplicate", "missing", "malformed", "wrong_id", "empty", "wrong_tool"]
)
def test_broken_chains_leave_no_orphan_rows(defect):
    entries = attempt("s0", 3)
    if defect == "interrupted":
        entries[-1]["finish_reason"] = "length"
    if defect == "duplicate":
        entries.append(entries[-1])
    if defect == "missing":
        del entries[1]
    if defect == "malformed":
        entries[-1]["response"]["tool_calls"][0]["function"]["arguments"] = "["
    if defect == "wrong_id":
        entries[-1]["messages"][-1]["tool_call_id"] = "wrong"
    if defect == "empty":
        entries[1]["response"]["reasoning_content"] = ""
    if defect == "wrong_tool":
        entries[-1]["response"]["tool_calls"][0]["function"]["name"] = "submit_other"
    assert not rows.build(entries, SCENARIOS, {"s0": [grade()]}, lambda row: 1, 10)[0]


@pytest.mark.parametrize("defect", ["missing", "reordered", "outside", "duplicate", "changed", "bad_submit"])
def test_parallel_turns_require_every_matching_observation(defect):
    entries = attempt("sample", 2)
    calls = entries[0]["response"]["tool_calls"]
    calls.append({**calls[0], "id": "second"})
    following = entries[1]["messages"]
    following[-2]["tool_calls"] = [dict(call) for call in calls]
    following.append({"role": "tool", "content": "other", "tool_call_id": "second"})

    def allowed(step, function, content):
        return step == 0 and function["name"] == "bash_exec" and content in {"data", "other"}

    assert not rows.normalize_attempt(entries, grade(), allowed)[0]
    complete, reason = rows.normalize_attempt(entries, grade(), allowed, parallel=True)
    assert not reason and len(complete) == 2
    assert [call["id"] for call in complete[0]["messages"][-1]["tool_calls"]] == ["c0", "second"]
    if defect == "missing":
        following.pop()
    if defect == "reordered":
        following[-1], following[-2] = following[-2], following[-1]
    if defect == "outside":
        following[-1]["content"] = "unexpected"
    if defect == "duplicate":
        calls[-1]["id"] = following[-3]["tool_calls"][-1]["id"] = following[-1]["tool_call_id"] = "c0"
    if defect == "changed":
        following[-3]["tool_calls"][-1]["function"] = {"name": "other", "arguments": "{}"}
    if defect == "bad_submit":
        entries[-1]["response"]["tool_calls"].append(calls[-1])
    assert not rows.normalize_attempt(entries, grade(), allowed, parallel=True)[0]


def test_cross_index_results_are_not_training_examples():
    case = "cloud-data-exfil"
    search = {"name": "splunk_search", "arguments": '{"keywords":"audit"}'}
    text = "--- Result 1 ---\n  _time: 2026-10-13 18:02:06.000 UTC"
    assert rows.in_scope(case, search, text)
    assert not rows.in_scope(case, search, text + "\n--- Result 2 ---\n  _time: 2026-06-09")
    assert not rows.in_scope(case, search, text + "\n--- Result 2 ---")
    query = {"name": "splunk_query", "arguments": '{"query":"index=cloud OR index=*"}'}
    assert not rows.in_scope(case, query, "")
