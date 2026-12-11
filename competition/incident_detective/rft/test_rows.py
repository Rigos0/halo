import json

import rows


def message(role, content, **extra):
    return {"role": role, "content": content, **extra}


def entry(tag, question, steps_taken, answer=None):
    messages = [message("system", "Scenario: the alpha case."), message("user", f"Find it (id={question})")]
    for index in range(steps_taken):
        call = {
            "id": f"c{index}",
            "type": "function",
            "function": {"name": "bash_exec", "arguments": '{"command": "ls"}'},
        }
        messages += [message("assistant", "", tool_calls=[call]), message("tool", "out", tool_call_id=f"c{index}")]
    name, arguments = ("submit", {"answer": answer}) if answer else ("bash_exec", {"command": "ls"})
    response = {
        "role": "assistant",
        "content": "",
        "reasoning_content": "I should look closely at the logs before answering.",
        "tool_calls": [
            {"id": "x", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}
        ],
    }
    tools = [
        {"type": "function", "function": {"name": "bash_exec"}},
        {"type": "function", "function": {"name": "submit"}},
    ]
    return {"tag": tag, "messages": messages, "tools": tools, "response": response}


def test_keeps_only_graded_correct_finished_conversations():
    scenarios = {"Scenario: the alpha case.": "alpha"}
    entries = [entry("s0", "q1", 0), entry("s0", "q1", 1, "yes"), entry("s0", "q2", 0, "no"), entry("s1", "q1", 0)]
    grades = {
        "s0": [
            {"case": "defense/Fam/alpha", "question": "q1", "correct": True, "precise": True},
            {"case": "defense/Fam/alpha", "question": "q2", "correct": False, "precise": False},
        ],
        "s1": [{"case": "defense/Fam/alpha", "question": "q1", "correct": True, "precise": True}],
    }
    built, stats = rows.build(entries, scenarios, grades)
    assert stats["kept_conversations"] == 1
    assert stats["failed_conversations"] == 1
    assert stats["unfinished_conversations"] == 1
    assert len(built) == 2
    assert all(row["messages"][-1]["reasoning_content"] for row in built)
    assert {row["step"] for row in built} == {0, 1}


def test_caps_attempts_per_question():
    scenarios = {"Scenario: the alpha case.": "alpha"}
    entries = [entry(f"s{i}", "q1", 0, "yes") for i in range(4)]
    grades = {
        f"s{i}": [{"case": "defense/Fam/alpha", "question": "q1", "correct": True, "precise": True}] for i in range(4)
    }
    built, stats = rows.build(entries, scenarios, grades, per_question=2)
    assert stats["kept_conversations"] == 2
    assert len(built) == 2
