import json
from copy import deepcopy

import contrast
import pytest


def casebook():
    first = {
        "query": "index=elmhurst sourcetype=service:read ticket=Q5 | stats count BY host",
        "note": "Check the ticket's host.",
        "expect": [{"host": "alpha", "count": "4"}],
    }
    return [
        {
            "id": f"elmhurst-00{i}",
            "pair": "elmhurst-p01",
            "kind": "count",
            "skill": "grain",
            "question": f"For the host on Q5 how many different {field}s appear?",
            "answer": answer,
            "distinction": f"Count distinct {field}s.",
            "steps": [
                deepcopy(first),
                {
                    "query": f'index=elmhurst sourcetype=service:read host="alpha" | stats dc({field}) AS total',
                    "note": f"Count distinct {field}s for the host, dropping the ticket filter.",
                    "expect": [{"total": answer}],
                },
            ],
            "closing": "The last result counts unique values for that host.",
        }
        for i, (field, answer) in enumerate([("user", "8"), ("job", "13")], 1)
    ]


def transcript(task):
    q = task["id"]
    grade = {
        "case": "defense/splunk-practice/elmhurst",
        "kind": "attack_count",
        "question": q,
        "submitted": task["answer"],
        "correct": True,
        "precise": True,
    }
    messages = [
        {"role": "system", "content": "Investigate the record."},
        {"role": "user", "content": f"(id={q})\n\n{task['question']}\n\n**Answer type:** integer"},
    ]
    events = []
    tools = [{"type": "function", "function": {"name": name}} for name in ("submit", "splunk_query")]
    for j, step in enumerate([*task["steps"], {"note": task["closing"]}]):
        final = "query" not in step
        args = {"answer": task["answer"]} if final else {"query": step["query"]}
        fn = {"name": "submit" if final else "splunk_query", "arguments": json.dumps(args)}
        call = {"id": f"c{j}", "type": "function", "function": fn}
        reply = {"role": "assistant", "tool_calls": [call]}
        response = reply | {"reasoning_content": step["note"]}
        events.append(
            {"question": q, "messages": messages, "response": response, "final": final, "step": j, "tools": tools}
        )
        if not final:
            content = "Found 1 result:\n--- Result 1 ---\n"
            content += "\n".join(f"  {field}: {v}" for field, v in step["expect"][0].items())
            messages = [*messages, reply, {"role": "tool", "content": content, "tool_call_id": call["id"]}]
    return events, grade


def test_practice_only_uses_the_declared_source_and_scoped_references(tmp_path):
    source = tmp_path / "elmhurst"
    streams = source / "events"
    streams.mkdir(parents=True)
    (source / "scenario.txt").write_text("Search index=elmhurst for the shift.")
    (source / "cases.jsonl").write_text("".join(json.dumps(q) + "\n" for q in casebook()))
    (streams / "service__read.jsonl").write_text('{"ts":1704067200}\n')
    files, references, paths = contrast.practice(source, tmp_path / "prepared")
    assert set(files) == {("elmhurst", "service:read")}
    assert [r["answer"] for r in references] == ["8", "13"]
    assert all(r["query"].endswith("| rename total AS answer | table answer") for r in references)
    assert len(paths) == 1
    with pytest.raises(ValueError):
        contrast.practice(tmp_path / "elsewhere", tmp_path / "unused")


@pytest.mark.parametrize("change", [{"answer": "8"}, {"skill": "other"}, {"kind": "entity"}, {"question": "Why 8?"}])
def test_pair_requires_two_compatible_distinct_unsuggested_answers(change):
    left, right = casebook()
    with pytest.raises(ValueError):
        contrast.pairs_for([left, right | change], "elmhurst")
    with pytest.raises(ValueError):
        contrast.pairs_for([left], "elmhurst")


@pytest.mark.parametrize(
    "tail",
    (
        "sourcetype=service:read OR index=other | stats count",
        "sourcetype=other | stats count",
        "sourcetype=service:read [ search value=1 ] | stats count",
        "sourcetype=service:read | collect index=elmhurst",
        "sourcetype=service:read | outputlookup tmp",
        "sourcetype=service:read | stats count |",
        'sourcetype=service:read "unclosed | stats count',
    ),
)
def test_rejects_unscoped_or_unsupported_practice_actions(tail):
    with pytest.raises(ValueError):
        contrast.validate_query("index=elmhurst " + tail, "elmhurst", {"service:read"})


def test_disjoint_or_repeated_rows_and_truncated_results_are_not_proof():
    view = "Found 2 results:\n--- Result 1 ---\n  client: A\n  jobs: 5\n--- Result 2 ---\n  client: B\n  jobs: 3"
    assert contrast.supports(view, [{"client": "B", "jobs": "3"}, {"client": "A"}], False)
    assert not contrast.supports(view, [{"client": "B", "jobs": "5"}], False)
    assert not contrast.supports(view, [{"client": "A"}, {"client": "A"}], False)
    assert not contrast.supports(view, [{"client": "B"}], True)
    assert not contrast.displayed_rows(view.replace("2 results", "3 results"))
    assert not contrast.displayed_rows(view + "\n... [truncated]")
    assert not contrast.displayed_rows(view + "\n  jobs: 3")


def test_exact_grade_cannot_replace_the_evidence_or_the_question():
    task = casebook()[0]
    events, grade = transcript(task)
    rows, reason = contrast.checked_turns(task, events, grade)
    assert not reason and [r["step"] for r in rows] == [0, 1, 2]
    assert contrast.checked_turns(task, events, grade | {"precise": False}) == ([], "grade")
    with pytest.raises(ValueError, match="Question"):
        contrast.checked_turns(task | {"question": "Q5"}, events, grade)
    with pytest.raises(ValueError, match="turn order"):
        contrast.checked_turns(task, events[::-1], grade)
    events[-1]["messages"][-1]["content"] += "\n  extra: 1"
    assert contrast.checked_turns(task, events, grade) == ([], "unsupported step 2")
    events[1]["messages"][-1]["tool_call_id"] = "alien"
    with pytest.raises(ValueError, match="history"):
        contrast.checked_turns(task, events, grade)


def test_never_use_a_literal_answer_as_a_search_target():
    task = casebook()[0]
    task["steps"][0]["note"] = "I expect 8."
    with pytest.raises(ValueError, match="Answer in"):
        contrast.check_guide(task, "elmhurst", {"service:read"})
