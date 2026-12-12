import json

import decision_tokens
import fresh
import pytest


@pytest.mark.parametrize(
    ("query", "accepted"),
    [
        ("index=cedar | stats count", True),
        ("sourcetype=zeek:ssl | stats count", True),
        ('index="cedar" [search index=cedar | fields uid]', True),
        ("index=cedar OR index=alderbrook", False),
        ("index=cedar* | stats count", False),
        ("index=cedar [search index=* | fields uid]", False),
        ("index=cedar [search sourcetype=zeek:dns]", False),
        ("index=cedar | outputlookup file", False),
        ("index IN (cedar, juniper)", False),
    ],
)
def test_scoped_queries(query, accepted):
    call = {"name": "splunk_query", "arguments": json.dumps({"query": query})}
    assert fresh.scoped("cedar", 1, call, "data") == accepted
    assert not fresh.scoped("juniper", 1, call, "data")


def test_only_new_successful_steps_and_grounded_submission(tmp_path):
    def row(query, previous=""):
        call = {"name": "splunk_query", "arguments": json.dumps({"query": query})}
        return {"messages": [{"content": previous}, {"tool_calls": [{"function": call}]}]}

    found = "Found 1 results:\n--- Result 1 ---\n  count: 15"
    attempt = [
        row("first"),
        row("second", "No results found."),
        row("second", found),
        row("third", found),
        row("submit", found),
    ]
    eligible, failed = fresh.diagnostics(attempt)
    assert eligible == [1] and failed == [0]
    review = {"tag": "s0", "question": "q1", "capture_sha256": "hash"}
    candidate = review | {"rows": attempt, "eligible": eligible, "misses": failed}
    item = review | {"why": "The search counted the matching rows.", "steps": [1, 4], "decisive": [1], "recovery": [1]}
    path = tmp_path / "verified.jsonl"
    path.write_text(json.dumps(item))
    assert fresh.reviewed([candidate], path)[0]["steps"] == [1, 4]
    for change in (
        {"steps": [0, 1, 4]},
        {"steps": [1, 2, 4]},
        {"steps": [1, 3, 4]},
        {"steps": [1]},
        {"decisive": []},
        {"capture_sha256": "changed"},
        {"recovery": [3]},
    ):
        path.write_text(json.dumps(item | change))
        with pytest.raises(ValueError):
            fresh.reviewed([candidate], path)


def test_token_measurement_masks_history_and_deduplicates():
    class Labels(list):
        def tolist(self):
            return list(self)

    row = {"input_ids": [1, 2, 3]}
    labels = {"labels": [Labels([-100, 2, 3])]}
    assert decision_tokens.measure([row, row], lambda x: x, lambda _: labels) == {decision_tokens.row_id(row): [3, 2]}
    with pytest.raises(ValueError, match="mask"):
        decision_tokens.measure([row], lambda x: x, lambda _: {"labels": [Labels([1, 2, 3])]})
