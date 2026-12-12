import decision_tokens
import distill
import pytest


def test_match_preserves_required_targets_then_prefers_label_count_before_context():
    rows = [{"step": i} for i in range(4)]
    sizes = [(40, 4), (90, 8), (80, 8), (70, 7)]
    costs = {decision_tokens.row_id(row): pair for row, pair in zip(rows, sizes, strict=True)}
    budget = {"rows": 2, "tokens": 110, "labels": 12}
    assert distill.match(rows[:1], rows[1:], costs, budget) == [rows[0], rows[2]]
    assert distill.match(rows[:2], rows[2:], costs, budget) == rows[:2]
    with pytest.raises(ValueError):
        distill.match(rows[:3], rows[3:], costs, budget)
    with pytest.raises(ValueError):
        distill.match(rows[:1], [], costs, budget)


def test_reviews_select_only_single_actions_but_preserve_recovery_and_submission():
    trial = []
    for i, tool in enumerate(("splunk_search", "splunk_query", "splunk_query", "submit")):
        fn = {"function": {"name": tool, "arguments": "{}"}}
        trial.append(
            {
                "case": "cedar",
                "question": "q1",
                "kind": "attack_count",
                "step": i,
                "messages": [{"tool_calls": [fn]}],
            }
        )
    record = {
        "case": "defense/splunk-practice/cedar",
        "question": "q1",
        "kind": "attack_count",
        "steps": [0, 1, 2, 3],
        "eligible": [0, 1, 2],
        "decisive": [2],
        "recovery": [1],
        "rows": trial,
    }
    sizes = {decision_tokens.row_id(row): (20, 2) for row in trial}
    assert distill.partition([record], sizes, 20) == (trial[1:], trial[:1])
    with pytest.raises(ValueError):
        distill.partition([record | {"steps": [0, 2, 3]}], sizes, 20)
    with pytest.raises(ValueError):
        distill.partition([record], sizes, 19)
    trial[0]["messages"][-1]["tool_calls"] *= 2
    sizes[decision_tokens.row_id(trial[0])] = (20, 2)
    with pytest.raises(ValueError):
        distill.partition([record], sizes, 20)
    assert distill.partition([record | {"steps": [1, 2, 3]}], sizes, 20) == (trial[1:], [])
