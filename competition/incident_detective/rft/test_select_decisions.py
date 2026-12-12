import json
from dataclasses import replace

import decision_tokens
import pytest
import select_decisions as selector


def fixture():
    sites = ["northstar", "alderbrook", "cedar", "cloud-data-exfil", "paws-yarn-ball"]
    kinds = ["attack_entity", "attack_count", "attack_timing"]
    return [
        selector.Choice(
            i,
            sites[i % 5],
            f"q{i}",
            kinds[i % 3] if i > 1 else "background",
            ((1 if i > 7 else 0), 3, 5) if i else (0, 1),
            550,
            22700,
            int(1 < i <= 13),
            "empty_directory" if 14 <= i < 17 else "observation" if 17 <= i < 20 else None,
        )
        for i in range(31)
    ]


def test_decision_budget_and_one_attempt_per_question():
    data = fixture()
    alternate = replace(data[1], labels=1150, record=32)
    assert selector.choose([*data, alternate], 92, 17050, 703700) == data
    with pytest.raises(ValueError, match="constraints"):
        selector.choose([*data[:-1], alternate], 92, 17050, 703700)
    with pytest.raises(ValueError, match="constraints"):
        selector.choose(data, 92, 20000, 703700)


def test_control_rows_retain_their_positions_and_bytes():
    retained = b'{ "case" : "windows" }\n'
    original = [b'{"case": "cloud-data-exfil"}\n', retained, b'{"case": "paws-yarn-ball"}\n']
    new = [{"case": "cedar"}, {"case": "alderbrook"}]
    lines = selector.replace_splunk(original, new, 42).splitlines(keepends=True)
    assert lines[1] == retained
    assert {json.loads(lines[i])["case"] for i in (0, 2)} == {"cedar", "alderbrook"}
    with pytest.raises(ValueError, match="replacement"):
        selector.replace_splunk(original, new[:1], 42)


def test_unselected_context_steps_still_have_to_fit():
    trial = []
    for i, tool in enumerate(("splunk_search", "splunk_query", "submit")):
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
    candidate = {
        "case": "defense/splunk-practice/cedar",
        "question": "q1",
        "kind": "attack_count",
        "steps": [1, 2],
        "decisive": [1],
        "recovery": [1],
        "rows": trial,
    }
    sizes = {decision_tokens.row_id(row): [300, 30] for row in trial}
    config = {"max_length": 1000}
    assert [option.steps for option in selector.options([candidate], sizes, config, 1000)] == [(1, 2)]
    sizes[decision_tokens.row_id(trial[0])] = [1001, 30]
    assert not list(selector.options([candidate], sizes, config, 1000))
