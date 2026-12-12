"""Replace only the first corrective actions in a fixed, reviewed practice curriculum."""

import argparse
import hashlib
import json
from pathlib import Path

import direct
import legacy
import timing

DIGESTS = {
    "parent": "7f2816852c04397f6e8be0f713d85b690ae68ed13bf8d61072d5950c8a4c1bc1",
    "early": "09fcbfdc61940662e1356ea564a6169d04dd6a9b185b184becae6a8b0877ed6d",
    "late": "fc26feb5d54d8b3e53191cea04f47621ce3c959aa587aa2366a77d4288d47a52",
}
SLOTS = {
    "early": {"alderbrook-q03": "alderbrook-q13", "northstar-q06": "cedar-q06", "northstar-q08": "cedar-q13"},
    "late": {
        "alderbrook-q03": "alderbrook-q02",
        "alderbrook-q04": "northstar-q13",
        "cedar-q07": "cedar-q11",
        "northstar-q04": "cedar-q02",
        "northstar-q06": "northstar-q05",
    },
}


def corrections(records, phase):
    for record in records:
        if record["prefix"] == "initial":
            continue
        step = record["steps"][0]
        row = record["rows"][step]
        qid = record["question"]
        if (
            record["prefix"] not in {"observation", "miss"}
            or record["tag"] != "s0-decision-train"
            or step not in (1, 2, 3)
            or step != row["step"]
            or qid != row["question"]
            or row["messages"][-2]["role"] != "tool"
            or (phase == "late" and qid not in SLOTS[phase])
        ):
            raise ValueError("Missing or unexpected student history")
        yield SLOTS[phase].get(qid, qid), row | {"source": "repair"}


def replace(rows, pairs):
    slots = {row["question"]: i for i, row in enumerate(rows) if row["source"] == "repair"}
    output = rows.copy()
    for slot, update in pairs:
        if slot not in slots:
            raise ValueError("Unknown or repeated repair slot")
        index = slots.pop(slot)
        original = rows[index]
        if original["kind"] != update["kind"] or original["tools_json"] != update["tools_json"]:
            raise ValueError("Changed task type or tools")
        for item in (original, update):
            function, _ = legacy.replay_action(item["messages"][-1])
            if function["name"] != "splunk_query":
                raise ValueError("Expected a query target")
        output[index] = update
    if direct.summarize(output) != direct.summarize(rows):
        raise ValueError("Changed training composition")
    return output


def build(parent, early, late, output):
    inputs = {"parent": parent, "early": early, "late": late}
    if {k: timing.sha(path) for k, path in inputs.items()} != DIGESTS:
        raise ValueError("Unexpected data or replay")
    rows = [json.loads(line) for line in parent.read_text().splitlines()]
    pairs = []
    for phase in ("early", "late"):
        with inputs[phase].open() as stream:
            pairs.extend(corrections(map(json.loads, stream), phase))
    result = replace(rows, pairs)
    same = sum(slot == row["question"] for slot, row in pairs)
    if same != 10 or sum(a != b for a, b in zip(rows, result, strict=True)) != 18:
        raise ValueError("Incomplete intervention")
    data = "".join(json.dumps(row) + "\n" for row in result).encode()
    report = direct.summarize(result) | {
        "inputs": DIGESTS,
        "dataset_sha256": hashlib.sha256(data).hexdigest(),
        "changed": len(pairs),
        "same_question": same,
        "questions_repaired": len({row["question"] for _, row in pairs}),
    }
    output.mkdir()
    (output / "train.jsonl").write_bytes(data)
    (output / "selection.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("parent", "early", "late", "output"):
        parser.add_argument(name, type=Path)
    build(**vars(parser.parse_args()))
