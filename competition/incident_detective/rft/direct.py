"""Build the direct-query experiment from pinned, evidence-checked practice replays."""

import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path

import legacy
import timing

DIGESTS = {
    "open": "112b4baa736514bd979972f0b7d515b32a727c624d43ab4d8a274ac6afe30cd0",
    "repair": "65e61b0fbd101fc2d831c60f61254736a7ab5e493146dafb7554cb080b0ba5bc",
    "hard": "a58679e9a7ee3e129c59dc1dbdbe165c4e7dc77b987ded667209eeec0c52d575",
    "time": "4a4b8a7923640ae36b5342b34f42ac2fdfdd91a5238b6524ca5df5b941ea269a",
    "background": "eef7e4ce131c04458c6fde115601d81713d38a7b8ca379eb2a3a0b9560274cfa",
    "control": "e0a33ad47c388478693bc5b9dc4f93a217c3657eb7049d7e34a3cb9a049f15d6",
}


def repair_steps(record):
    if record["prefix"] not in {"miss", "empty_directory"}:
        return []
    step = record["steps"][0]
    row = record["rows"][step]
    if step < 1 or row["messages"][-2]["role"] != "tool":
        raise ValueError("Expected the student's observation before the correction")
    fn, _ = legacy.replay_action(row["messages"][-1])
    if fn["name"] != "splunk_query":
        raise ValueError("Expected a query after the unsuccessful attempt")
    return [step]


def select(records):
    for group, items in records.items():
        for item in items:
            if group == "background" and item["kind"] != "background":
                continue
            if group == "time" and (item["kind"] != "attack_timing" or not item["question"].startswith("cloud-")):
                raise ValueError("Only Cloud timestamps can enter the fit")
            steps = repair_steps(item) if group == "repair" else item["steps"]
            for i in steps:
                row = item["rows"][i]
                if row["step"] != i or row["question"] != item["question"]:
                    raise ValueError("Training turn differs from its reviewed attempt")
                fn, _ = legacy.replay_action(row["messages"][-1])
                if fn["name"] not in {"splunk_query", "splunk_search", "submit"}:
                    raise ValueError("Unexpected action in a Splunk training target")
                yield row | {"source": group}


def summarize(data):
    sources = Counter()
    tools = Counter()
    openings = Counter()
    questions = {}
    finished = set()
    prefixes = set()
    for row in data:
        fn, _ = legacy.replay_action(row["messages"][-1])
        qid = row["case"], row["question"]
        prompt = json.dumps(row["messages"][:-1], sort_keys=True)
        if prompt in prefixes or questions.setdefault(qid, row["kind"]) != row["kind"]:
            raise ValueError("Repeated prefix or inconsistent question kind")
        if fn["name"] == "submit":
            if qid in finished:
                raise ValueError("Repeated submission")
            finished.add(qid)
        prefixes.add(prompt)
        sources[row["source"]] += 1
        tools[fn["name"]] += 1
        if row["step"] == 0:
            openings[fn["name"]] += 1
    if finished != questions.keys():
        raise ValueError("Every training question needs a verified closing")
    return {
        "rows": len(data),
        "sources": dict(sources),
        "actions": dict(tools),
        "openings": dict(openings),
        "questions": len(questions),
        "kinds": dict(Counter(questions.values())),
    }


def build(control, opening, repair, hard, time, background, output):
    replays = {"hard": hard, "time": time, "background": background}
    inputs = {"control": control, "open": opening, "repair": repair, **{k: path for k, (path, _) in replays.items()}}
    if {k: timing.sha(path) for k, path in inputs.items()} != DIGESTS:
        raise ValueError("Unexpected training source")
    records = {k: [json.loads(line) for line in inputs[k].read_text().splitlines()] for k in ("open", "repair")}
    for tag, (source, replay) in replays.items():
        records[tag] = legacy.verified_replay(source, replay)
    data = list(select(records))
    with control.open() as stream:
        windows = [row for row in map(json.loads, stream) if row["kind"] in {"event_id", "chain_entity"}]
    if len(windows) != 45:
        raise ValueError("Expected the original Windows control")
    data.extend(windows)
    random.Random(42).shuffle(data)
    report = summarize(data)
    if report["sources"] != {"open": 126, "repair": 30, "hard": 90, "time": 11, "background": 39, "rft": 45}:
        raise ValueError("Incomplete curriculum")
    dataset = "".join(json.dumps(row) + "\n" for row in data).encode()
    report["dataset_sha256"] = hashlib.sha256(dataset).hexdigest()
    report["inputs"] = DIGESTS
    report["replays"] = {k: folder.name for k, (_, folder) in replays.items()}
    output.mkdir()
    (output / "selection.json").write_text(json.dumps(report, indent=2) + "\n")
    (output / "train.jsonl").write_bytes(dataset)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "opening", "repair", "output"):
        parser.add_argument(name, type=Path)
    for name in ("hard", "time", "background"):
        parser.add_argument("--" + name, type=Path, nargs=2, metavar=("CANDIDATES", "REPLAY"), required=True)
    build(**vars(parser.parse_args()))
