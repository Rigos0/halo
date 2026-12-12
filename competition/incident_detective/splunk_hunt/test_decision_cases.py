import hashlib
import json
import re
import sqlite3
from contextlib import closing

import pytest
import yaml

if __package__:
    from . import decision_cases as cases
    from . import decision_index
else:
    import decision_cases as cases
    import decision_index


@pytest.fixture
def db():
    with closing(sqlite3.connect(":memory:")) as connection:
        yield connection


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "input/juniper"
    scenario, seed = cases.SCENARIOS["juniper"]
    manifest = {
        "scenario": scenario,
        "generation_seed": seed,
        "evidenceforge_version": "3.0.0",
        "output_target": "splunk",
        "files": {},
    }
    sources = {
        "a/conn": {"ts": 1704067205, "sensor": "stale"},
        "b/conn": {"ts": 1704067201.999999},
        "a/dns": {"ts": 1704067200},
        "a/ssl": {"ts": 1704067203},
        "b/http": {"ts": 1704067202, "host": "portal.example"},
        "b/ecar": {"object": "PROCESS"},
    }
    for name, row in sources.items():
        path = root / f"data/{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(row) + "\n")
        manifest["files"][str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    (root / "GENERATION_MANIFEST.json").write_text(json.dumps(manifest))
    return root


def test_casebook_splits_and_scoped_queries(bundle, tmp_path, db):
    cases.load_events(bundle, "juniper", tmp_path / "events", db)
    used = set()
    for split, expected in (("train", {"northstar", "alderbrook", "cedar"}), ("transfer", {"juniper"})):
        book = yaml.safe_load((cases.CASEBOOK / f"{split}.yaml").read_text())
        rules = yaml.safe_load((cases.CASEBOOK / f"{split}_rules.yaml").read_text())
        assert set(book) == expected == decision_index.INDEXES[split]
        assert used.isdisjoint(rules)
        used.update(rules)
        assert set(rules) == {item["rule"] for group in book.values() for item in group}
        checks = []
        for org, group in book.items():
            assert group
            for item in group:
                assert item["author"].strip()
                rule = rules[item["rule"]]
                args = item.get("args", {})
                assert rule["kind"] in cases.KINDS
                assert re.search(r"\bfrom\s+events\b", rule["sql"], re.IGNORECASE)
                db.execute("EXPLAIN QUERY PLAN " + rule["sql"], args)
                for anchor in args:
                    with pytest.raises(sqlite3.ProgrammingError, match="binding"):
                        db.execute("EXPLAIN QUERY PLAN " + rule["sql"], {k: v for k, v in args.items() if k != anchor})
                query = rule["spl"].format(index=org, **args).strip()
                assert all(str(v) in query and str(v) in item["text"].format(**args) for v in args.values())
                checks.append({"id": item["id"], "index": org, "query": query, "answer": "fixture"})
        path = tmp_path / "checks.json"
        path.write_text(json.dumps(checks))
        assert decision_index.read_references(path, expected) == checks


def test_independent_casebook_is_disjoint_and_can_only_enter_its_own_split(tmp_path):
    sets = list(decision_index.INDEXES.values())
    assert set.union(*sets) == cases.SCENARIOS.keys()
    assert sum(map(len, sets)) == len(cases.SCENARIOS)
    assert decision_index.INDEXES["reserve"] == {"lantern"}
    for name in ("train", "transfer"):
        with pytest.raises(ValueError, match="only for the reserve"):
            cases.build_split(tmp_path, tmp_path / "out", name, tmp_path)
    with pytest.raises(ValueError, match="independent casebook"):
        cases.build_split(tmp_path, tmp_path / "out", "reserve")
    (tmp_path / "reserve.yaml").write_text("lantern: []")
    (tmp_path / "reserve_rules.yaml").write_bytes((cases.CASEBOOK / "train_rules.yaml").read_bytes())
    with pytest.raises(ValueError, match="overlap"):
        cases.build_split(tmp_path, tmp_path / "out", "reserve", tmp_path)


def test_sensor_streams_merge_in_time_order_without_empty_families(bundle, tmp_path, db):
    target = tmp_path / "events"
    assert cases.load_events(bundle, "juniper", target, db) == {"conn": 2, "dns": 1, "ssl": 1, "http": 1}
    rows = [json.loads(line) for line in (target / "conn.jsonl").read_text().splitlines()]
    assert [(r["sensor"], r["ts"]) for r in rows] == [("b", 1704067201.999999), ("a", 1704067205)]
    assert not (target / "ecar.jsonl").exists()
    assert db.execute("SELECT host_header FROM events WHERE kind='http'").fetchone() == ("portal.example",)
    assert "host" not in json.loads((target / "http.jsonl").read_text())


@pytest.mark.parametrize("event", ["USER_SESSION", "FLOW"])
def test_endpoint_projection_keeps_only_observable_fields(event):
    raw = {
        "object": event,
        "timestamp_ms": 1001,
        "principal": "sample",
        "extra": 1,
        "properties": {"src_port": 8, "hidden": 9},
    }
    assert cases.project("ecar", raw) == {"object": event, "ts": 1.001, "principal": "sample", "src_port": 8}


def test_wrong_scenario_and_changed_capture_fail_before_writing_rows(bundle, tmp_path, db):
    target = tmp_path / "events"
    with pytest.raises(ValueError, match="Unexpected source"):
        cases.load_events(bundle, "northstar", target, db)
    (bundle / "data/a/conn.json").write_text('{"ts":1704067200}\n')
    with pytest.raises(ValueError, match="digest mismatch"):
        cases.load_events(bundle, "juniper", target, db)
    assert not list(target.glob("*.jsonl"))


def test_case_and_reference_share_second_precision_and_scope(bundle, tmp_path, monkeypatch):
    item = {"id": "first", "rule": "clock", "author": "fixture", "text": "When was the first connection?"}
    rule = {
        "kind": "time",
        "sql": "SELECT min(ts) FROM events WHERE kind='conn'",
        "spl": "index={index} sourcetype=zeek:conn | stats min(ts) AS answer",
    }
    monkeypatch.setattr(cases, "CASEBOOK", tmp_path)
    (tmp_path / "transfer_rules.yaml").write_text(yaml.safe_dump({"clock": rule}))
    book = tmp_path / "transfer.yaml"
    book.write_text(yaml.safe_dump({"northstar": [item]}))
    output = tmp_path / "result"
    with pytest.raises(ValueError, match="split membership"):
        cases.build_split(bundle.parent, output, "transfer")
    book.write_text(yaml.safe_dump({"juniper": [item]}))
    report = cases.build_split(bundle.parent, output, "transfer")
    (question,) = yaml.safe_load(next(output.rglob("challenge.yaml")).read_text())["questions"]
    (reference,) = json.loads((output / "answers.json").read_text())
    assert question["id"] == reference["id"] == "juniper-first"
    assert question["splunk_index"] == reference["index"] == "juniper"
    assert question["answer"] == reference["answer"] == "2024-01-01T00:00:01Z"
    assert (
        reference["query"]
        == 'index=juniper sourcetype=zeek:conn | stats min(ts) AS answer | eval answer=strftime(floor(answer),"%Y-%m-%dT%H:%M:%SZ") | table answer'
    )
    assert (
        report["tasks"]["juniper-first"]["answer_sha256"] == hashlib.sha256(reference["answer"].encode()).hexdigest()
    )
    practice = output / "decision-transfer"
    assert decision_index.challenges(practice, "transfer", [reference]) == [next(output.rglob("challenge.yaml"))]
    with pytest.raises(ValueError, match="split does not match"):
        decision_index.challenges(practice, "train", [reference])
    with pytest.raises(ValueError, match="Unverified"):
        decision_index.challenges(practice, "transfer", [dict(reference, answer="incorrect")])
    with pytest.raises(ValueError, match="Unused reference"):
        decision_index.challenges(practice, "transfer", [reference, dict(reference, id="absent")])


@pytest.mark.parametrize("query", ["SELECT 1 WHERE 0", "SELECT NULL", "SELECT 1,2", "SELECT 1 UNION ALL SELECT 1"])
def test_reference_must_have_one_unambiguous_value(query, db):
    with pytest.raises(ValueError, match="unambiguous"):
        cases.compute_answer(db, query, {}, "entity")


def test_reject_zero_counts_and_answer_leakage(db):
    with pytest.raises(ValueError, match="Invalid event count"):
        cases.compute_answer(db, "SELECT 0", {}, "count")
    item = {"id": "sample", "text": "Which system reported Gateway?"}
    with pytest.raises(ValueError, match="Answer in prompt"):
        cases.make_task(db, "cedar", item, {"kind": "entity", "sql": "SELECT 'gateway'"})


def test_hidden_query_anchor_is_rejected(db):
    item = {"id": "sample", "text": "Which system reported this?", "args": {"host": "gateway"}}
    with pytest.raises(ValueError, match="Missing anchor"):
        cases.make_task(db, "cedar", item, {"kind": "entity", "sql": "SELECT :host"})


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
