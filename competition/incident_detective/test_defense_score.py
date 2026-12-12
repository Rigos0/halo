import importlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml


@pytest.fixture
def scorer(monkeypatch):
    def grade_one(reference, submitted, table, alternatives):
        assert Path(table).name == "events.jsonl" and alternatives == ["other"]
        if reference == "empty":
            return "__EXCLUDE__", "EXCLUDE: reference key matches 0 rows against its own data"
        return float(submitted == reference), "graded"

    stub = SimpleNamespace(grade_one=grade_one, EXCLUDE="__EXCLUDE__")
    monkeypatch.setitem(sys.modules, "infra.scoring.query_match", stub)
    spec = importlib.util.spec_from_file_location("defense_score", Path(__file__).with_name("defense_score.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_score_requires_full_coverage_and_recovers_excluded_queries(tmp_path, scorer):
    records = []
    for index in range(37):
        family = "splunk-bots" if index >= 34 else "windows"
        case = f"defense/{family}/{index}"
        folder = tmp_path / case
        folder.mkdir(parents=True)
        count = (46 if index == 34 else 45) if index >= 34 else (6 if index < 20 else 5)
        questions = [{"id": str(i)} for i in range(count)]
        items = {q["id"]: {"submitted": "sample", "correct": False} for q in questions}
        if index < 26:
            (folder / "events.jsonl").touch()
            questions[0].update(
                grading="query_returns_match", answer="empty" if index == 0 else "sample", accept_queries=["other"]
            )
            items["0"].update(correct=None, excluded=True)
        config = {"data_files": ["events.jsonl"], "questions": questions}
        (folder / "challenge.yaml").write_text(yaml.safe_dump(config))
        records.append({"challenge_id": case, "outcome": "failed", "graded_per_item": items})
    results = tmp_path / "results.jsonl"
    results.write_text("\n".join(map(json.dumps, records)))
    report = scorer.score_run(tmp_path, results, "defense")
    assert (report["raw_questions"], report["graded"], report["excluded"]) == (326, 325, 1)
    assert report["correct"] == report["queries_passed"] == 25
    results.write_text("\n".join(map(json.dumps, records[:-1])))
    with pytest.raises(ValueError, match="Missing or repeated"):
        scorer.score_run(tmp_path, results, "defense")
    records[-1]["graded_per_item"].pop("0")
    results.write_text("\n".join(map(json.dumps, records)))
    with pytest.raises(ValueError, match="Incomplete question"):
        scorer.score_run(tmp_path, results, "defense")


def test_data_errors_cannot_reduce_the_denominator(tmp_path, scorer, monkeypatch):
    (tmp_path / "events.jsonl").touch()
    monkeypatch.setattr(scorer, "grade_one", lambda *_: (scorer.EXCLUDE, "EXCLUDE: dataset load error"))
    with pytest.raises(ValueError, match="Unresolved query"):
        scorer.score_query(tmp_path, {"data_files": ["events.jsonl"]}, {"answer": "ref"}, "submission")
