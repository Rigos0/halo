"""Score a saved Defense run with Cisco's case data available to its query grader."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import yaml
from infra.scoring.query_match import EXCLUDE, grade_one


def score_query(folder, config, question, submitted):
    table = folder / config["data_files"][0]
    if not table.is_file():
        raise FileNotFoundError(table)
    value, detail = grade_one(question["answer"], submitted, str(table), question.get("accept_queries"))
    if value == EXCLUDE:
        if not detail.startswith("EXCLUDE: reference key matches 0 rows"):
            raise ValueError(f"Unresolved query in {folder.name}: {detail}")
        return None
    if value not in (0, 1):
        raise ValueError(f"Unexpected query grade in {folder.name}: {value!r}")
    return value == 1


def score_run(data, results, stage):
    expected = {"defense": (37, 325, 26, 1), "offline": (34, 189, 26, 1), "splunk": (3, 136, 0, 0)}
    cases = {}
    for path in sorted(data.glob("defense/**/challenge.yaml")):
        case = str(path.parent.relative_to(data))
        if stage == "defense" or (stage == "splunk") == case.startswith("defense/splunk-bots/"):
            cases[case] = path
    records = [json.loads(line) for line in results.read_text().splitlines() if line.strip()]
    if len(records) != len(cases) or {r["challenge_id"] for r in records} != cases.keys():
        raise ValueError("Missing or repeated Defense case")
    correct = total = raw = excluded = queries = query_passes = answered = 0
    families = Counter()
    for record in records:
        case = record["challenge_id"]
        if record["outcome"] in {"env_error", "agent_error"}:
            raise ValueError(f"Infrastructure error in {case}")
        config = yaml.safe_load(cases[case].read_text())
        items = record["graded_per_item"]
        if len(items) != len(config["questions"]) or items.keys() != {q["id"] for q in config["questions"]}:
            raise ValueError(f"Incomplete question coverage for {case}")
        for question in config["questions"]:
            item = items[question["id"]]
            passed = item["correct"]
            raw += 1
            if question.get("grading") == "query_returns_match":
                queries += 1
                passed = score_query(cases[case].parent, config, question, item["submitted"])
                if passed is None:
                    excluded += 1
                    continue
                query_passes += passed
            elif item.get("excluded") or not isinstance(passed, bool):
                raise ValueError(f"Unresolved question in {case}")
            correct += passed
            answered += bool((item["submitted"] or "").strip())
            families[case.split("/")[1]] += passed
            total += 1
    if (len(cases), total, queries, excluded) != expected[stage]:
        raise ValueError(f"Unexpected coverage: {len(cases)} cases, {queries} detection queries, {total} graded")
    return {
        "cases": len(cases),
        "raw_questions": raw,
        "excluded": excluded,
        "queries_passed": query_passes,
        "correct": correct,
        "answered": answered,
        "graded": total,
        "correct_by_family": dict(families),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("results", type=Path)
    parser.add_argument("stage", choices=("defense", "offline", "splunk"))
    args = parser.parse_args()
    json.dump(score_run(args.data, args.results, args.stage), sys.stdout)
    sys.stdout.write("\n")
