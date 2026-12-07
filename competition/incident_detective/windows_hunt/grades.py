"""Grades of practice answers by Sec-ACE's own graders, detection queries included.

Sec-ACE's runner never tells its query grader where a case's table is, so a harness run leaves every
detection query ungraded. Run this in the Sec-ACE checkout's environment, where ``infra`` imports.
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

import cases
from infra.scoring.multi_question import MultiQuestion

HITS = re.compile(r"\((\d+)/(\d+) result rows hit")
PRECISION_FLOOR = 0.5


def grade_case(folder, config, submitted):
    """Return one record per question of a case, graded by Sec-ACE's graders.

    ``submitted`` maps question IDs to answers. A detection query is precise when at least
    ``PRECISION_FLOOR`` of the rows it returns belong to the attack; any other answer when it is correct.
    """
    items = MultiQuestion().grade(config | {"_challenge_dir": str(folder)}, submitted).per_item
    records = []
    for question in config["questions"]:
        item = items[question["id"]]
        if item.get("excluded"):
            raise ValueError(f"Sec-ACE's grader left {folder.name} {question['id']} ungraded: {item['details']}")
        correct = bool(item["correct"])
        precise = correct
        if question.get("grading") == cases.QUERY_GRADING:
            hits = HITS.search(item["details"])
            precise = bool(hits) and int(hits.group(1)) / int(hits.group(2)) >= PRECISION_FLOOR
        records.append(
            {
                "question": question["id"],
                "kind": question["kind"],
                "submitted": item["submitted"],
                "correct": correct,
                "precise": precise,
                "detail": item["details"],
            }
        )
    return records


def check(data_root):
    """Raise unless every answer key passes its own grader and every reference query returns only the attack."""
    count = 0
    for name, folder, config in cases.iter_cases(data_root):
        keys = {question["id"]: question["answer"] for question in config["questions"]}
        for record in grade_case(folder, config, keys):
            hits = HITS.search(record["detail"])
            exact = not hits or int(hits.group(2)) == config["provenance"]["attack_events"]
            if not (record["precise"] and exact):
                raise ValueError(f"{name} {record['question']}: the answer key grades as {record['detail']!r}")
            count += 1
    sys.stdout.write(f"{count} answer keys pass their own grader.\n")


def harness_answers(results):
    """Return {case: {question ID: answer}} from a harness run's ``results.jsonl``."""
    rows = [json.loads(line) for line in results.read_text().splitlines()]
    broken = sorted(row["challenge_id"] for row in rows if row["outcome"] in ("env_error", "agent_error"))
    if broken:
        raise SystemExit(f"Review infrastructure or API errors before reading grades: {broken}")
    return {
        row["challenge_id"]: {name: item["submitted"] for name, item in row["graded_per_item"].items()} for row in rows
    }


def attempt_answers(data_root, attempts):
    """Return ({case: {question ID: answer}}, {(case, question ID): note}) from a folder of recorded attempts."""
    answers, notes = {}, {}
    for name, folder, config in cases.iter_cases(data_root):
        for question in config["questions"]:
            record = attempts / folder.name / question["id"] / "attempt.json"
            if record.exists():
                attempt = json.loads(record.read_text())
                answers.setdefault(name, {})[question["id"]] = attempt["answer"]
                notes[name, question["id"]] = {"commands": len(attempt["steps"]), "seconds": attempt["seconds"]}
    return answers, notes


def report(data_root, answers, notes=None):
    """Write one graded record per question and the totals by exact question kind. Return the records."""
    correct, precise, blank, asked = Counter(), Counter(), Counter(), Counter()
    records = []
    for name, folder, config in cases.iter_cases(data_root):
        for record in grade_case(folder, config, answers.get(name, {})):
            record = {"case": name, **record, **(notes or {}).get((name, record["question"]), {})}
            group = record["kind"]
            asked[group] += 1
            correct[group] += record["correct"]
            precise[group] += record["precise"]
            blank[group] += record["submitted"] in (None, "")
            records.append(record)
            sys.stdout.write(json.dumps(record) + "\n")
    for group in sorted(asked):
        sys.stdout.write(
            f"{group}: {correct[group]}/{asked[group]} correct, {precise[group]} with the precision floor, "
            f"{blank[group]} blank\n"
        )
    sys.stdout.write(
        f"all: {sum(correct.values())}/{sum(asked.values())} correct, {sum(precise.values())} with the "
        f"precision floor, {sum(blank.values())} blank\n"
    )
    return records


def main():
    parser = argparse.ArgumentParser(description="Grade practice answers, or check the cases' own answer keys")
    parser.add_argument("data_root", type=Path)
    parser.add_argument(
        "answers",
        type=Path,
        nargs="?",
        help="results.jsonl of a harness run, or a folder of recorded attempts; omit to check the keys only",
    )
    args = parser.parse_args()
    if args.answers is None:
        check(args.data_root)
    elif args.answers.is_dir():
        report(args.data_root, *attempt_answers(args.data_root, args.answers))
    else:
        report(args.data_root, harness_answers(args.answers))


if __name__ == "__main__":
    main()
