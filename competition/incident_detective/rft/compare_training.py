"""Measure how much of each hosted training run survives the complete-attempt filters."""

import argparse
import hashlib
import importlib
import json
import re
from collections import Counter
from pathlib import Path

import compare_dev
import compare_hosted
import decision_tokens
import fresh
import hosted
import investigation
import rows
import yaml


def verified_samples(folder, route, reminder=None):
    receipts = [json.loads(line) for line in (folder / "usage.jsonl").read_text().splitlines()]
    with (folder / "capture.jsonl").open() as stream:
        for record, line in zip(receipts, stream, strict=True):
            if (
                record["archive_sha256"] != hosted.TRAIN_SHA256
                or record["model"] != route.model
                or record.get("reminder_sha256") != reminder
                or record["sample_sha256"] != hashlib.sha256(line.rstrip("\n").encode()).hexdigest()
            ):
                raise ValueError("Unexpected capture or archive")
            sample = json.loads(line)
            if sample["tag"] != route.model or sample["finish_reason"] != record["finish"]:
                raise ValueError("Capture differs from inference receipt")
            for position, call in enumerate(sample["response"]["tool_calls"]):
                if call.pop("index", position) != position:
                    raise ValueError("Provider tool call order changed")
            yield sample


def extra_limit(steps):
    for step in steps:
        for call in step["response"]["tool_calls"]:
            function = call["function"]
            if function["name"] == "splunk_query" and "max_results" in json.loads(function["arguments"]):
                return True
    return False


def early_summary(steps):
    for step in steps[:3]:
        for call in step["response"]["tool_calls"]:
            f = call["function"]
            if f["name"] == "splunk_query":
                query = json.loads(f["arguments"]).get("query", "")
                if re.search(r"\|\s*(?:event)?stats\b", query, flags=re.IGNORECASE):
                    return True
    return False


def eligible(folder, route, scenarios, questions, tokenizer, max_length, reminder=None):
    grades = compare_dev.load_grades(folder)
    if grades.keys() != questions.keys():
        raise ValueError("Incomplete training run")
    groups = rows.conversations(verified_samples(folder, route, reminder), scenarios)
    if {(case, qid) for _, case, qid in groups} != questions.keys():
        raise ValueError("Unexpected training prompts")
    correct = {(route.model, *key): row for key, row in rows.passed(grades.values()).items()}
    kept, summary = fresh.eligible_attempts(
        groups, questions, correct, lambda _, row: tokenizer(row), max_length, parallel=True
    )
    summary["single_call_only"] = sum(
        all(len(row["messages"][-1]["tool_calls"]) == 1 for row in attempt["rows"]) for attempt in kept
    )
    summary["by_site"] = dict(Counter(Path(record["case"]).name for record in kept))
    summary["correct_with_invalid_limit"] = sum(extra_limit(groups[key]) for key in correct)
    summary["early_summary"] = sum(early_summary(steps) for steps in groups.values())
    summary["complete_turns"] = sum(len(record["rows"]) for record in kept)
    summary["correct_within_provider_limit"] = sum(
        max(step["usage"]["total_tokens"] for step in groups[key]) <= max_length for key in correct
    )
    return kept, summary


def screen(lightning, super_vl):
    left = lightning["eligibility"]["by_site"]
    right = super_vl["eligibility"]["by_site"]
    return (
        super_vl["correct"] >= lightning["correct"]
        and sum(right.values()) >= sum(left.values()) + 8
        and sum(right.get(site, 0) > left.get(site, 0) for site in hosted.TRAIN_CASES) >= 2
    )


def accepts_reminder(candidate):
    summary = candidate["eligibility"]
    return (
        candidate["correct"] >= 36
        and summary["eligible"] >= 26
        and all(summary["by_site"].get(site, 0) >= 5 for site in hosted.TRAIN_CASES)
        and summary["correct_with_invalid_limit"] <= 3
    )


def accepts_procedure(left, right, changes):
    pair = changes["by_kind"]["entity_count"]
    return (
        right["correct"] >= 33
        and pair["gained"] - pair["lost"] >= 3
        and right["eligibility"]["early_summary"] >= 18
        and right["usage"]["requests"] * 2 <= left["usage"]["requests"]
    )


def compare(practice, baseline, super_vl, recipe, output, reminder=None):
    hosted.check_training_cases(practice)
    scenarios, questions = fresh.training_cases(practice, 42, 42)
    config = yaml.safe_load(recipe.read_text())
    if not config["train_on_last_assistant_only"] or not config["train_on_completions_only"]:
        raise ValueError("Expected last-assistant supervision")
    _, encode, collate = importlib.import_module("audit").prepare_collation(config)
    result = compare_dev.compare(
        baseline, super_vl, len(questions), investigation.TRAIN, provider="OpenRouter", detailed=True
    )
    output.mkdir(exist_ok=False)
    before, after = (hosted.GUIDE_MODELS[reminder], reminder) if reminder else ("lightning", "super")
    report = {"archive_sha256": hosted.TRAIN_SHA256, f"{after}_vs_{before}": result["changes"]}
    for arm, name, folder in (("base", before, baseline), ("candidate", after, super_vl)):
        record = result[arm]
        route = hosted.ROUTES[hosted.GUIDE_MODELS.get(name, name)]
        if name in hosted.GUIDES:
            record["reminder_sha256"] = hosted.GUIDE_HASHES[name]
        record["usage"] = compare_hosted.usage(folder, route, hosted.TRAIN_SHA256, record["trace"])
        kept, record["eligibility"] = eligible(
            folder,
            route,
            scenarios,
            questions,
            lambda row: len(encode(row)["input_ids"]),
            config["max_length"],
            record.get("reminder_sha256"),
        )
        with (output / f"{name}.jsonl").open("x") as stream:
            for candidate in kept:
                stream.write(json.dumps(candidate) + "\n")
        tokens = decision_tokens.measure((row for item in kept for row in item["rows"]), encode, collate)
        record["supervised_tokens"] = sum(labels for _, labels in tokens.values())
        record["longest"] = max((length for length, _ in tokens.values()), default=0)
        record["eligible_sha256"] = hashlib.sha256((output / f"{name}.jsonl").read_bytes()).hexdigest()
        report[name] = record
    if reminder == "investigate":
        passed = accepts_procedure(report[before], report[after], result["changes"])
    elif reminder:
        passed = accepts_reminder(report[after])
    else:
        passed = screen(report[before], report[after])
    report["meets_screen"] = passed
    (output / "training.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("practice", "baseline", "super_vl", "recipe", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--reminder", nargs="?", const="reminder", choices=hosted.GUIDES)
    compare(**vars(parser.parse_args()))
