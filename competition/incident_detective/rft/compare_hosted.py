"""Compare the two hosted BF16 bases on one isolated incident."""

import argparse
import json
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path

import compare_dev
import hosted
import investigation


def usage(folder, route, archive, trace):
    checkpoint, lines, _ = compare_dev.protocol(folder)
    if (
        checkpoint != f"{route.model} {route.endpoint}"
        or f"Server {hosted.UPSTREAM}" not in lines
        or "Model openai/nemotron-bf16" not in lines
    ):
        raise ValueError("Unexpected hosted model or server")
    receipts = [json.loads(row) for row in (folder / "usage.jsonl").read_text().splitlines()]
    if not receipts or any(
        entry.get("provider") != route.provider
        or entry.get("model") != route.model
        or entry.get("endpoint") != route.endpoint
        or entry.get("archive_sha256") != archive
        or "error" in entry
        for entry in receipts
    ):
        raise ValueError("Incomplete, unverified or mixed hosted inference")
    if len(receipts) != trace.get("llm_calls", 0) + trace.get("empty_completion_retry", 0):
        raise ValueError("Receipt count differs from trace requests and retries")
    cost = sum(Decimal(entry["cost"]) for entry in receipts)
    if not 0 <= cost <= route.budget:
        raise ValueError("Invalid reported cost")
    return {
        "requests": len(receipts),
        "prompt_tokens": sum(entry["prompt"] for entry in receipts),
        "cached_tokens": sum(entry["cached"] for entry in receipts),
        "completion_tokens": sum(entry["completion"] for entry in receipts),
        "finish_reasons": dict(Counter(entry["finish"] for entry in receipts)),
        "cost_usd": str(cost),
    }


def compare(lightning, super_vl, archive, suite=investigation.TRANSFER):
    dev = suite == hosted.DEV
    if dev and archive != hosted.INDEX_SHA256:
        raise ValueError("Unexpected development archive")
    pair = compare_dev.compare(lightning, super_vl, 45 if dev else 15, suite, provider="OpenRouter")
    grades = {}
    for key, name, folder in (("base", "lightning", lightning), ("candidate", "super", super_vl)):
        pair[key]["usage"] = usage(folder, hosted.ROUTES[name], archive, pair[key]["trace"])
        grades[key] = compare_dev.load_grades(folder)
        pair[key]["timing_diagnostic"] = compare_dev.timing_diagnostic(grades[key])
    delta = compare_dev.paired_changes(grades["base"], grades["candidate"])
    facts = delta["by_kind"]["entity_count"]
    if (facts["questions"], pair["base"]["timing_diagnostic"]["questions"]) != ((26, 8) if dev else (10, 5)):
        raise ValueError("Wrong question mix for this comparison")
    return {
        "archive_sha256": archive,
        "lightning": pair["base"],
        "super": pair["candidate"],
        "super_vs_lightning": delta,
        "meets_screen": delta["gained"] - delta["lost"] >= (5 if dev else 2)
        and facts["gained"] - facts["lost"] >= (3 if dev else 1)
        and pair["candidate"]["blank"] <= pair["base"]["blank"] + (0 if dev else 1),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lightning", type=Path)
    parser.add_argument("super_vl", type=Path)
    parser.add_argument("archive")
    parser.add_argument("--suite", choices=(hosted.DEV, investigation.TRANSFER), default=investigation.TRANSFER)
    json.dump(compare(**vars(parser.parse_args())), sys.stdout, indent=2)
    sys.stdout.write("\n")
