import argparse
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import fmean, median, quantiles

from game import openings
from player import SEEDS, schedule

BOOTSTRAP_DRAWS = 10_000
BOOTSTRAP_SEED = 42
SURVIVAL_TURNS = (1, 5, 10, 20)


def metrics(games):
    count = len(games)
    if not count:
        raise ValueError("A score requires at least one completed game")
    endings = Counter(row["status"] for row in games)
    success = endings["natural"] + endings["limit"]
    failures = [row for row in games if row["first_failure_turn"] is not None]
    turns = [row["legal_turns"] for row in games]
    return {
        "games": count,
        "successes": success,
        "success_rate": success / count,
        "mean_legal_turns": fmean(turns),
        "median_legal_turns": median(turns),
        "natural_endings": endings["natural"],
        "reached_limit": endings["limit"],
        "malformed": endings["malformed"],
        "illegal": endings["illegal"],
        "first_failure_turns": {
            str(k): v for k, v in sorted(Counter(row["first_failure_turn"] for row in failures).items())
        },
        "first_turn_failures": {
            status: sum(row["first_failure_turn"] == 1 and row["status"] == status for row in failures)
            for status in ("malformed", "illegal")
        },
        "reached_turn_rate": {str(k): sum(t >= k for t in turns) / count for k in SURVIVAL_TURNS},
        "survival_rate": {
            str(k): sum(row["legal_turns"] >= k or row["status"] == "natural" for row in games) / count
            for k in SURVIVAL_TURNS
        },
    }


def summarize(games):
    by_seed = defaultdict(list)
    for game in games:
        by_seed[game["seed"]].append(game)
    return {**metrics(games), "per_seed": {str(seed): metrics(rows) for seed, rows in sorted(by_seed.items())}}


def read_run(path):
    report = json.loads((path / "summary.json").read_text())
    with (path / "games.jsonl").open(encoding="utf-8") as file:
        records = [json.loads(line) for line in file]
    by_fixture = {(r["opening"], r["color"], r["seed"]): r for r in records}
    if len(by_fixture) != len(records):
        raise ValueError(f"Duplicate fixture in {path}")
    if any(
        row["status"] not in ("natural", "limit", "malformed", "illegal")
        or row["success"] != int(row["status"] in ("natural", "limit"))
        for row in records
    ):
        raise ValueError(f"Invalid game outcome in {path}")
    recomputed = summarize(records)
    if any(value != report[key] for key, value in recomputed.items()):
        raise ValueError(f"Summary and per-game records disagree in {path}")
    return report, by_fixture


def paired_report(base_dir, candidate_dir):
    base_summary, base = read_run(base_dir)
    candidate_summary, candidate = read_run(candidate_dir)
    for key in (
        "base_model",
        "base_revision",
        "split",
        "limit",
        "openings_sha256",
        "protocol_sha256",
        "chess_version",
        "decoding",
        "batch_size",
    ):
        if base_summary[key] != candidate_summary[key]:
            raise ValueError(f"Cannot pair runs with different {key}")
    if base.keys() != candidate.keys():
        raise ValueError("Base and candidate fixture sets do not match")
    if base_summary["split"] == "correction":
        raise ValueError("Corrections are training data; pair scores on dev or test")
    split = base_summary["split"]
    limit = base_summary["limit"]
    bank = openings(split)[:limit]
    if split == "test" and limit is not None:
        raise ValueError("The final test requires every opening")
    if set(schedule(split, bank)) != base.keys() or len(bank) != base_summary["opening_count"]:
        raise ValueError("Game records must cover every scheduled opening, color and seed")
    differences = defaultdict(list)
    outcomes = Counter()
    for fixture in sorted(base):
        before, after = base[fixture]["success"], candidate[fixture]["success"]
        differences[fixture[0]].append(after - before)
        outcomes[before, after] += 1
    clusters = [fmean(values) for values in differences.values()]
    rng = random.Random(BOOTSTRAP_SEED)
    estimates = [fmean(rng.choices(clusters, k=len(clusters))) for _ in range(BOOTSTRAP_DRAWS)]
    percentiles = quantiles(estimates, n=40, method="inclusive")
    return {
        "split": base_summary["split"],
        "base": base_summary,
        "candidate": candidate_summary,
        "games": len(base),
        "openings": len(clusters),
        "success_rate_change": fmean(clusters),
        "success_rate_change_by_seed": {
            str(seed): fmean(candidate[key]["success"] - base[key]["success"] for key in base if key[2] == seed)
            for seed in SEEDS
        },
        "bootstrap_95_ci": [percentiles[0], percentiles[-1]],
        "bootstrap_unit": "opening",
        "bootstrap_draws": BOOTSTRAP_DRAWS,
        "bootstrap_seed": BOOTSTRAP_SEED,
        "paired_counts": {
            "both_failed": outcomes[0, 0],
            "base_only": outcomes[1, 0],
            "candidate_only": outcomes[0, 1],
            "both_succeeded": outcomes[1, 1],
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare games paired by opening, model color and opponent seed.")
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paired = paired_report(args.base, args.candidate)
    args.output.parent.mkdir(exist_ok=True, parents=True)
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(paired, file, indent=2)
        file.write("\n")
    sys.stdout.write(json.dumps(paired) + "\n")
