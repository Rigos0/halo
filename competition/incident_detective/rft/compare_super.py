"""Pair full development runs from one Super base and its text-only fit."""

import argparse
import json
import re
import sys
from pathlib import Path

import compare_dev
import investigation
import super_trial as trial


def compare(run_id, base, candidate):
    if not re.fullmatch(investigation.RUN_NAME, run_id) or run_id == "base":
        raise ValueError("Invalid Super run ID")
    report = {}
    for (name, size), left, right in zip(trial.SUITES.items(), base, candidate, strict=True):
        base_label, lines, _ = compare_dev.protocol(left)
        trained_label, _, _ = compare_dev.protocol(right)
        required = {f"Server {trial.SERVER}", "Model openai/nemotron-super", f"vLLM seed {trial.SEED}"}
        if (
            base_label != f"{trial.BASE} {trial.REVISION}"
            or trained_label != f"{trial.ROOT / run_id / 'merged'} local"
            or not required.issubset(lines)
        ):
            raise ValueError("Wrong checkpoint, serving image, model or seed")
        pair = compare_dev.compare(left, right, size, name, provider=trial.PROVIDER, detailed=True)
        if name != "run1-win-dev":
            facts = pair["changes"]["by_kind"]["entity_count"]
            if facts["questions"] != (26 if size == 45 else 10):
                raise ValueError("Unexpected incident question mix")
        report[name] = pair
    return {**report, "repeat": trial.passes(report)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    for arm in ("base", "candidate"):
        parser.add_argument(f"--{arm}", required=True, type=Path, nargs=3, metavar=("WINDOWS", "CURRENTIS", "JUNIPER"))
    json.dump(compare(**vars(parser.parse_args())), sys.stdout, indent=2)
    sys.stdout.write("\n")
