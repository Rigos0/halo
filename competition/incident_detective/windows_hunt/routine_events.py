"""Signatures of the test host's routine events: those in the background of runs of many unrelated techniques.

The background of one test run also holds what the test caused through a service, such as an installer
or a scheduled task. An event whose signature recurs across many techniques is not one of those.
"""

import argparse
import json
import re
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import events
import lineage

# Techniques whose background must hold a signature for it to count as routine.
ROUTINE_TECHNIQUES = 4
VOLATILE = re.compile(r"\{[0-9a-f-]{36}\}|0x[0-9a-f]+|\d+", re.IGNORECASE)
TARGETS = (
    "TargetObject",
    "TargetFilename",
    "ImageLoaded",
    "QueryName",
    "PipeName",
    "TargetImage",
    "DestinationIp",
    "CommandLine",
    "ServiceName",
    "TaskName",
)


def signature(record):
    """What an event does with the numbers and identifiers of one occurrence removed."""
    actor = record.get("Image") or record.get("NewProcessName") or record.get("ProcessName") or ""
    parent = record.get("ParentImage") or record.get("ParentProcessName") or ""
    target = next((record[key] for key in TARGETS if record.get(key)), "")
    parts = (record["Channel"], str(record["EventID"]), lineage.image_name(parent), lineage.image_name(actor))
    return "|".join((*parts, VOLATILE.sub("#", target.lower())))


def load_routine(path):
    """Return the routine signatures from the technique counts this module's command wrote."""
    return {name for name, count in json.loads(path.read_text()).items() if count >= ROUTINE_TECHNIQUES}


def background_signatures(job):
    folder, technique = job
    background, _ = lineage.owned(events.load_run(Path(folder), skip=("powershell",)), lineage.BACKGROUND)
    return technique, {signature(record) for record in background}


def main():
    parser = argparse.ArgumentParser(description="Count, per background event signature, the techniques it recurs in")
    parser.add_argument("--art", type=Path, required=True, help="EchoLake datasets/art folder")
    parser.add_argument(
        "--runs", type=Path, required=True, help="JSON list of runs with technique, attack and background flags"
    )
    parser.add_argument("--out", type=Path, required=True, help="JSON file of signature to technique count")
    args = parser.parse_args()
    jobs = [
        (str(args.art / run["run"]), run["technique"].split(".")[0])
        for run in json.loads(args.runs.read_text())
        if run["background"]
    ]
    seen = {}
    with ProcessPoolExecutor(4) as pool:
        for technique, signatures in pool.map(background_signatures, jobs, chunksize=8):
            for name in signatures:
                seen.setdefault(name, set()).add(technique)
    counts = {name: len(techniques) for name, techniques in seen.items()}
    args.out.write_text(json.dumps(counts))
    spread = Counter(min(count, ROUTINE_TECHNIQUES) for count in counts.values())
    sys.stdout.write(
        f"{len(jobs)} runs, {len(counts)} signatures, {spread[ROUTINE_TECHNIQUES]} in at least "
        f"{ROUTINE_TECHNIQUES} techniques\n"
    )


if __name__ == "__main__":
    main()
