"""Split boundaries and coverage checks for the isolated Splunk practice runs."""

import hashlib
import json
import re
from pathlib import Path

import yaml

TRAIN = "decision-train"
TRANSFER = "decision-transfer"
RESERVE = "decision-reserve"
RUN_NAME = r"[a-z0-9][a-z0-9-]{0,80}"


def validate_request(run_id, scope, suite, samples, checkpoint, diagnose=False):
    if not re.fullmatch(RUN_NAME, run_id):
        raise ValueError("Invalid run ID")
    if checkpoint and not re.fullmatch(f"/artifacts/{RUN_NAME}/merged", checkpoint):
        raise ValueError("Expected a merged checkpoint")
    if diagnose and (suite != TRAIN or samples != 1):
        raise ValueError("Diagnose only one greedy pass on the training suite")
    if suite == TRAIN:
        prefix = "decision-training-"
        if not diagnose and (checkpoint or samples not in (1, 2)):
            raise ValueError("Training requires one or two samples of the pinned base")
    elif suite in (TRANSFER, RESERVE):
        prefix = f"{suite}-"
        if samples != 1:
            raise ValueError("Transfer requires one sample of the pinned base or a merged checkpoint")
    else:
        raise ValueError("Unknown decision suite")
    if not scope.startswith(prefix) or not re.fullmatch(RUN_NAME, scope) or scope == prefix:
        raise ValueError("Missing or mismatched practice scope")


def verified_inputs(folder, scope, suite):
    if folder.is_symlink() or {p.name for p in folder.iterdir()} != {suite, "splunk-indexes"}:
        raise ValueError("Expected one isolated practice suite and its indexes")
    indexes = folder / "splunk-indexes"
    archive = indexes / "splunk-indexes.tar.zst"
    manifest = json.loads((indexes / "manifest.json").read_text())
    if (
        manifest["split"] != suite.removeprefix("decision-")
        or manifest["scope"] != scope
        or manifest["archive_path"] != f"/{scope}/{archive.relative_to(folder)}"
        or manifest["archive_bytes"] != archive.stat().st_size
        or not manifest["verified_counts"]
    ):
        raise ValueError("Index manifest does not match the requested split")
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != manifest["archive_sha256"]:
        raise ValueError("Index archive digest differs from its manifest")
    cases = list((folder / suite / "defense").glob("*/*/challenge.yaml"))
    if sorted(path.parent.name for path in cases) != sorted(manifest["verified_counts"]):
        raise ValueError("Practice cases differ from the scoped indexes")
    questions = set()
    for path in cases:
        case = str(path.parent.relative_to(folder / suite))
        for question in yaml.safe_load(path.read_text())["questions"]:
            key = case, question["id"]
            if key in questions:
                raise ValueError("Duplicate practice question")
            questions.add(key)
    if not questions or manifest["reference_checks"] != len(questions):
        raise ValueError("Practice questions differ from verified reference coverage")
    return questions, digest


def result_path(scope, suite, run_dir):
    folder = Path(run_dir)
    if folder.parent != Path("/practice") / suite / "results" or not re.fullmatch(
        r"[0-9]{8}T[0-9]{6}Z\.[A-Za-z0-9]{6}", folder.name
    ):
        raise ValueError("Unexpected scoped results path")
    return Path("/") / scope / suite / "results" / folder.name


def verify_grades(grades, questions):
    if len(grades) != len(questions) or {(g["case"], g["question"]) for g in grades} != questions:
        raise ValueError("Incomplete or unexpected practice grades")
    if any(
        g.get("excluded") or not isinstance(g["correct"], bool) or not isinstance(g["precise"], bool) for g in grades
    ):
        raise ValueError("Unresolved practice grades")
