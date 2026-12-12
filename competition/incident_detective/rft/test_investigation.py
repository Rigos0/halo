import hashlib
import json

import investigation
import pytest

TRAIN_SCOPE = "decision-training-v1"
TRANSFER_SCOPE = "decision-transfer-v1"
MERGED = "/artifacts/arm-01/merged"


@pytest.mark.parametrize(
    ("scope", "suite", "samples", "checkpoint"),
    [
        ("", investigation.TRAIN, 1, ""),
        ("decision-training-../shared", investigation.TRAIN, 1, ""),
        (TRANSFER_SCOPE, investigation.TRAIN, 1, ""),
        (TRAIN_SCOPE, investigation.TRANSFER, 1, ""),
        (TRAIN_SCOPE, investigation.TRAIN, 1, MERGED),
        (TRAIN_SCOPE, investigation.TRAIN, 3, ""),
        (TRANSFER_SCOPE, investigation.TRANSFER, 2, ""),
        (TRANSFER_SCOPE, investigation.TRANSFER, 1, "/artifacts/../merged"),
        (TRANSFER_SCOPE, "run1-splunk-dev", 1, ""),
        (TRANSFER_SCOPE, investigation.RESERVE, 1, MERGED),
        ("decision-reserve-v1", investigation.TRANSFER, 1, ""),
        ("decision-reserve-v1", investigation.TRAIN, 1, ""),
        ("decision-reserve-v1", investigation.RESERVE, 2, ""),
    ],
)
def test_refuse_unscoped_or_mixed_runs(scope, suite, samples, checkpoint):
    with pytest.raises(ValueError):
        investigation.validate_request("arm-01", scope, suite, samples, checkpoint)


def test_greedy_diagnosis_is_limited_to_single_pass_training_captures():
    for checkpoint in ("", MERGED):
        investigation.validate_request("arm-02", TRAIN_SCOPE, investigation.TRAIN, 1, checkpoint, True)
    for suite, scope, samples, checkpoint in (
        (investigation.TRAIN, TRAIN_SCOPE, 2, MERGED),
        (investigation.TRAIN, TRAIN_SCOPE, 1, "/artifacts/../merged"),
        (investigation.TRANSFER, TRANSFER_SCOPE, 1, MERGED),
        (investigation.RESERVE, "decision-reserve-v1", 1, ""),
    ):
        with pytest.raises(ValueError):
            investigation.validate_request("arm-02", scope, suite, samples, checkpoint, True)


def test_restrict_transfer_checkpoints_and_result_paths():
    investigation.validate_request("arm-02", "decision-reserve-v1", investigation.RESERVE, 1, MERGED)
    investigation.validate_request("base", TRANSFER_SCOPE, investigation.TRANSFER, 1, "")
    investigation.validate_request("arm-02", TRANSFER_SCOPE, investigation.TRANSFER, 1, MERGED)
    investigation.validate_request("sample", TRAIN_SCOPE, investigation.TRAIN, 2, "")
    with pytest.raises(ValueError, match="run ID"):
        investigation.validate_request("../shared", TRAIN_SCOPE, investigation.TRAIN, 1, "")
    result = "decision-transfer/results/20261212T235613Z.Bbc123"
    actual = investigation.result_path(TRANSFER_SCOPE, investigation.TRANSFER, f"/practice/{result}")
    assert str(actual) == f"/{TRANSFER_SCOPE}/{result}"
    with pytest.raises(ValueError, match="results path"):
        investigation.result_path(TRAIN_SCOPE, investigation.TRAIN, f"/practice/{result}")


def test_scope_archive_and_full_grade_coverage(tmp_path):
    root = tmp_path / TRAIN_SCOPE
    indexes = root / "splunk-indexes"
    indexes.mkdir(parents=True)
    archive = indexes / "splunk-indexes.tar.zst"
    archive.write_bytes(b"snapshot")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = {
        "scope": TRAIN_SCOPE,
        "split": "train",
        "archive_path": "/" + str(archive.relative_to(tmp_path)),
        "archive_bytes": archive.stat().st_size,
        "archive_sha256": digest,
        "verified_counts": {"a": {"events": {"count": 1}}},
        "reference_checks": 1,
    }
    path = indexes / "manifest.json"
    path.write_text(json.dumps(manifest))
    case = root / investigation.TRAIN / "defense/splunk/a"
    case.mkdir(parents=True)
    (case / "challenge.yaml").write_text("questions: [{id: q1}]")
    questions, fingerprint = investigation.verified_inputs(tmp_path / TRAIN_SCOPE, TRAIN_SCOPE, investigation.TRAIN)
    assert fingerprint == digest
    grade = {"case": "defense/splunk/a", "question": "q1", "correct": False, "precise": False}
    investigation.verify_grades([grade], questions)
    with pytest.raises(ValueError, match="Incomplete"):
        investigation.verify_grades([grade, grade], questions)
    with pytest.raises(ValueError, match="Unresolved"):
        investigation.verify_grades([grade | {"excluded": True}], questions)
    path.write_text(json.dumps(manifest | {"split": "transfer"}))
    with pytest.raises(ValueError, match="manifest"):
        investigation.verified_inputs(tmp_path / TRAIN_SCOPE, TRAIN_SCOPE, investigation.TRAIN)
    path.write_text(json.dumps(manifest | {"verified_counts": {"other": {}}}))
    with pytest.raises(ValueError, match="scoped indexes"):
        investigation.verified_inputs(tmp_path / TRAIN_SCOPE, TRAIN_SCOPE, investigation.TRAIN)
    path.write_text(json.dumps(manifest | {"reference_checks": 2}))
    with pytest.raises(ValueError, match="coverage"):
        investigation.verified_inputs(tmp_path / TRAIN_SCOPE, TRAIN_SCOPE, investigation.TRAIN)
    path.write_text(json.dumps(manifest))
    archive.write_bytes(b"modified")
    with pytest.raises(ValueError, match="digest"):
        investigation.verified_inputs(tmp_path / TRAIN_SCOPE, TRAIN_SCOPE, investigation.TRAIN)
    (root / investigation.TRANSFER).mkdir()
    with pytest.raises(ValueError, match="isolated"):
        investigation.verified_inputs(tmp_path / TRAIN_SCOPE, TRAIN_SCOPE, investigation.TRAIN)
