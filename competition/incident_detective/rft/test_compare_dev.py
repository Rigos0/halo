import json

import compare_dev
import pytest

BASE = "nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16 a9904d24bcc1d289a1950fa9d2b978c47cf903b9"


def save_run(folder, size, correct, checkpoint):
    traces = folder / "trajectories/jsonl"
    traces.mkdir(parents=True)
    suite = "run1-win-dev" if size == 48 else "run1-splunk-dev"
    (folder / "protocol.txt").write_text(f"Dataset practice/{suite}\nProvider Modal H100\nCheckpoint {checkpoint}\n")
    (folder / "run_request.json").write_text(json.dumps({"main_phase_list": "a", "splunk_phase_list": "b"}))
    grades, answers = [], {}
    events = [{"kind": "task_start", "challenge_id": "case"}]
    for index in range(size):
        q = str(index)
        answer = "submitted" if index < correct else ""
        answers[q] = {"submitted": answer}
        grades.append(
            {
                "case": "case",
                "question": q,
                "submitted": answer,
                "kind": "count",
                "correct": index < correct,
                "precise": index < correct,
            }
        )
        events.append({"kind": "system_prompt", "question_id": q, "content": "fixed prompt"})
    events.extend(
        [
            {"kind": "tool_call", "tool": "splunk_search", "args": {"timeout": 1}, "observation": "Found timeout=1"},
            {"kind": "tool_call", "tool": "splunk_query", "observation": "[ERROR] Read timed out"},
            {"kind": "error", "error_kind": "loop_detected", "question_id": str(size - 1)},
            {"kind": "forced_final_turn_offered", "question_id": "0"},
            {"kind": "task_end"},
        ]
    )
    record = {"challenge_id": "case", "graded_per_item": answers, "outcome": "failed"}
    (folder / "results.jsonl").write_text(json.dumps(record))
    (folder / "grades.jsonl").write_text("\n".join(map(json.dumps, grades)))
    (traces / "case.jsonl").write_text("\n".join(map(json.dumps, events)))
    return folder


def test_promotion_requires_both_suites_and_one_checkpoint(tmp_path):
    base = save_run(tmp_path / "base", 48, 11, BASE)
    trained = save_run(tmp_path / "trained", 48, 14, "trained")
    splunk = save_run(tmp_path / "splunk", 45, 18, BASE)
    candidate = save_run(tmp_path / "candidate", 45, 19, "trained")
    grades = trained / "grades.jsonl"
    grades.write_text(grades.read_text().replace('"precise": true', '"precise": false', 1))
    report = compare_dev.paired_eval(base, trained, splunk, candidate)
    assert report["repeat"]
    assert report["windows"]["candidate"]["precise"] == 13
    assert report["windows"]["gained"] == 3
    assert report["windows"]["lost"] == 0
    assert report["windows"]["blank_to_correct"] == 3
    assert report["windows"]["correct_to_blank"] == 0
    assert report["splunk"]["candidate"]["blank"] == 26
    assert report["splunk"]["candidate"]["trace"] == {
        "splunk_calls": 2,
        "splunk_errors": 1,
        "splunk_timeouts": 1,
        "loop_detected": 1,
        "questions_with_loop": 1,
        "blank_with_loop": 1,
        "forced_final_offers": 1,
        "correct_after_offer": 1,
    }
    flat = save_run(tmp_path / "flat", 45, 18, "trained")
    assert not compare_dev.paired_eval(base, trained, splunk, flat)["repeat"]
    other = save_run(tmp_path / "other", 45, 25, "other")
    with pytest.raises(ValueError, match="Mismatched candidate"):
        compare_dev.paired_eval(base, trained, splunk, other)
    with pytest.raises(ValueError, match="pinned base"):
        compare_dev.paired_eval(trained, base, candidate, splunk)


def test_different_protocol_incomplete_or_duplicate_grades_fail(tmp_path):
    base = save_run(tmp_path / "base", 48, 11, "base")
    trained = save_run(tmp_path / "trained", 48, 14, "trained")
    with pytest.raises(ValueError, match="Incomplete"):
        compare_dev.compare(base, trained, 49, "run1-win-dev")
    trace = trained / "trajectories/jsonl/case.jsonl"
    trace.write_text(trace.read_text().replace("fixed prompt", "different prompt", 1))
    with pytest.raises(ValueError, match="System prompts differ"):
        compare_dev.compare(base, trained, 48, "run1-win-dev")
    grades = trained / "grades.jsonl"
    grades.write_text(grades.read_text() + "\n" + grades.read_text().splitlines()[0])
    with pytest.raises(ValueError, match="Duplicated"):
        compare_dev.compare(base, trained, 48, "run1-win-dev")
    (trained / "protocol.txt").write_text("Dataset 45\nCheckpoint trained\n")
    with pytest.raises(ValueError, match="protocols differ"):
        compare_dev.compare(base, trained, 48, "run1-win-dev")
