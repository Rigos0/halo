import json

import behavior
import compare_dev
import compare_hosted
import compare_super
import hosted
import pytest
import super_trial

BASE = "nvidia/NVIDIA-Nemotron-3.5-Lightning-30B-A3B-BF16 a9904d24bcc1d289a1950fa9d2b978c47cf903b9"


def test_episode_counts_actions_without_relying_on_content():
    events = [
        {"kind": "llm_call", "tokens_in": 16385, "tokens_out": 4096},
        {"kind": "tool_call", "tool": "bash_exec"},
        {"kind": "tool_call", "tool": "splunk_query", "args": {"max_results": 1}},
        {"kind": "forced_final_turn_offered"},
    ]
    report = behavior.episode(events)
    assert report["query_in_first_three_actions"] and report["opens_with_shell"]
    assert report["unsupported_limit"] == 1
    assert report["above_16k"] and report["last_output_at_cap"]
    assert report["forced_offer"] and not report["forced_submission"]
    assert not report["opens_with_query"]


def save_run(folder, size, correct, checkpoint, suite=None):
    traces = folder / "trajectories/jsonl"
    traces.mkdir(parents=True)
    suite = suite or ("run1-win-dev" if size == 48 else "run1-splunk-dev")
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
                "kind": ("attack_entity", "attack_count", "attack_timing", "background")[index % 4],
                "correct": index < correct,
                "precise": index < correct,
            }
        )
        events.append({"kind": "system_prompt", "question_id": q, "content": "fixed prompt"})
    events.extend(
        [
            {"kind": "llm_call", "question_id": "0"},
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


def test_splunk_error_count_includes_schema_failures_without_counting_results(tmp_path):
    folder = save_run(tmp_path / "run", 2, 1, "model")
    log = folder / "trajectories/jsonl/case.jsonl"
    events = [json.loads(line) for line in log.read_text().splitlines()]
    for tool in ("splunk_query", "splunk_search"):
        events.insert(-1, {"kind": "tool_call", "tool": tool, "observation": f"[{tool} error] unexpected argument"})
    log.write_text("\n".join(map(json.dumps, events)))
    trace, _ = compare_dev.trace_metrics(folder, compare_dev.load_grades(folder))
    assert (trace["splunk_calls"], trace["splunk_errors"], trace["splunk_timeouts"]) == (4, 3, 1)


def test_hosted_screen_checks_receipts_and_requires_entity_or_count_gains(tmp_path):
    folders = []
    for arm, correct in (("lightning", 7), ("super", 9)):
        route = hosted.ROUTES[arm]
        folder = save_run(tmp_path / arm, 15, correct, f"{route.model} {route.endpoint}", "decision-transfer")
        protocol = folder / "protocol.txt"
        protocol.write_text(
            protocol.read_text().replace("Provider Modal H100", "Provider OpenRouter")
            + f"Model openai/nemotron-bf16\nServer {hosted.UPSTREAM}\n"
        )
        grades = folder / "grades.jsonl"
        rows = [json.loads(row) for row in grades.read_text().splitlines()]
        for i, row in enumerate(rows):
            row["kind"] = ("attack_entity", "attack_count", "attack_timing")[i % 3]
        grades.write_text("\n".join(map(json.dumps, rows)))
        receipt = {
            "model": route.model,
            "endpoint": route.endpoint,
            "provider": route.provider,
            "archive_sha256": "fixture",
            "cost": "0.001",
            "prompt": 100,
            "cached": 10,
            "completion": 8,
            "finish": "tool_calls",
        }
        (folder / "usage.jsonl").write_text(json.dumps(receipt))
        folders.append(folder)
    report = compare_hosted.compare(*folders, "fixture")
    assert report["meets_screen"]
    assert report["super_vs_lightning"]["by_kind"]["entity_count"]["gained"] == 1
    with pytest.raises(ValueError, match="mixed"):
        compare_hosted.compare(*folders, "other")
    rows[7]["kind"], rows[11]["kind"] = rows[11]["kind"], rows[7]["kind"]
    for folder in folders:
        grades = folder / "grades.jsonl"
        original = [json.loads(row) for row in grades.read_text().splitlines()]
        grades.write_text("\n".join(json.dumps({**r, "kind": s["kind"]}) for r, s in zip(original, rows, strict=True)))
    assert not compare_hosted.compare(*folders, "fixture")["meets_screen"]
    (folders[-1] / "usage.jsonl").write_text("\n".join([json.dumps(receipt)] * 2))
    with pytest.raises(ValueError, match="Receipt count"):
        compare_hosted.compare(*folders, "fixture")
    trace = folders[-1] / "trajectories/jsonl/case.jsonl"
    retry = json.dumps({"kind": "error", "error_kind": "empty_completion_retry"})
    trace.write_text(trace.read_text().replace('{"kind": "task_end"}', retry + '\n{"kind": "task_end"}'))
    assert compare_hosted.compare(*folders, "fixture")["super"]["usage"]["requests"] == 2
    (folders[-1] / "usage.jsonl").write_text('{"error": 429}')
    with pytest.raises(ValueError, match="mixed"):
        compare_hosted.compare(*folders, "fixture")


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
        "llm_calls": 1,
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


@pytest.fixture
def runs(tmp_path):
    return {
        "win_base": save_run(tmp_path / "win-base", 48, 11, BASE),
        "win_candidate": save_run(tmp_path / "win-candidate", 48, 14, "new"),
        "splunk_base": save_run(tmp_path / "splunk-base", 45, 18, BASE),
        "splunk_candidate": save_run(tmp_path / "splunk-candidate", 45, 19, "new"),
        "control_win": save_run(tmp_path / "win-control", 48, 20, "control"),
        "control_splunk": save_run(tmp_path / "splunk-control", 45, 16, "control"),
        "transfer_base": save_run(tmp_path / "transfer-base", 4, 2, BASE, "decision-transfer"),
        "transfer_candidate": save_run(tmp_path / "transfer-candidate", 4, 1, "new", "decision-transfer"),
        "transfer_control": save_run(tmp_path / "transfer-control", 4, 3, "control", "decision-transfer"),
        "transfer_size": 4,
    }


def test_three_way_report_keeps_legacy_gate_and_separates_kinds(runs):
    report = compare_dev.paired_eval(**runs)
    assert report["repeat"]
    assert report["windows"]["vs_control"]["lost"] == 6
    assert report["windows"]["control"]["precise"] == 20
    assert report["windows"]["control"]["trace"]["questions_with_loop"] == 1
    splunk = report["splunk"]
    assert splunk["vs_base"]["gained"] == splunk["gained"] == 1
    assert splunk["vs_base"]["by_kind"]["entity_count"]["gained"] == 0
    kinds = splunk["vs_control"]["by_kind"]
    assert kinds["entity_count"]["gained"] == 2
    assert kinds["attack_timing"]["gained"] == 1
    assert kinds["background"]["gained"] == 0
    assert report["transfer"]["vs_control"]["lost"] == 2
    assert report["transfer"]["vs_base"]["lost"] == 1
    assert "timing_diagnostic" not in report["transfer"]


def test_optional_arms_require_complete_distinct_matched_runs(runs):
    with pytest.raises(ValueError, match="both control directories"):
        compare_dev.paired_eval(**(runs | {"control_win": None}))
    with pytest.raises(ValueError, match="Transfer needs"):
        compare_dev.paired_eval(**(runs | {"transfer_candidate": None}))
    with pytest.raises(ValueError, match="Incomplete"):
        compare_dev.paired_eval(**(runs | {"transfer_size": 5}))
    with pytest.raises(ValueError, match="Mismatched control"):
        compare_dev.paired_eval(**(runs | {"transfer_control": runs["transfer_base"]}))
    same = {
        "control_win": runs["win_candidate"],
        "control_splunk": runs["splunk_candidate"],
        "transfer_control": runs["transfer_candidate"],
    }
    with pytest.raises(ValueError, match="distinct"):
        compare_dev.paired_eval(**(runs | same))
    trace = runs["transfer_control"] / "trajectories/jsonl/case.jsonl"
    trace.write_text(trace.read_text().replace("fixed prompt", "different prompt", 1))
    with pytest.raises(ValueError, match="System prompts differ"):
        compare_dev.paired_eval(**runs)


def test_timestamp_diagnostic_requires_explicit_zone_and_never_rescores(runs):
    for arm in ("control_splunk", "splunk_base", "splunk_candidate"):
        results = runs[arm] / "results.jsonl"
        grades = runs[arm] / "grades.jsonl"
        record = json.loads(results.read_text())
        rows = [json.loads(line) for line in grades.read_text().splitlines()]
        for index, value in ((22, "2024-01-02T03:04:05.321Z"), (26, "2024-01-02 03:04:05")):
            rows[index]["submitted"] = value
            record["graded_per_item"][str(index)].update(submitted=value, expected="2024-01-02T03:04:05Z")
        results.write_text(json.dumps(record))
        grades.write_text("\n".join(map(json.dumps, rows)))
    report = compare_dev.paired_eval(**runs)
    splunk = report["splunk"]
    assert splunk["candidate"]["correct"] == 19
    assert splunk["timing_diagnostic"]["candidate"] == {
        "questions": 11,
        "timestamp_references": 2,
        "same_second": 1,
        "same_second_graded_wrong": 1,
    }
    assert "2024-01-02" not in json.dumps(report)


def test_super_compares_one_pinned_base_to_one_fit_across_three_suites(tmp_path):
    base, trained = [], []
    for arm, folders, label in (
        ("base", base, f"/super/base {super_trial.REVISION}"),
        ("fit", trained, "/super/small/merged local"),
    ):
        for suite, size in super_trial.SUITES.items():
            path = save_run(tmp_path / arm / suite, size, 6 if arm == "base" else 8, label, suite)
            (path / "protocol.txt").write_text(
                f"Dataset practice/{suite}\nProvider Modal B200 TP2\nCheckpoint {label}\n"
                f"Server {super_trial.SERVER}\nModel openai/nemotron-super\nvLLM seed 42\n"
            )
            if size != 48:
                rows = [json.loads(row) for row in (path / "grades.jsonl").read_text().splitlines()]
                for i, row in enumerate(rows):
                    if i < (26 if size == 45 else 10):
                        row["kind"] = "attack_entity" if i % 2 else "attack_count"
                    else:
                        row["kind"] = "attack_timing" if i >= (37 if size == 45 else 10) else "background"
                (path / "grades.jsonl").write_text("\n".join(map(json.dumps, rows)))
            folders.append(path)
    report = compare_super.compare("small", base, trained)
    assert report["repeat"]
    assert report["run1-splunk-dev"]["changes"]["by_kind"]["entity_count"]["gained"] == 2
    with pytest.raises(ValueError, match="checkpoint"):
        compare_super.compare("other", base, trained)
    with pytest.raises(ValueError, match="seed"):
        for path in (base[2], trained[2]):
            protocol = path / "protocol.txt"
            protocol.write_text(protocol.read_text().replace("seed 42", "seed 77"))
        compare_super.compare("small", base, trained)
