import hashlib
import importlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import tokenize
import types
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

import yaml

INCIDENT_DIR = Path(__file__).resolve().parent
WINDOWS_DIR = INCIDENT_DIR / "windows_hunt"
for folder in (str(INCIDENT_DIR), str(WINDOWS_DIR)):
    if folder not in sys.path:
        sys.path.insert(0, folder)

codex_attempts = importlib.import_module("codex_attempts")
regression_rows = importlib.import_module("regression_rows")
replay_server = importlib.import_module("replay_server")
review_pack = importlib.import_module("review_pack")
training_rows = importlib.import_module("training_rows")

OWNED_PYTHON_FILES = (
    WINDOWS_DIR / "codex_attempts.py",
    WINDOWS_DIR / "replay_server.py",
    WINDOWS_DIR / "training_rows.py",
    INCIDENT_DIR / "regression_rows.py",
    INCIDENT_DIR / "review_pack.py",
    INCIDENT_DIR / "modal_eval.py",
    INCIDENT_DIR / "splunk_sft" / "modal_job.py",
    INCIDENT_DIR / "test_pipeline.py",
)


def load_modal_eval_module():
    saved = {name: sys.modules.get(name) for name in ("modal", "dotenv")}
    stub_modal = types.ModuleType("modal")
    stub_dotenv = types.ModuleType("dotenv")
    stub_dotenv.dotenv_values = lambda *_args, **_kwargs: {}
    sys.modules["modal"] = stub_modal
    sys.modules["dotenv"] = stub_dotenv
    try:
        spec = importlib.util.spec_from_file_location("modal_eval_under_test", INCIDENT_DIR / "modal_eval.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for name, previous in saved.items():
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


def make_tool_row(source, case_name, question, kind, step, tool_name, arguments, observation, final_answer=None):
    tools = [
        {
            "type": "function",
            "function": {
                "name": tool_name,
                "description": f"Run {tool_name}.",
                "parameters": {"type": "object", "properties": {}, "required": []},
            },
        }
    ]
    call = {
        "id": "call_00",
        "type": "function",
        "function": {"name": tool_name, "arguments": json.dumps(arguments)},
    }
    messages = [
        {"role": "system", "content": "You are an analyst."},
        {"role": "user", "content": f"Investigate {case_name} {question}."},
        {"role": "assistant", "content": "", "reasoning_content": "**Thought**: check logs.", "tool_calls": [call]},
    ]
    if final_answer is not None:
        messages.append({"role": "tool", "tool_call_id": "call_00", "content": observation})
        messages.append({"role": "assistant", "content": final_answer})
    return {
        "source": source,
        "case": case_name,
        "question": question,
        "kind": kind,
        "step": step,
        "messages": messages,
        "tools_json": json.dumps(tools),
    }


class TestSplunkCodexAttempts(unittest.TestCase):
    def test_parse_splunk_command_handles_search_and_query_variants(self):
        self.assertEqual(
            codex_attempts.parse_splunk_command('python3 splunk_tool.py search "powershell -enc"'),
            ("splunk_search", {"keywords": "powershell -enc"}),
        )
        self.assertEqual(
            codex_attempts.parse_splunk_command('python splunk_tool.py search "mimikatz" --max-results 50'),
            ("splunk_search", {"keywords": "mimikatz", "max_results": 50}),
        )
        self.assertEqual(
            codex_attempts.parse_splunk_command('./splunk_tool.py search --max-results=10 "svchost"'),
            ("splunk_search", {"keywords": "svchost", "max_results": 10}),
        )
        spl = 'index=paws sourcetype="WinEventLog:Security" | stats count by Account_Name | head 20'
        self.assertEqual(
            codex_attempts.parse_splunk_command(f"python3 splunk_tool.py query '{spl}'"),
            ("splunk_query", {"query": spl}),
        )

    def test_parse_splunk_command_rejects_arbitrary_shell_and_chaining(self):
        bad_commands = [
            "ls -la",
            "python3 -c 'print(1)'",
            'python3 splunk_tool.py search "foo" | head -n 5',
            'python3 splunk_tool.py search "foo" && ls',
            'python3 splunk_tool.py query "index=paws"; id',
            'python3 splunk_tool.py search "foo" > out.txt',
            "python3 splunk_tool.py search",
            "python3 splunk_tool.py query",
            'python3 splunk_tool.py search "foo" --max-results nope',
        ]
        for command in bad_commands:
            self.assertIsNone(codex_attempts.parse_splunk_command(command), command)

    def test_read_steps_and_find_defect_for_splunk_attempts(self):
        stream = [
            {"type": "item.completed", "item": {"type": "agent_message", "text": "**Thought**: inspect sourcetypes."}},
            {
                "type": "item.completed",
                "item": {
                    "type": "command_execution",
                    "command": '/bin/bash -lc "python3 splunk_tool.py query \'index=paws | stats count by sourcetype\'"',
                    "aggregated_output": "sourcetype,count\nxmlwineventlog,42\n",
                    "exit_code": 0,
                },
            },
            {"type": "turn.completed", "usage": {"output_tokens": 20}},
        ]
        events = "\n".join(json.dumps(event) for event in stream)
        steps, usage = codex_attempts.read_steps(events, splunk=True)
        self.assertEqual(usage, {"output_tokens": 20})
        self.assertEqual(steps[0]["tool"], "splunk_query")
        self.assertEqual(steps[0]["arguments"], {"query": "index=paws | stats count by sourcetype"})
        self.assertIsNone(codex_attempts.find_defect(steps, splunk=True))

        shell_stream = [
            {"type": "item.completed", "item": {"type": "agent_message", "text": "**Thought**: list files."}},
            {
                "type": "item.completed",
                "item": {
                    "type": "command_execution",
                    "command": "/bin/bash -lc 'ls -la'",
                    "aggregated_output": "splunk_tool.py\n",
                    "exit_code": 0,
                },
            },
        ]
        shell_steps, _ = codex_attempts.read_steps("\n".join(json.dumps(e) for e in shell_stream), splunk=True)
        self.assertEqual(
            codex_attempts.find_defect(shell_steps, splunk=True),
            "its command 1 ran a shell command instead of splunk_tool.py.",
        )

    def test_splunk_workspace_env_and_prompt(self):
        config = {
            "scenario": "PAWS network intrusion.",
            "has_server": True,
            "env_prompt": "splunk-bots",
            "datasets": [{"splunk_index": "paws"}],
        }
        question = {"id": "q1", "question": "Which host ran encoded PowerShell?"}
        prompt = codex_attempts.build_prompt(config, question)
        self.assertIn("splunk_tool.py search", prompt)
        self.assertIn("splunk_tool.py query", prompt)
        env = codex_attempts.build_session_env(config, {"SPLUNK_URL": "https://127.0.0.1:18089"})
        self.assertEqual(env["SPLUNK_INDEX"], "paws")
        self.assertEqual(env["SPLUNK_URL"], "https://127.0.0.1:18089")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fake_tool = root / "splunk_tool.py"
            fake_tool.write_text("print('ok')\n")
            workspace = root / "ws"
            codex_attempts.prepare_workspace(root, config, workspace, splunk_tool_path=fake_tool)
            self.assertTrue((workspace / "splunk_tool.py").is_file())

    def test_retry_failed_and_suspected_bad_labels(self):
        with tempfile.TemporaryDirectory() as folder:
            grades_path = Path(folder) / "grades.jsonl"
            grades_path.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "case": "defense/EchoLakeSplunk/paws-1",
                                "question": "q1",
                                "submitted": "10.0.0.9",
                                "correct": False,
                                "precise": False,
                                "detail": "mismatch",
                            }
                        ),
                        json.dumps(
                            {
                                "case": "defense/EchoLakeSplunk/paws-1",
                                "question": "q2",
                                "submitted": "admin",
                                "correct": True,
                                "precise": True,
                                "detail": "match",
                            }
                        ),
                        "all: 1/2 correct",
                    ]
                )
            )
            failed = codex_attempts.load_failed_grades(grades_path)
            self.assertEqual(list(failed), [("paws-1", "q1")])
            jobs = [("defense/EchoLakeSplunk/paws-1", Path(folder) / "paws-1", {}, {"id": "q1", "answer": "10.0.0.5", "kind": "ip"})]
            attempts = [{"answer": "10.0.0.9", "error": ""}]
            suspected = codex_attempts.collect_suspected_bad_labels(jobs, attempts, failed, {("paws-1", "q1"): "10.0.0.9"})
            self.assertEqual(len(suspected), 1)
            self.assertEqual(suspected[0]["retry_answer"], "10.0.0.9")
            self.assertEqual(suspected[0]["answer_key"], "10.0.0.5")
            different = codex_attempts.collect_suspected_bad_labels(
                jobs, [{"answer": "10.0.0.5", "error": ""}], failed, {("paws-1", "q1"): "10.0.0.9"}
            )
            self.assertEqual(different, [])


class TestReplayServerRouting(unittest.TestCase):
    def test_replay_routes_splunk_and_bash_tools(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            case = root / "defense" / "splunk-bots" / "paws-1"
            case.mkdir(parents=True)
            config = {
                "scenario": "PAWS Splunk investigation.",
                "has_server": True,
                "questions": [{"id": "q1"}],
            }
            (case / "challenge.yaml").write_text(yaml.safe_dump(config))
            attempt = {
                "steps": [
                    {
                        "thought": "**Thought**: search powershell.",
                        "command": 'python3 splunk_tool.py search "powershell" --max-results 15',
                        "tool": "splunk_search",
                        "arguments": {"keywords": "powershell", "max_results": 15},
                    },
                    {
                        "thought": "**Reflection**: found host.\n**Thought**: aggregate.",
                        "command": "python3 splunk_tool.py query 'index=paws | stats count by host'",
                        "tool": "splunk_query",
                        "arguments": {"query": "index=paws | stats count by host"},
                    },
                ],
                "closing": "**Reflection**: PAWS-WS01.\n**Thought**: submit host.",
                "answer": "PAWS-WS01",
            }
            (root / "attempts" / "paws-1" / "q1").mkdir(parents=True)
            (root / "attempts" / "paws-1" / "q1" / "attempt.json").write_text(json.dumps(attempt))
            replay = replay_server.Replay(root, root / "attempts", root / "replay.jsonl")
            tools = [
                {"function": {"name": name}} for name in ("splunk_search", "splunk_query", "submit_answer")
            ]
            messages = [
                {"role": "system", "content": "Investigate in Splunk."},
                {"role": "user", "content": "PAWS Splunk investigation.\n(id=q1)"},
            ]
            first = replay.respond({"messages": messages, "tools": tools})
            self.assertEqual(first["tool_calls"][0]["function"]["name"], "splunk_search")
            self.assertEqual(
                json.loads(first["tool_calls"][0]["function"]["arguments"]),
                {"keywords": "powershell", "max_results": 15},
            )
            messages += [{"role": "assistant", "content": ""}, {"role": "tool", "content": "rows"}]
            second = replay.respond({"messages": messages, "tools": tools})
            self.assertEqual(second["tool_calls"][0]["function"]["name"], "splunk_query")
            self.assertEqual(
                json.loads(second["tool_calls"][0]["function"]["arguments"]),
                {"query": "index=paws | stats count by host"},
            )
            messages += [{"role": "assistant", "content": ""}, {"role": "tool", "content": "PAWS-WS01, 4"}]
            final = replay.respond({"messages": messages, "tools": tools})
            self.assertEqual(final["tool_calls"][0]["function"]["name"], "submit_answer")
            self.assertEqual(json.loads(final["tool_calls"][0]["function"]["arguments"]), {"answer": "PAWS-WS01"})

    def test_step_call_rewrites_bash_paths_when_tool_is_explicit_or_omitted(self):
        name, args = replay_server.step_call({"command": "cat data/dataset.json"})
        self.assertEqual((name, args), ("bash_exec", {"command": "cat /workspace/data/dataset.json"}))
        name2, args2 = replay_server.step_call(
            {"tool": "bash_exec", "command": "ignored", "arguments": {"command": "wc -l data/dataset.json"}}
        )
        self.assertEqual((name2, args2), ("bash_exec", {"command": "wc -l /workspace/data/dataset.json"}))


class TestTrainingRowsAndMerge(unittest.TestCase):
    def test_find_defect_supports_splunk_tools_without_shell_prefix(self):
        call = {"function": {"name": "splunk_query", "arguments": json.dumps({"query": "index=paws | stats count"})}}
        entry = {
            "messages": [
                {"role": "system", "content": "SOC"},
                {"role": "user", "content": "Count events"},
                {"role": "assistant", "content": "", "tool_calls": [call]},
                {"role": "tool", "content": "count\n42\n"},
            ]
        }
        attempt = {
            "steps": [
                {
                    "thought": "**Thought**: count.",
                    "command": "python3 splunk_tool.py query 'index=paws | stats count'",
                    "tool": "splunk_query",
                    "arguments": {"query": "index=paws | stats count"},
                    "output": "count  42",
                    "exit_code": 0,
                }
            ]
        }
        passed = {"correct": True, "precise": True}
        self.assertIsNone(training_rows.find_defect(entry, attempt, passed))
        entry_mismatch = {"messages": [*entry["messages"][:-1], {"role": "tool", "content": "count\n99\n"}]}
        self.assertEqual(
            training_rows.find_defect(entry_mismatch, attempt, passed), "the sandbox printed something else"
        )
        entry_cut = {"messages": [*entry["messages"][:-1], {"role": "tool", "content": "x\n... [100 bytes truncated]"}]}
        self.assertEqual(training_rows.find_defect(entry_cut, attempt, passed), "the harness cut an output")

    def test_merge_rows_validates_normalizes_and_shuffles_deterministically(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            win = root / "win.jsonl"
            spl = root / "spl.jsonl"
            reg = root / "reg.jsonl"
            win_row = make_tool_row("windows_hunt", "h1", "q1", "technique", 0, "bash_exec", {"command": "ls"}, "ok")
            bad_user_end = {
                "messages": [{"role": "user", "content": "incomplete"}],
                "tools_json": win_row["tools_json"],
            }
            bad_marker = make_tool_row(
                "windows_hunt", "h1", "q2", "technique", 1, "bash_exec", {"command": "ls"}, "ok", "<tool_response>bad"
            )
            win.write_text("\n".join([json.dumps(win_row), "not-json", json.dumps(bad_user_end), json.dumps(bad_marker)]) + "\n")
            spl_row = make_tool_row("splunk_hunt", "p1", "q1", "ip", 0, "splunk_search", {"keywords": "cmd"}, "10.0.0.1")
            spl_row["messages"][-1]["content"] = None
            spl_row["messages"][-1]["tool_calls"][0]["function"]["arguments"] = {"keywords": "cmd"}
            spl.write_text(json.dumps(spl_row) + "\n")
            reg_row = make_tool_row("cloud_opsbench", "c1", "c1", "cloud_opsbench", 1, "GetResources", {"namespace": "b"}, "pods", '{"root_cause": "oom"}')
            reg.write_text(json.dumps(reg_row) + "\n")

            sources = [("windows_hunt", win), ("splunk_hunt", spl), ("cloud_opsbench", reg)]
            merged_a, dropped_a, by_source, _ = training_rows.merge_rows(sources, seed=42)
            merged_b, _, _, _ = training_rows.merge_rows(sources, seed=42)
            self.assertEqual(merged_a, merged_b)
            self.assertEqual(len(merged_a), 3)
            self.assertEqual(dict(by_source), {"windows_hunt": 1, "splunk_hunt": 1, "cloud_opsbench": 1})
            self.assertEqual(dropped_a["invalid JSON line"], 1)
            self.assertEqual(dropped_a["does not end on an assistant turn"], 1)
            self.assertEqual(dropped_a["forbidden marker in final assistant turn"], 1)
            for row in merged_a:
                self.assertEqual(row["messages"][-1]["role"], "assistant")
                self.assertIsInstance(row["messages"][-1]["content"], str)
                for msg in row["messages"]:
                    for call in msg.get("tool_calls") or []:
                        self.assertIsInstance(call["function"]["arguments"], str)
                        self.assertIsInstance(json.loads(call["function"]["arguments"]), dict)


class TestRegressionRows(unittest.TestCase):
    def test_step_expansion_truncation_and_datamind_rejection(self):
        long_output = "L" * 9500
        demo = {
            "id": "demo-1",
            "messages": [
                {"role": "user", "content": "Diagnose boutique frontend latency."},
                {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "GetResources",
                                "arguments": json.dumps({"namespace": "boutique", "resource_type": "pod", "name": None}),
                            },
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "call_1", "content": long_output},
                {"role": "assistant", "content": '{"fault_object": "pod/frontend", "root_cause": "oom"}'},
            ],
        }
        incomplete = {
            "id": "demo-bad",
            "messages": [
                {"role": "user", "content": "Check pods."},
                {
                    "role": "assistant",
                    "tool_calls": [
                        {"id": "call_1", "type": "function", "function": {"name": "GetResources", "arguments": "{}"}}
                    ],
                },
            ],
        }
        self.assertIsNone(regression_rows.normalize_demonstration(incomplete))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bad_path = root / "datamind-train.jsonl"
            bad_path.write_text(json.dumps(demo) + "\n")
            with self.assertRaisesRegex(ValueError, "DataMind"):
                regression_rows.read_jsonl(bad_path)
            good_path = root / "telemetry-train.jsonl"
            good_path.write_text("\n".join([json.dumps(demo), json.dumps(incomplete)]) + "\n")
            rows, eligible, _ = regression_rows.build_split(good_path, count=1, seed=42)
            self.assertEqual(eligible, 1)
            self.assertEqual(len(rows), 2)
            self.assertEqual([r["step"] for r in rows], [0, 1])
            for row in rows:
                self.assertEqual(row["messages"][-1]["role"], "assistant")
                self.assertIsInstance(row["messages"][-1]["content"], str)
                tools = json.loads(row["tools_json"])
                self.assertEqual([t["function"]["name"] for t in tools], ["GetResources"])
            tool_obs = rows[1]["messages"][2]["content"]
            self.assertTrue(tool_obs.endswith(regression_rows.TRUNCATION_SUFFIX))
            self.assertEqual(len(tool_obs), regression_rows.MAX_TOOL_OUTPUT_CHARS + len(regression_rows.TRUNCATION_SUFFIX))


class TestReviewPack(unittest.TestCase):
    def test_generates_self_contained_html_and_json_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            rows = []
            for idx in range(6):
                rows.append(
                    make_tool_row(
                        "windows_hunt", f"w{idx}", "q1", "detection_query", 1, "bash_exec", {"command": "jq ."}, "ok", "SELECT * FROM dataset"
                    )
                )
                rows.append(
                    make_tool_row(
                        "splunk_hunt", f"s{idx}", "q1", "splunk_entity", 1, "splunk_query", {"query": "index=paws"}, "res", "10.0.0.1"
                    )
                )
                rows.append(
                    make_tool_row(
                        "cloud_opsbench", f"c{idx}", f"c{idx}", "cloud_opsbench", 1, "GetResources", {"namespace": "b"}, "pods", '{"root_cause": "cpu"}'
                    )
                )
            rows_path = root / "merged.jsonl"
            rows_path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            win_grades = root / "win_grades.jsonl"
            win_grades.write_text(
                "\n".join(
                    [
                        json.dumps({"case": "defense/EchoLakeHunt/w0", "question": "q1", "kind": "detection_query", "submitted": "SELECT 1", "correct": True, "precise": True}),
                        json.dumps({"case": "defense/EchoLakeHunt/w9", "question": "q1", "kind": "detection_query", "submitted": "", "correct": False, "precise": False}),
                    ]
                )
                + "\n"
            )
            audit_path = root / "audit.json"
            audit_path.write_text(
                json.dumps(
                    {
                        "rows": len(rows),
                        "calls": len(rows),
                        "tokens": 50000,
                        "assistant_tokens": 8000,
                        "longest": 4200,
                        "dataset_sha256": hashlib.sha256(rows_path.read_bytes()).hexdigest(),
                    }
                )
            )
            out_html = root / "review_pack.html"
            summary, out_json = review_pack.generate_review_pack(
                rows_path, out_html, windows_grades=win_grades, audit_path=audit_path, seed=42
            )
            self.assertEqual(summary["total_rows"], 18)
            self.assertEqual(summary["sample_count"], 15)
            self.assertTrue(summary["audit"]["sha256_matches_rows"])
            self.assertEqual(summary["grades"]["windows_hunt"]["kept_in_rows"], 1)
            self.assertEqual(summary["grades"]["windows_hunt"]["failed_grader"], 1)
            self.assertTrue(out_json.is_file())
            rendered = out_html.read_text()
            self.assertIn("Incident Detective SFT Review Pack", rendered)
            self.assertIn("Splunk (BOTS)", rendered)
            self.assertIn("MATCH SHA-256", rendered)
            self.assertEqual(rendered.count("class='sample-card'"), 15)

    def test_cli_merge_and_review_pack_end_to_end(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            win = root / "win.jsonl"
            spl = root / "spl.jsonl"
            reg = root / "reg.jsonl"
            merged = root / "merged.jsonl"
            report = root / "report.html"
            win.write_text(
                json.dumps(make_tool_row("windows_hunt", "w1", "q1", "technique", 0, "bash_exec", {"command": "ls"}, "ok"))
                + "\n"
            )
            spl.write_text(
                json.dumps(
                    make_tool_row("splunk_hunt", "s1", "q1", "ip", 0, "splunk_search", {"keywords": "cmd"}, "10.0.0.1")
                )
                + "\n"
            )
            reg.write_text(
                json.dumps(
                    make_tool_row(
                        "cloud_opsbench", "c1", "c1", "cloud_opsbench", 1, "GetResources", {"namespace": "b"}, "pods", '{"root_cause": "oom"}'
                    )
                )
                + "\n"
            )
            merge_run = subprocess.run(
                [
                    sys.executable,
                    str(WINDOWS_DIR / "training_rows.py"),
                    "merge",
                    "--windows",
                    str(win),
                    "--splunk",
                    str(spl),
                    "--regression",
                    str(reg),
                    "--seed",
                    "7",
                    "--out",
                    str(merged),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Merged 3 rows", merge_run.stdout)
            review_run = subprocess.run(
                [
                    sys.executable,
                    str(INCIDENT_DIR / "review_pack.py"),
                    "--rows",
                    str(merged),
                    "--out",
                    str(report),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("3 rows, 3 samples", review_run.stdout)
            self.assertTrue(report.is_file())
            self.assertTrue(report.with_suffix(".json").is_file())


class TestModalConfigAndCodeStyle(unittest.TestCase):
    def test_scoped_replay_requires_identical_training_cases_and_archive(self):
        module = load_modal_eval_module()
        scope = "decision-training-v1"
        manifest = {
            "scope": scope, "split": "train", "archive_bytes": 4,
            "verified_counts": {"northstar": {}},
            "archive_path": f"/{scope}/splunk-indexes/splunk-indexes.tar.zst",
            "archive_sha256": hashlib.sha256(b"data").hexdigest(),
        }
        name = "defense/splunk-practice/northstar/challenge.yaml"
        files = {
            manifest["archive_path"]: b"data", f"/{scope}/splunk-indexes/manifest.json": json.dumps(manifest).encode(),
            f"/{scope}/decision-train/{name}": b"case",
        }
        volume = types.SimpleNamespace(read_file=lambda path: [files[path]], listdir=lambda _: [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "decision-replay-1"
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b"case")
            self.assertEqual(module.training_archive(volume, scope, root).read(), b"data")
            with self.assertRaisesRegex(ValueError, "isolated"):
                module.training_archive(volume, "decision-transfer-1", root)
            files[manifest["archive_path"]] = b"fake"
            with self.assertRaisesRegex(ValueError, "digest"):
                module.training_archive(volume, scope, root)
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "challenge differs"):
                module.training_archive(volume, scope, root)

    def test_scoring_cannot_launch_a_new_evaluation(self):
        module = load_modal_eval_module()
        run = "20261206T191747Z.OnkTMe"
        for args in (
            ["defense", "--score-run", "../" + run],
            ["defense", "--score-run", run, "--checkpoint", "candidate"],
            ["offline", "--score-run", run, "--seed", "42"],
            ["practice", "--score-run", run],
            ["defense", "--seed", "-1"],
            ["offline", "--checkpoint", "candidate@main"],
            ["practice", "--workspace", "other", "--dev-set", "run1-win-dev", "--checkpoint", "candidate"],
            ["practice", "--hosted-base", "super"],
            ["practice", "--training-scope", "decision-training-rm-04"],
            ["practice", "--hosted-base", "super", "--training-scope", "decision-transfer-rm-04"],
            ["practice", "--hosted-base", "super", "--training-scope", "decision-training-other"],
            ["practice", "--hosted-base", "super", "--dev-set", "run1-splunk-dev", "--schema-reminder"],
            ["practice", "--hosted-base", "lightning", "--training-scope", "decision-training-rm-04", "--schema-reminder"],
            ["practice", "--hosted-base", "super", "--training-scope", "decision-training-rm-04", "--investigation-guide"],
            ["practice", "--hosted-base", "lightning", "--dev-set", "run1-splunk-dev", "--investigation-guide"],
            ["practice", "--hosted-base", "lightning", "--transfer-scope", "decision-transfer-1", "--investigation-guide"],
            ["practice", "--transfer-scope", "decision-transfer-1"],
            ["practice", "--hosted-base", "super", "--transfer-scope", "decision-training-1"],
            ["defense", "--hosted-base", "super", "--transfer-scope", "decision-transfer-1"],
            ["practice", "--hosted-base", "lightning", "--transfer-scope", "decision-transfer-1", "--checkpoint", "c"],
        ):
            with (
                self.subTest(args=args),
                patch.object(sys, "argv", ["modal_eval.py", *args]),
                redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as failure:
                    module.main()
                self.assertEqual(failure.exception.code, 2)

    def test_saved_defense_run_must_match_harness_and_data(self):
        module = load_modal_eval_module()
        volume = types.SimpleNamespace(read_file=lambda path: [b"Cisco different\nDataset different\n"])
        with self.assertRaisesRegex(ValueError, "pinned evaluation"):
            module.score_saved(None, None, volume, "defense", "20261206T191747Z.OnkTMe")

    def test_paired_protocol_ignores_checkpoint_and_run_path_but_keeps_seed_and_server(self):
        module = load_modal_eval_module()

        def digest(name, seed, image):
            protocol = (
                f"Cisco {module.CISCO}\nDataset {module.DATASET}\nProvider Modal H100\n"
                f"Checkpoint {name}\nServer {module.SERVER}\nvLLM seed {seed}\n"
                f"Investigator image sha256:{image}\nSplunk image sha256:example\n"
            )
            request = json.dumps({"main_phase_list": f"/{name}/main.jsonl"})
            volume = types.SimpleNamespace(
                read_file=lambda p: [(protocol if p.endswith("protocol.txt") else request).encode()]
            )
            return module.saved_protocol(volume, "defense", "20261206T191747Z.OnkTMe")["protocol_sha256"]

        base = digest("base", 42, "first")
        self.assertEqual(base, digest("trained", 42, "first"))
        self.assertNotEqual(base, digest("trained", 43, "first"))
        self.assertNotEqual(base, digest("trained", 42, "second"))

    def test_modal_eval_checkpoint_and_splunk_detection(self):
        modal_eval = load_modal_eval_module()
        self.assertEqual(modal_eval.EVAL_GPU, "H100!")
        model, rev, is_local, cmd = modal_eval.resolve_vllm_target(None)
        self.assertEqual((model, rev, is_local), (modal_eval.CHECKPOINT, modal_eval.REVISION, False))
        self.assertIn("--revision", cmd)

        model, rev, is_local, cmd = modal_eval.resolve_vllm_target("/artifacts/run-1/merged")
        self.assertEqual((model, rev, is_local), ("/artifacts/run-1/merged", "", True))
        self.assertNotIn("--revision", cmd)
        self.assertIn("--reasoning-parser", cmd)

        model, rev, is_local, cmd = modal_eval.resolve_vllm_target("org/my-ckpt@abc123")
        self.assertEqual((model, rev, is_local), ("org/my-ckpt", "abc123", False))
        self.assertIn("abc123", cmd)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            case = root / "defense" / "EchoLakeSplunk" / "paws-1"
            case.mkdir(parents=True)
            (case / "challenge.yaml").write_text(yaml.safe_dump({"has_server": True}))
            self.assertTrue(modal_eval.has_splunk_practice_cases(root))

    def test_expert_training_has_three_hours_and_a_separate_merge_budget(self):
        source = (INCIDENT_DIR / "splunk_sft" / "modal_job.py").read_text()
        self.assertIn("TRAIN_SECONDS = 10800", source)
        self.assertIn("timeout=TRAIN_SECONDS,", source)
        self.assertIn("timeout=TRAIN_SECONDS + 4500,", source)

    def test_owned_python_files_contain_zero_comments(self):
        for path in OWNED_PYTHON_FILES:
            source = path.read_text()
            comments = [
                tok.string
                for tok in tokenize.generate_tokens(io.StringIO(source).readline)
                if tok.type == tokenize.COMMENT
            ]
            self.assertEqual(comments, [], f"Unexpected comments in {path}: {comments}")


if __name__ == "__main__":
    unittest.main()
