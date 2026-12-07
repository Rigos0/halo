"""Attempts at practice questions by Codex in headless mode, one fresh session per question.

An attempt holds the commands Codex ran, what it wrote before each, its closing note and its answer.
"""

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cases
import yaml

MODEL = "gpt-6.2-sol"
EFFORT = "medium"
RETRY_EFFORT = "xhigh"
SESSIONS = 6
SESSION_TIMEOUT = 1200
TRIES = 3
VISIBLE_CHARACTERS = 5500
SPLUNK_TOOL_PATH = Path(__file__).resolve().parents[1] / "splunk_hunt" / "splunk_tool.py"
DEFAULT_SPLUNK_URL = "https://127.0.0.1:18089"
DEFAULT_SPLUNK_USER = "admin"
DEFAULT_SPLUNK_PASS = "socbench123"
SHELL_OPERATORS = frozenset({"|", "||", "&", "&&", ";", ";;", ">", ">>", "<", "<<", "(", ")"})

PROMPT = """You are a SOC analyst on a Windows threat hunt. Work in the current directory. The evidence is \
the file data/dataset.json, with one JSON event per line.

## Background scenario
{scenario}

## Question
{question}
{context}
## How to work
- Investigate with shell commands only: bash, coreutils, grep, sed, awk, jq, sqlite3 and python3 with its \
standard library. Use nothing else.
- Refer to the evidence by the relative path data/dataset.json.
- Before each command, write two short lines. `**Reflection**:` says what the previous output showed, and \
`**Thought**:` says what you will check next and why. Before the first command write only the Thought.
- Run at least one command on the evidence before you answer, whatever the context already tells you.
- Only the first {visible:,} characters of a command and its output together can be read, so keep every output \
well under that. Count, filter, select a few fields and cut long fields to about 200 characters instead of \
printing whole events.
- Write commands that exit with status 0. A search that may match nothing should still exit with 0.
- Work efficiently. A good investigation takes 5 to 12 commands.
- Derive the answer from the evidence only.
- When you are done, reply in the output format. `reflection` is one or two sentences on what the last output \
showed. `thought` is one sentence on why the value you give answers the question in the form it asks for. \
`answer` is the answer value alone: no other text and no code fence.
"""

SPLUNK_PROMPT = """You are a SOC analyst investigating security telemetry in Splunk. Work in the current directory \
using only the provided Splunk CLI script `splunk_tool.py`.

## Background scenario
{scenario}

## Question
{question}
{context}
## How to work
- Investigate using ONLY these two commands:
  - `python3 splunk_tool.py search "<keywords>"` (optionally with `--max-results N`)
  - `python3 splunk_tool.py query "<spl>"`
- Do NOT run any other shell command, pipe, redirect, or chain commands with `&&`, `;`, or `|`. Every command \
must be a single `python3 splunk_tool.py search ...` or `python3 splunk_tool.py query ...` invocation.
- Scope every query by `sourcetype` and narrow fields with `| stats`, `| table`, or `| head`. Never dump huge \
unfiltered `_raw` results.
- Before each command, write two short lines. `**Reflection**:` says what the previous output showed, and \
`**Thought**:` says what you will check next and why. Before the first command write only the Thought.
- Run at least one Splunk search or query before you answer, whatever the context already tells you.
- Only the first {visible:,} characters of a command and its output together can be read, so keep every output \
well under that.
- Write commands that exit with status 0.
- Work efficiently. A good investigation takes 5 to 12 calls.
- Derive the answer from the evidence only.
- When you are done, reply in the output format. `reflection` is one or two sentences on what the last output \
showed. `thought` is one sentence on why the value you give answers the question in the form it asks for. \
`answer` is the answer value alone: no other text and no code fence.
"""

CLOSING = "**Reflection**: {reflection}\n**Thought**: {thought}"
RETRY = """
## An earlier try
An earlier try at this question was discarded: {defect} Start again from the beginning and avoid that.
"""
CONTEXT = """
## Context from prior questions
Treat these as established facts.
{facts}
"""
QUERY_FORM = """
## The form of the answer
The answer is a detection query, and it is graded by running it.
- Write one SQL statement in the DuckDB dialect that starts with SELECT and reads FROM dataset, a table with one \
row per event and one column per event field. Quote a column whose name has a special character, such as "@timestamp".
- It must return the adversary's events and as few others as you can manage. A query that returns more than half \
the table fails.
- Detect the behaviour, so that the query would find this technique on another host on another day. Do not match \
on record numbers, process IDs, GUIDs, timestamps or host names.
- LIKE is case-sensitive in DuckDB. Use ILIKE or lower() where the case can vary.
"""

ANSWER_SCHEMA = {
    "type": "object",
    "properties": {"reflection": {"type": "string"}, "thought": {"type": "string"}, "answer": {"type": "string"}},
    "required": ["reflection", "thought", "answer"],
    "additionalProperties": False,
}


def is_splunk_case(config):
    return bool(config.get("has_server")) or config.get("env_prompt") == "splunk-bots"


def iter_cases(data_root):
    for path in sorted((data_root / "defense").glob("*/*/challenge.yaml")):
        family = path.parents[1].name
        yield f"defense/{family}/{path.parent.name}", path.parent, yaml.safe_load(path.read_text())


def splunk_index_for(config):
    datasets = config.get("datasets") or []
    if datasets and isinstance(datasets[0], dict) and datasets[0].get("splunk_index"):
        return str(datasets[0]["splunk_index"])
    return ""


def tokenize_command(command):
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


def parse_splunk_command(command):
    """Parse a single splunk_tool.py command into (tool_name, arguments), or None if invalid."""
    try:
        tokens = tokenize_command(command)
    except ValueError:
        return None
    if not tokens or any(token in SHELL_OPERATORS for token in tokens):
        return None
    head = Path(tokens[0]).name
    if head == "splunk_tool.py":
        rest = tokens[1:]
    elif head.startswith("python") and len(tokens) >= 2 and Path(tokens[1]).name == "splunk_tool.py":
        rest = tokens[2:]
    else:
        return None
    if not rest:
        return None
    action = rest[0]
    args = rest[1:]
    if action == "query":
        if len(args) != 1 or not args[0].strip():
            return None
        return "splunk_query", {"query": args[0]}
    if action == "search":
        keywords = None
        max_results = None
        index = 0
        while index < len(args):
            token = args[index]
            if token == "--max-results":
                if index + 1 >= len(args) or max_results is not None:
                    return None
                try:
                    max_results = int(args[index + 1])
                except ValueError:
                    return None
                index += 2
            elif token.startswith("--max-results="):
                if max_results is not None:
                    return None
                try:
                    max_results = int(token.split("=", 1)[1])
                except ValueError:
                    return None
                index += 1
            elif token.startswith("-"):
                return None
            else:
                if keywords is not None:
                    return None
                keywords = token
                index += 1
        if not keywords or not keywords.strip():
            return None
        payload = {"keywords": keywords}
        if max_results is not None:
            payload["max_results"] = max_results
        return "splunk_search", payload
    return None


def build_prompt(config, question, defect=None):
    facts = "\n".join(
        f"- Q{fact['question_number']}: {fact['question'].strip()} Answer: {fact['answer']}"
        for fact in question.get("dependency_context") or []
    )
    template = SPLUNK_PROMPT if is_splunk_case(config) else PROMPT
    prompt = template.format(
        scenario=config["scenario"].strip(),
        question=question["question"].strip(),
        context=CONTEXT.format(facts=facts) if facts else "",
        visible=VISIBLE_CHARACTERS,
    )
    prompt += QUERY_FORM if question.get("grading") == cases.QUERY_GRADING else ""
    return prompt + (RETRY.format(defect=defect) if defect else "")


def read_steps(events, splunk=False):
    """Return ([{thought, command, output, exit_code, ...}], usage) from a ``codex exec --json`` event stream."""
    steps, said, usage = [], [], {}
    for line in events.splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        item = event.get("item") or {}
        if event["type"] == "turn.completed":
            usage = event.get("usage") or {}
        elif event["type"] != "item.completed":
            continue
        elif item["type"] == "agent_message":
            said.append(item["text"].strip())
        elif item["type"] == "command_execution":
            words = shlex.split(item["command"])
            command = words[2] if len(words) == 3 and words[1] == "-lc" else item["command"]
            step = {
                "thought": "\n".join(said),
                "command": command,
                "output": item.get("aggregated_output") or "",
                "exit_code": item.get("exit_code"),
            }
            if splunk:
                parsed = parse_splunk_command(command)
                if parsed is not None:
                    tool_name, arguments = parsed
                    step["tool"] = tool_name
                    step["arguments"] = arguments
            steps.append(step)
            said = []
    return steps, usage


def find_defect(steps, splunk=False):
    """Return what would keep an attempt's steps out of training, as a sentence for its writer, or None."""
    if not steps:
        return "it answered without running a command."
    for number, step in enumerate(steps, 1):
        if not step["thought"]:
            return f"it ran command {number} without a note before it."
        if splunk and (
            step.get("tool") not in ("splunk_search", "splunk_query") or not isinstance(step.get("arguments"), dict)
        ):
            return f"its command {number} ran a shell command instead of splunk_tool.py."
        if step["exit_code"]:
            return f"its command {number} exited with status {step['exit_code']}."
        size = len(step["command"]) + len(step["output"])
        if size > VISIBLE_CHARACTERS:
            return f"its command {number} and the output were {size:,} characters long together."
    return None


def prepare_workspace(folder, config, workspace, splunk_tool_path=SPLUNK_TOOL_PATH):
    workspace.mkdir(parents=True, exist_ok=True)
    if is_splunk_case(config):
        if not splunk_tool_path.is_file():
            raise FileNotFoundError(f"Missing Splunk CLI script at {splunk_tool_path}")
        shutil.copy2(splunk_tool_path, workspace / "splunk_tool.py")
        return
    table = workspace / config["data_files"][0]
    table.parent.mkdir(parents=True, exist_ok=True)
    if not table.exists():
        os.link(folder / config["data_files"][0], table)


def build_session_env(config, splunk_env=None):
    env = dict(os.environ)
    if not is_splunk_case(config):
        return env
    if splunk_env:
        env.update(splunk_env)
    index = splunk_index_for(config)
    if index:
        env["SPLUNK_INDEX"] = index
    return env


def session(folder, config, question, out, model, effort, defect, splunk_env=None, splunk_tool_path=SPLUNK_TOOL_PATH):
    """Run one Codex session on a question. Return its attempt."""
    splunk = is_splunk_case(config)
    workspace = out / "workspace"
    prepare_workspace(folder, config, workspace, splunk_tool_path=splunk_tool_path)
    answer = (out / "answer.json").resolve()
    answer.unlink(missing_ok=True)
    schema = (out / "answer.schema.json").resolve()
    schema.write_text(json.dumps(ANSWER_SCHEMA))
    command = ["codex", "exec", "--ignore-user-config", "--model", model]
    command += ["--config", f'model_reasoning_effort="{effort}"', "--config", 'approval_policy="never"']
    if splunk:
        command += ["--config", "sandbox_workspace_write.network_access=true"]
    command += ["--skip-git-repo-check", "--ephemeral", "--sandbox", "workspace-write", "--json"]
    command += ["--output-schema", str(schema), "--output-last-message", str(answer), "-"]
    started = time.monotonic()
    try:
        run = subprocess.run(
            command,
            cwd=workspace,
            input=build_prompt(config, question, defect),
            text=True,
            capture_output=True,
            timeout=SESSION_TIMEOUT,
            env=build_session_env(config, splunk_env),
        )
        events, error = run.stdout, run.stderr[-2000:] if run.returncode else ""
    except subprocess.TimeoutExpired as expired:
        events, error = expired.stdout or "", f"no answer within {SESSION_TIMEOUT} seconds"
        events = events.decode() if isinstance(events, bytes) else events
    (out / "events.jsonl").write_text(events)
    steps, usage = read_steps(events, splunk=splunk)
    try:
        final = json.loads(answer.read_text())
    except (OSError, ValueError):
        final, error = {}, error or "the session ended without an answer in the output format"
    return {
        "model": model,
        "effort": effort,
        "answer": final.get("answer", "").strip(),
        "closing": CLOSING.format(**final) if final else "",
        "steps": steps,
        "seconds": round(time.monotonic() - started),
        "usage": usage,
        "error": error,
    }


def attempt(
    folder, config, question, out, model, effort, splunk_env=None, force=False, splunk_tool_path=SPLUNK_TOOL_PATH
):
    """Write a question's attempt, running sessions until one has no defect or the tries run out. Return it."""
    out.mkdir(parents=True, exist_ok=True)
    record = out / "attempt.json"
    splunk = is_splunk_case(config)
    made = (
        json.loads(record.read_text())
        if (record.exists() and not force)
        else {"tries": 0, "defect": "none made yet"}
    )
    while made["defect"] and made["tries"] < TRIES:
        again = session(
            folder,
            config,
            question,
            out,
            model,
            effort,
            made["tries"] and made["defect"],
            splunk_env=splunk_env,
            splunk_tool_path=splunk_tool_path,
        )
        if again["error"]:
            return again
        made = again | {"tries": made["tries"] + 1, "defect": find_defect(again["steps"], splunk=splunk)}
        record.write_text(json.dumps(made, indent=1))
    return made | {"error": ""}


def load_failed_grades(grades_path):
    """Return {(case_folder_name, question_id): grade_record} for every failed question in grades.jsonl."""
    failed = {}
    for line in grades_path.read_text().splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if not (record.get("correct") and record.get("precise")):
            case_name = record["case"].rsplit("/", 1)[-1]
            failed[case_name, record["question"]] = record
    return failed


def normalize_answer(value):
    return " ".join(str(value or "").strip().lower().split())


def collect_suspected_bad_labels(jobs, attempts, failed_grades, prior_answers):
    """Return records where two independent attempts agreed on the same non-key answer."""
    suspected = []
    for (name, folder, _config, question), made in zip(jobs, attempts, strict=True):
        if made.get("error"):
            continue
        key = (folder.name, question["id"])
        grade = failed_grades.get(key)
        if grade is None:
            continue
        prior = (prior_answers.get(key) or grade.get("submitted") or "").strip()
        retry = (made.get("answer") or "").strip()
        answer_key = question.get("answer")
        if not prior or not retry:
            continue
        if normalize_answer(prior) == normalize_answer(retry) and normalize_answer(retry) != normalize_answer(
            answer_key
        ):
            suspected.append(
                {
                    "case": name,
                    "question": question["id"],
                    "kind": question.get("kind", ""),
                    "prior_answer": prior,
                    "retry_answer": retry,
                    "answer_key": answer_key,
                    "grade_detail": grade.get("detail", ""),
                }
            )
    return suspected


def main():
    parser = argparse.ArgumentParser(description="Have Codex attempt every question of a set of practice cases")
    parser.add_argument("data_root", type=Path)
    parser.add_argument("out", type=Path, help="Folder for the attempts; those in it without a defect are kept")
    parser.add_argument("--model", default=MODEL)
    parser.add_argument("--effort", default=None)
    parser.add_argument("--sessions", type=int, default=SESSIONS, help="Codex sessions to run at once")
    parser.add_argument("--splunk-url", default=os.environ.get("SPLUNK_URL", DEFAULT_SPLUNK_URL))
    parser.add_argument("--splunk-user", default=os.environ.get("SPLUNK_USER", DEFAULT_SPLUNK_USER))
    parser.add_argument("--splunk-pass", default=os.environ.get("SPLUNK_PASS", DEFAULT_SPLUNK_PASS))
    parser.add_argument(
        "--retry-failed",
        type=Path,
        default=None,
        help="Prior grades.jsonl; retry only failed questions at xhigh effort and flag agreeing non-key answers",
    )
    args = parser.parse_args()
    effort = args.effort or (RETRY_EFFORT if args.retry_failed else EFFORT)
    splunk_env = {
        "SPLUNK_URL": args.splunk_url,
        "SPLUNK_USER": args.splunk_user,
        "SPLUNK_PASS": args.splunk_pass,
    }
    jobs = [
        (name, folder, config, question)
        for name, folder, config in iter_cases(args.data_root)
        for question in config["questions"]
    ]
    failed_grades = {}
    prior_answers = {}
    if args.retry_failed:
        failed_grades = load_failed_grades(args.retry_failed)
        jobs = [job for job in jobs if (job[1].name, job[3]["id"]) in failed_grades]
        for _name, folder, _config, question in jobs:
            record = args.out / folder.name / question["id"] / "attempt.json"
            if record.exists():
                prior_answers[folder.name, question["id"]] = json.loads(record.read_text()).get("answer", "")
    with ThreadPoolExecutor(args.sessions) as pool:
        attempts = list(
            pool.map(
                lambda job: attempt(
                    job[1],
                    job[2],
                    job[3],
                    args.out / job[1].name / job[3]["id"],
                    args.model,
                    effort,
                    splunk_env=splunk_env,
                    force=bool(args.retry_failed),
                ),
                jobs,
            )
        )
    if args.retry_failed:
        args.out.mkdir(parents=True, exist_ok=True)
        suspected = collect_suspected_bad_labels(jobs, attempts, failed_grades, prior_answers)
        (args.out / "suspected_bad_labels.json").write_text(json.dumps(suspected, indent=2) + "\n")
        sys.stdout.write(f"Flagged {len(suspected)} suspected bad labels in {args.out / 'suspected_bad_labels.json'}\n")
    failed = [(job[0], job[3]["id"], made["error"]) for job, made in zip(jobs, attempts, strict=True) if made["error"]]
    for name, question, error in failed:
        sys.stderr.write(f"{name} {question}: {error}\n")
    defects = sum(bool(made.get("defect")) for made in attempts)
    sessions = sum(made.get("tries", 0) for made in attempts)
    sys.stdout.write(
        f"{len(jobs) - len(failed)} of {len(jobs)} attempts recorded in {args.out}, {defects} of them with a defect "
        f"after {TRIES} tries; {sessions} sessions in all\n"
    )
    if failed:
        raise SystemExit(f"{len(failed)} sessions failed; run again to retry them")


if __name__ == "__main__":
    main()
