"""Training rows from recorded attempts that Sec-ACE's harness replayed and graded.

A row is one step of one question: the conversation the harness sent at that step, then the notes and the
tool call that answered it. An attempt makes rows only if its answer passed and the harness showed the
model what the attempt's writer saw.
"""

import argparse
import json
import random
import re
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

import replay_server

HARNESS_CUT = re.compile(r"\n\.\.\. \[\d+ bytes truncated\]$")
FORBIDDEN_TARGET_MARKERS = ("<tool_response>", "<|im_start|>user")


def squash(text):
    return " ".join(text.split())


def find_defect(entry, attempt, grade):
    """Return why a replayed attempt makes no training row, or None when it makes one."""
    if not (grade["correct"] and grade["precise"]):
        return "the answer failed the grader"
    if not attempt["steps"]:
        return "the writer ran no command"
    messages = entry["messages"]
    calls = [message["tool_calls"][0]["function"] for message in messages if message["role"] == "assistant"]
    shown = [message["content"] for message in messages if message["role"] == "tool"]
    if not (len(attempt["steps"]) == len(calls) == len(shown)):
        return "the replay step count did not match"
    for step, call, observation in zip(attempt["steps"], calls, shown, strict=True):
        if step["exit_code"]:
            return "a command failed"
        if HARNESS_CUT.search(observation):
            return "the harness cut an output"
        tool_name = call.get("name") or step.get("tool") or replay_server.SHELL_TOOL
        if tool_name == replay_server.SHELL_TOOL:
            printed = observation.removeprefix("$ " + json.loads(call["arguments"])["command"])
            if squash(printed) != squash(replay_server.to_sandbox_paths(step["output"])):
                return "the sandbox printed something else"
        elif squash(observation) != squash(step["output"]):
            return "the sandbox printed something else"
    return None


def build_rows(replay_log, grades, attempts):
    """Return (rows, {reason: count of attempts that made no row}) for one replayed run."""
    logged = defaultdict(dict)
    for line in replay_log.read_text().splitlines():
        entry = json.loads(line)
        logged[entry["case"], entry["question"]][entry["step"]] = entry
    rows, refused = [], Counter()
    for line in grades.read_text().splitlines():
        if not line.startswith("{"):
            continue
        grade = json.loads(line)
        case = grade["case"].rsplit("/", 1)[-1]
        steps = [entry for _, entry in sorted(logged[case, grade["question"]].items())]
        if not steps or not steps[-1]["final"]:
            refused["the replay never reached the answer"] += 1
            continue
        attempt = json.loads((attempts / case / grade["question"] / "attempt.json").read_text())
        defect = find_defect(steps[-1], attempt, grade)
        if defect:
            refused[defect] += 1
            continue
        for entry in steps:
            rows.append(
                {
                    "case": case,
                    "question": grade["question"],
                    "kind": grade["kind"],
                    "step": entry["step"],
                    "messages": [*entry["messages"], entry["response"] | {"content": ""}],
                    "tools_json": json.dumps(entry["tools"]),
                }
            )
    return rows, refused


def normalize_tool_calls(tool_calls):
    if not isinstance(tool_calls, list):
        return None
    normalized = []
    for index, call in enumerate(tool_calls):
        if not isinstance(call, dict):
            return None
        function = call.get("function")
        if not isinstance(function, dict):
            return None
        name = function.get("name")
        if not isinstance(name, str) or not name.strip():
            return None
        arguments = function.get("arguments")
        if isinstance(arguments, dict):
            args_text = json.dumps(arguments)
        elif isinstance(arguments, str):
            try:
                parsed = json.loads(arguments)
            except ValueError:
                return None
            if not isinstance(parsed, dict):
                return None
            args_text = arguments
        else:
            return None
        normalized.append(
            {
                "id": str(call.get("id") or f"call_{index:02d}"),
                "type": str(call.get("type") or "function"),
                "function": {"name": name, "arguments": args_text},
            }
        )
    return normalized


def validate_and_normalize_row(row, default_source):
    """Return (normalized_row, None) when valid, or (None, reason) when malformed."""
    if not isinstance(row, dict):
        return None, "row is not a JSON object"
    messages = row.get("messages")
    if not isinstance(messages, list) or not messages:
        return None, "missing or empty messages"
    tools_raw = row.get("tools_json")
    if isinstance(tools_raw, list):
        tools = tools_raw
        tools_json = json.dumps(tools)
    elif isinstance(tools_raw, str):
        try:
            tools = json.loads(tools_raw)
        except ValueError:
            return None, "invalid tools_json"
        tools_json = tools_raw
    else:
        return None, "missing tools_json"
    if not isinstance(tools, list) or not tools:
        return None, "empty tools_json"
    normalized_messages = []
    for message in messages:
        if not isinstance(message, dict):
            return None, "message is not an object"
        role = message.get("role")
        if not isinstance(role, str) or not role:
            return None, "message missing role"
        content = message.get("content")
        if content is None:
            content = ""
        if not isinstance(content, str):
            return None, "message content is not a string"
        clean = {"role": role, "content": content}
        if message.get("tool_call_id") is not None:
            clean["tool_call_id"] = str(message["tool_call_id"])
        if message.get("reasoning_content") is not None:
            if not isinstance(message["reasoning_content"], str):
                return None, "reasoning_content is not a string"
            clean["reasoning_content"] = message["reasoning_content"].strip()
        if message.get("tool_calls"):
            calls = normalize_tool_calls(message["tool_calls"])
            if not calls:
                return None, "malformed tool_calls"
            clean["tool_calls"] = calls
        normalized_messages.append(clean)
    last = normalized_messages[-1]
    if last["role"] != "assistant":
        return None, "does not end on an assistant turn"
    if not (last.get("tool_calls") or last["content"].strip()):
        return None, "final assistant turn has neither tool_calls nor content"
    for field in ("content", "reasoning_content"):
        text = last.get(field) or ""
        if any(marker in text for marker in FORBIDDEN_TARGET_MARKERS):
            return None, "forbidden marker in final assistant turn"
    return (
        {
            "source": str(row.get("source") or default_source),
            "case": str(row.get("case") or ""),
            "question": str(row.get("question") or ""),
            "kind": str(row.get("kind") or default_source),
            "step": int(row.get("step") or 0),
            "messages": normalized_messages,
            "tools_json": tools_json,
        },
        None,
    )


def merge_rows(named_paths, seed=42):
    """Merge JSONL row files deterministically, dropping empty or malformed rows."""
    merged = []
    dropped = Counter()
    for source_name, path in named_paths:
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except ValueError:
                dropped["invalid JSON line"] += 1
                continue
            row, reason = validate_and_normalize_row(raw, source_name)
            if reason is not None:
                dropped[reason] += 1
                continue
            merged.append(row)
    random.Random(seed).shuffle(merged)
    by_source = Counter(row["source"] for row in merged)
    by_kind = Counter((row["source"], row["kind"]) for row in merged)
    return merged, dropped, by_source, by_kind


def parse_named_input(value):
    if "=" not in value:
        raise argparse.ArgumentTypeError(f"Expected SOURCE=PATH, got {value!r}")
    source_name, raw_path = value.split("=", 1)
    if not source_name.strip() or not raw_path.strip():
        raise argparse.ArgumentTypeError(f"Expected SOURCE=PATH, got {value!r}")
    return source_name.strip(), Path(raw_path.strip())


def run_merge(argv):
    parser = argparse.ArgumentParser(description="Merge training row JSONL files with validation and shuffling")
    parser.add_argument("--windows", type=Path, action="append", default=[], help="Windows hunt rows.jsonl")
    parser.add_argument("--splunk", type=Path, action="append", default=[], help="Splunk hunt rows.jsonl")
    parser.add_argument("--regression", type=Path, action="append", default=[], help="Cloud-OpsBench rows.jsonl")
    parser.add_argument("--input", type=parse_named_input, action="append", default=[], help="Extra SOURCE=PATH input")
    parser.add_argument("--out", type=Path, required=True, help="Output merged JSONL path")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic shuffle seed")
    args = parser.parse_args(argv)
    named_paths = [
        *[("windows_hunt", path) for path in args.windows],
        *[("splunk_hunt", path) for path in args.splunk],
        *[("cloud_opsbench", path) for path in args.regression],
        *args.input,
    ]
    if not named_paths:
        parser.error("Provide at least one input via --windows, --splunk, --regression, or --input")
    merged, dropped, by_source, by_kind = merge_rows(named_paths, seed=args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("".join(json.dumps(row) + "\n" for row in merged))
    sys.stdout.write(f"Merged {len(merged)} rows into {args.out} (seed={args.seed}, dropped={sum(dropped.values())})\n")
    sys.stdout.write("By source:\n")
    for source_name, count in sorted(by_source.items()):
        sys.stdout.write(f"  {source_name:18s} {count:5d}\n")
    sys.stdout.write("By source and kind:\n")
    for (source_name, kind), count in sorted(by_kind.items()):
        sys.stdout.write(f"  {source_name:18s} {kind:22s} {count:5d}\n")
    if dropped:
        sys.stdout.write("Dropped rows:\n")
        for reason, count in dropped.most_common():
            sys.stdout.write(f"  {count:4d}  {reason}\n")


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("merge", "--merge"):
        run_merge(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description="Write training rows from a replayed and graded run of attempts")
    parser.add_argument("replay_log", type=Path, help="replay.jsonl written by replay_server.py")
    parser.add_argument("grades", type=Path, help="grades.jsonl of the same run")
    parser.add_argument("attempts", type=Path, help="Folder of <case>/<question>/attempt.json")
    parser.add_argument("out", type=Path, help="JSONL file of rows to write")
    args = parser.parse_args()
    rows, refused = build_rows(args.replay_log, args.grades, args.attempts)
    args.out.write_text("".join(json.dumps(row) + "\n" for row in rows))
    sizes = [sum(len(message.get("content") or "") for message in row["messages"]) for row in rows]
    kinds = Counter(row["kind"] for row in rows if not row["step"])
    sys.stdout.write(
        f"{len(rows)} rows from {sum(kinds.values())} attempts written to {args.out}; "
        f"{sum(refused.values())} attempts made no row\n"
    )
    for reason, count in refused.most_common():
        sys.stdout.write(f"  {count:4d}  {reason}\n")
    if rows:
        sys.stdout.write(f"Attempts by kind: {dict(sorted(kinds.items()))}\n")
        sys.stdout.write(f"Characters per row: median {statistics.median(sizes):.0f}, largest {max(sizes)}\n")


if __name__ == "__main__":
    main()
