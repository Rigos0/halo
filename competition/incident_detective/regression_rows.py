"""Build step-level Cloud-OpsBench regression guard rows compatible with Halo SFT audit checks."""

import argparse
import gzip
import json
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

DATA_ROOT = Path(__file__).resolve().parents[3] / "incident-detective-data"
DEFAULT_TRAIN_IN = DATA_ROOT / "log-curriculum" / "cloudops" / "telemetry-train.jsonl.gz"
DEFAULT_VAL_IN = DATA_ROOT / "log-curriculum" / "cloudops" / "telemetry-validation.jsonl.gz"
DEFAULT_OUT_DIR = DATA_ROOT / "practice" / "run1-regression"

DEFAULT_TRAIN_DEMOS = 100
DEFAULT_VAL_DEMOS = 50
DEFAULT_SEED = 42
MAX_TOOL_OUTPUT_CHARS = 8000
MAX_CONVERSATION_CHARS = 32000
TRUNCATION_SUFFIX = "\n... [truncated]"
FORBIDDEN_MARKERS = ("<tool_response>", "<|im_start|>", "<|im_end|>")
SOURCE_NAME = "cloud_opsbench"

KNOWN_TOOL_SCHEMAS = {
    "DescribeResource": {
        "description": "Describe a Kubernetes resource in detail.",
        "properties": {
            "namespace": {"type": "string", "description": "Kubernetes namespace."},
            "resource_type": {"type": "string", "description": "Resource kind such as pod, deploy, or svc."},
            "name": {"type": "string", "description": "Resource name."},
        },
        "required": ["namespace", "resource_type", "name"],
    },
    "GetAlerts": {
        "description": "Retrieve active monitoring alerts for a namespace or cluster.",
        "properties": {
            "namespace": {"type": "string", "description": "Kubernetes namespace."},
        },
        "required": [],
    },
    "GetAppYAML": {
        "description": "Return the Kubernetes YAML manifest for an application.",
        "properties": {
            "app_name": {"type": "string", "description": "Application name."},
        },
        "required": ["app_name"],
    },
    "GetClusterConfiguration": {
        "description": "Retrieve cluster configuration details.",
        "properties": {},
        "required": [],
    },
    "GetErrorLogs": {
        "description": "Fetch error logs for a service in a namespace.",
        "properties": {
            "namespace": {"type": "string", "description": "Kubernetes namespace."},
            "service_name": {"type": "string", "description": "Target service name."},
        },
        "required": ["namespace", "service_name"],
    },
    "GetRecentLogs": {
        "description": "Fetch recent log lines for a service in a namespace.",
        "properties": {
            "namespace": {"type": "string", "description": "Kubernetes namespace."},
            "service_name": {"type": "string", "description": "Target service name."},
            "lines": {"type": "integer", "description": "Number of recent log lines to return."},
        },
        "required": ["namespace", "service_name"],
    },
    "GetResources": {
        "description": "List Kubernetes resources in a namespace.",
        "properties": {
            "namespace": {"type": "string", "description": "Kubernetes namespace."},
            "resource_type": {"type": "string", "description": "Resource kind such as pod, deploy, or svc."},
            "name": {"type": "string", "description": "Optional specific resource name."},
            "show_labels": {"type": "boolean", "description": "Whether to include resource labels."},
            "output_wide": {"type": "boolean", "description": "Whether to include wide output columns."},
            "label_selector": {"type": "string", "description": "Optional Kubernetes label selector."},
        },
        "required": ["namespace", "resource_type"],
    },
    "GetServiceDependencies": {
        "description": "Return upstream and downstream dependencies for a service.",
        "properties": {
            "service_name": {"type": "string", "description": "Target service name."},
        },
        "required": ["service_name"],
    },
}


def json_type_for(value):
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "string"


def build_tool_definition(name, observed_args):
    known = KNOWN_TOOL_SCHEMAS.get(name)
    properties = dict(known["properties"]) if known else {}
    required = list(known["required"]) if known else []
    description = known["description"] if known else f"Invoke the {name} telemetry tool."
    for key, values in sorted(observed_args.items()):
        if key not in properties:
            non_null = [value for value in values if value is not None]
            inferred = json_type_for(non_null[0]) if non_null else "string"
            properties[key] = {"type": inferred, "description": f"Parameter {key}."}
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        },
    }


def truncate_observation(text, max_chars=MAX_TOOL_OUTPUT_CHARS):
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + TRUNCATION_SUFFIX


def row_char_count(messages, tools_json):
    total = len(tools_json)
    for message in messages:
        total += len(message.get("content") or "")
        total += len(message.get("reasoning_content") or "")
        for call in message.get("tool_calls") or []:
            total += len(call["function"]["name"]) + len(call["function"]["arguments"])
    return total


def normalize_demonstration(raw, max_tool_chars=MAX_TOOL_OUTPUT_CHARS, max_conv_chars=MAX_CONVERSATION_CHARS):
    """Return (demo_id, normalized_messages, tools_json) for a valid complete demonstration, or None."""
    messages = raw.get("messages")
    if not isinstance(messages, list) or len(messages) < 3:
        return None
    normalized = []
    observed_args = defaultdict(lambda: defaultdict(list))
    pending_call_ids = []
    tool_call_count = 0
    for message in messages:
        if not isinstance(message, dict):
            return None
        role = message.get("role")
        if role not in ("system", "user", "assistant", "tool"):
            return None
        raw_content = message.get("content")
        content = "" if raw_content is None else str(raw_content)
        if role == "tool":
            call_id = str(message.get("tool_call_id") or "")
            if call_id in pending_call_ids:
                pending_call_ids.remove(call_id)
            elif pending_call_ids:
                pending_call_ids.pop(0)
            else:
                return None
            normalized.append(
                {
                    "role": "tool",
                    "tool_call_id": call_id,
                    "content": truncate_observation(content, max_chars=max_tool_chars),
                }
            )
            continue
        if pending_call_ids:
            return None
        if role == "assistant":
            clean_content = content.strip()
            if any(marker in clean_content for marker in FORBIDDEN_MARKERS):
                return None
            entry = {"role": "assistant", "content": clean_content}
            raw_calls = message.get("tool_calls") or []
            if raw_calls:
                calls = []
                for idx, call in enumerate(raw_calls):
                    function = (call or {}).get("function") or {}
                    name = function.get("name")
                    if not isinstance(name, str) or not name.strip():
                        return None
                    raw_args = function.get("arguments")
                    if isinstance(raw_args, str):
                        try:
                            args_dict = json.loads(raw_args)
                        except ValueError:
                            return None
                    elif isinstance(raw_args, dict):
                        args_dict = raw_args
                    else:
                        return None
                    if not isinstance(args_dict, dict):
                        return None
                    for key, value in args_dict.items():
                        observed_args[name][key].append(value)
                    call_id = str(call.get("id") or f"call_{tool_call_count + idx + 1}")
                    pending_call_ids.append(call_id)
                    calls.append(
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args_dict)},
                        }
                    )
                tool_call_count += len(calls)
                entry["tool_calls"] = calls
            elif not clean_content:
                return None
            normalized.append(entry)
        else:
            normalized.append({"role": role, "content": content})
    if pending_call_ids or tool_call_count == 0:
        return None
    last = normalized[-1]
    if last["role"] != "assistant" or last.get("tool_calls") or not last["content"]:
        return None
    tool_defs = [build_tool_definition(name, observed_args[name]) for name in sorted(observed_args)]
    tools_json = json.dumps(tool_defs)
    if row_char_count(normalized, tools_json) > max_conv_chars:
        return None
    demo_id = str(raw.get("id") or "")
    return demo_id, normalized, tools_json


def expand_demonstration(demo_id, messages, tools_json):
    """Expand one demonstration into step-level rows ending on each assistant turn."""
    rows = []
    step = 0
    for index, message in enumerate(messages):
        if message["role"] != "assistant":
            continue
        rows.append(
            {
                "source": SOURCE_NAME,
                "case": demo_id,
                "question": demo_id,
                "kind": SOURCE_NAME,
                "step": step,
                "messages": messages[: index + 1],
                "tools_json": tools_json,
            }
        )
        step += 1
    return rows


def read_jsonl(path):
    if "datamind" in path.name.lower():
        raise ValueError(f"Refusing DataMind input: {path}")
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


def build_split(path, count, seed, max_tool_chars=MAX_TOOL_OUTPUT_CHARS, max_conv_chars=MAX_CONVERSATION_CHARS):
    raw_demos = read_jsonl(path)
    candidates = []
    skipped = Counter()
    for raw in raw_demos:
        normalized = normalize_demonstration(raw, max_tool_chars=max_tool_chars, max_conv_chars=max_conv_chars)
        if normalized is None:
            skipped["filtered_incomplete_or_oversized"] += 1
            continue
        candidates.append(normalized)
    if len(candidates) < count:
        raise ValueError(f"Requested {count} demonstrations from {path}, only {len(candidates)} eligible")
    rng = random.Random(seed)
    sampled = rng.sample(candidates, count)
    rows = []
    for demo_id, messages, tools_json in sampled:
        rows.extend(expand_demonstration(demo_id, messages, tools_json))
    return rows, len(candidates), skipped


def summarize_rows(rows):
    sizes = [row_char_count(row["messages"], row["tools_json"]) for row in rows]
    sizes_sorted = sorted(sizes)
    p95_idx = min(len(sizes_sorted) - 1, int(len(sizes_sorted) * 0.95))
    return {
        "rows": len(rows),
        "demos": sum(1 for row in rows if row["step"] == 0),
        "median_chars": round(statistics.median(sizes_sorted)),
        "p95_chars": sizes_sorted[p95_idx],
        "max_chars": sizes_sorted[-1],
    }


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def main():
    parser = argparse.ArgumentParser(description="Build Cloud-OpsBench step-level regression rows")
    parser.add_argument("--train-in", type=Path, default=DEFAULT_TRAIN_IN)
    parser.add_argument("--val-in", type=Path, default=DEFAULT_VAL_IN)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--train-demos", type=int, default=DEFAULT_TRAIN_DEMOS)
    parser.add_argument("--val-demos", type=int, default=DEFAULT_VAL_DEMOS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()
    train_rows, train_eligible, _ = build_split(args.train_in, args.train_demos, args.seed)
    val_rows, val_eligible, _ = build_split(args.val_in, args.val_demos, args.seed)
    train_out = args.out_dir / "rows.jsonl"
    val_out = args.out_dir / "val_rows.jsonl"
    write_jsonl(train_out, train_rows)
    write_jsonl(val_out, val_rows)
    train_stats = summarize_rows(train_rows)
    val_stats = summarize_rows(val_rows)
    sys.stdout.write(
        f"Train: {train_stats['rows']} rows from {train_stats['demos']} demos "
        f"(eligible={train_eligible}, chars median={train_stats['median_chars']}, "
        f"p95={train_stats['p95_chars']}, max={train_stats['max_chars']}) -> {train_out}\n"
    )
    sys.stdout.write(
        f"Val:   {val_stats['rows']} rows from {val_stats['demos']} demos "
        f"(eligible={val_eligible}, chars median={val_stats['median_chars']}, "
        f"p95={val_stats['p95_chars']}, max={val_stats['max_chars']}) -> {val_out}\n"
    )


if __name__ == "__main__":
    main()
