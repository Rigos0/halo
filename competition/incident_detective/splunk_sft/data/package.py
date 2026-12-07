import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

tool = {
    "type": "function",
    "function": {
        "name": "splunk_query",
        "description": "Run a read-only Splunk search on the case event source.",
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Splunk Search Processing Language"}},
            "required": ["query"],
        },
    },
}


def write_rows(target, rows):
    output = target
    output.with_suffix(".tmp").write_text("".join(json.dumps(row) + "\n" for row in rows))
    output.with_suffix(".tmp").replace(output)


def package(cases_path, observations_path, output):
    output.mkdir(parents=True, exist_ok=True)
    cases = json.loads(cases_path.read_text())
    observed = {r["key"]: r["observations"] for r in json.loads(observations_path.read_text())}
    rows, manifest = [], []
    counters = Counter()
    for c in cases:
        key = c["key"]
        source = c["source"]
        if (
            source["split"] != "train"
            or not source["sha256"].startswith(key)
            or source["group"] not in {"okta", "aws", "o365"}
        ):
            raise ValueError(f"Unexpected training input {key}")
        obs = observed[key]
        if obs[c["profile_query"]] != c["profile_result"]:
            raise ValueError(f"Unexpected status frequencies {key}")
        for t in c["tasks"]:
            queries = list(t["queries"])
            prompt = f'Use only the indexed source "rows_{key}". '
            if t["recovery"]:
                unsuccessful = queries.pop(0)
                if obs[unsuccessful]:
                    raise ValueError(f"Expected an empty handover search in {key}")
                prompt += f"Analyst handover. Previous search: {unsuccessful}. Splunk returned []. "
            messages = [{"role": "user", "content": prompt + t["question"]}]
            if t["pattern"] == "pivot" and (not obs[queries[1]]) != t["empty_probe"]:
                raise ValueError(f"Unexpected targeted search for {key}")
            if obs[queries[-1]] != t["expected"]:
                raise ValueError(f"Reference answers disagree for {key} {t['pattern']}")
            if "address" in t["expected"][0]:
                value = f"{t['expected'][0]['address']}, {t['expected'][0]['accounts']}"
            elif "account" in t["expected"][0]:
                value = f"{t['expected'][0]['account']}, {t['expected'][0]['attempts']}"
                counters["global_winner_pivot_errors"] += int(t["global_shortcut"] != value)
            else:
                value = t["expected"][0]["attempts"]
            if value != t["answer"]:
                raise ValueError(f"Answer rendering failed for {key}")
            for i, query in enumerate(queries):
                if not query.startswith(f'index=main source="rows_{key}"'):
                    raise ValueError(f"Unscoped search for {key}")
                call_id = f"read{i + 1}"
                messages.extend(
                    [
                        {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": call_id,
                                    "type": "function",
                                    "function": {"name": "splunk_query", "arguments": {"query": query}},
                                }
                            ],
                        },
                        {"role": "tool", "tool_call_id": call_id, "content": json.dumps(obs[query], sort_keys=True)},
                    ]
                )
            messages.append({"role": "assistant", "content": value})
            row = {"messages": messages, "tools_json": json.dumps([tool])}
            rid = hashlib.sha256(messages[0]["content"].encode()).hexdigest()[:16]
            manifest.append(
                {
                    "id": rid,
                    "capture": key,
                    "upstream_sha256": source["sha256"],
                    "upstream_path": source["file"],
                    "pattern": t["pattern"],
                    "vendor": source["group"],
                    "events": len(c["events"]),
                    "verified_answer": value,
                }
            )
            rows.append(row)
            counters.update(
                {
                    "tool_turns": len(queries),
                    "empty_observations_in_tool_turns": sum(not obs[q] for q in queries),
                    "handover_empty": int(t["recovery"]),
                    "zero_final_count": int(value == "0"),
                }
            )
    if len({r["id"] for r in manifest}) != len(rows):
        raise ValueError("Duplicate training prompts")
    if counters["global_winner_pivot_errors"] != 4 or counters["empty_observations_in_tool_turns"] != 4:
        raise ValueError("Pivot references must include four empty leads and four nonwinning present leads")
    write_rows(output / "lineage.jsonl", manifest)
    write_rows(output / "train.jsonl", rows)
    stats = {
        "rows": len(rows),
        "captures": len(cases),
        "projected_records": sum(len(c["events"]) for c in cases),
        "patterns": dict(Counter(r["pattern"] for r in manifest)),
        "captures_by_vendor": dict(Counter(c["source"]["group"] for c in cases)),
        **counters,
        "train_sha256": hashlib.sha256((output / "train.jsonl").read_bytes()).hexdigest(),
    }
    (output / "audit.json").write_text(json.dumps(stats, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate executed observations and write Halo SFT rows.")
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    package(args.cases, args.observations, args.output)
