import argparse
import json
import sys
from pathlib import Path


def load_rows(directory):
    rows = {}
    for path in sorted((directory / "rows").glob("*.json")):
        row = json.loads(path.read_text())
        if row["family"] != "splunk":
            continue
        if row["id"] in rows or row["outcome"] not in {"correct", "incorrect"}:
            raise ValueError(f"{path} contains a duplicated question or an unresolved run")
        rows[row["id"]] = row
    if not rows:
        raise ValueError(f"No scored Splunk questions in {directory}")
    return rows


def metrics(row):
    transcript = row["transcript"]
    final = transcript[-1]
    answered = final["role"] == "assistant" and not final.get("tool_calls") and bool(final["content"].strip())
    empty = False
    recovered_rows = False
    for message in transcript:
        if message["role"] != "tool":
            continue
        reply = message["content"].lstrip()
        if reply == "[]":
            empty = True
        elif empty and reply.startswith("[{"):
            recovered_rows = True
    return {
        "correct": int(row["correct"]),
        "answered": int(answered),
        "searches": row["tool_calls"],
        "saw_empty_reply": int(empty),
        "found_rows_after_empty_and_correct": int(recovered_rows and row["correct"]),
    }


def compare(base, trained):
    if base.keys() != trained.keys():
        raise ValueError("Both runs must contain the same questions")
    pairs = []
    for key in sorted(base):
        before, after = base[key], trained[key]
        if before["source"] != after["source"] or before["transcript"][0] != after["transcript"][0]:
            raise ValueError(f"Question or source changed for {key}")
        pairs.append({"id": key, "source": before["source"], "base": metrics(before), "trained": metrics(after)})
    totals = {arm: {k: sum(p[arm][k] for p in pairs) for k in pairs[0][arm]} for arm in ("base", "trained")}
    return {
        "questions": len(pairs),
        "captures": len({p["source"] for p in pairs}),
        "gained": sum(p["trained"]["correct"] > p["base"]["correct"] for p in pairs),
        "lost": sum(p["trained"]["correct"] < p["base"]["correct"] for p in pairs),
        "totals": totals,
        "given_an_empty_search": {
            arm: sum(rows[p["id"]]["correct"] for p in pairs if rows[p["id"]].get("previous_empty"))
            for arm, rows in (("base", base), ("trained", trained))
        },
        "given_an_empty_search_questions": sum(bool(r.get("previous_empty")) for r in base.values()),
        "pairs": pairs,
    }


def paired_runs(base, trained):
    def protocol(directory):
        data = json.loads((directory / "protocol.json").read_text())
        data.pop("merged_run")
        return data

    settings = protocol(base)
    if settings != protocol(trained):
        raise ValueError("The evaluation protocol or reference files differ between runs")
    expected = set(json.loads((base / "preflight.json").read_text())["passed"])
    if len(expected) != settings["question_count"]:
        raise ValueError("The reference check did not cover all questions")
    arms = [load_rows(directory) for directory in (base, trained)]
    if any(arm.keys() != expected for arm in arms):
        raise ValueError("Both runs must finish every question")
    return compare(*arms)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Compare two scored Splunk runs question by question.")
    parser.add_argument("base", type=Path)
    parser.add_argument("trained", type=Path)
    args = parser.parse_args()
    json.dump(paired_runs(args.base, args.trained), sys.stdout, indent=2)
    sys.stdout.write("\n")
