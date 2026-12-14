import csv
import hashlib
import json
import os
import random
import re
import sys
from collections import Counter
from decimal import Decimal
from itertools import permutations
from pathlib import Path

import langdetect

ROOT = Path(__file__).resolve().parent
os.environ["NLTK_DATA"] = str(ROOT / "source/nltk")
sys.path.insert(0, str(ROOT / "source"))
from instruction_following_eval import evaluation_lib as ifeval

langdetect.DetectorFactory.seed = 42
NUMBER = r"[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?"
TASKS = ["IFEval", "MMLU", "GSM8K", "BFCL"]


def number(text):
    return Decimal(text.replace(",", ""))


def math_score(text, answer):
    strict = re.search(r"(?:\A|\n)[ \t]*####[ \t]*(" + NUMBER + r")[ \t]*\Z", text.strip())
    values = re.findall(NUMBER, text)
    return bool(strict and number(strict.group(1)) == number(answer)), bool(
        values and number(values[-1]) == number(answer)
    )


def equal(a, b):
    if type(a) in (float, int) and type(b) in (float, int):
        return a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(equal(x, y) for x, y in zip(a, b))
    return type(a) is type(b) and a == b


def matches(call, reference):
    name, allowed = next(iter(reference.items()))
    if call.get("type") != "function" or call["function"]["name"] != name:
        return False
    actual = json.loads(call["function"]["arguments"])
    if not isinstance(actual, dict) or not actual.keys() <= allowed.keys():
        return False
    return all(
        any(equal(actual[arg], v) for v in values) if arg in actual else "" in values
        for arg, values in allowed.items()
    )


def tool_score(calls, references, text):
    if not references:
        return not calls and bool(text.strip()) and "<tool_call>" not in text
    if len(calls) != len(references):
        return False
    try:
        return any(all(matches(call, ref) for call, ref in zip(order, references)) for order in permutations(calls))
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


def grade(row, choice):
    task = row["task"]
    msg = choice["message"]
    text = msg.get("content") or ""
    calls = msg.get("tool_calls") or []
    answer = row["answer"]
    if choice["finish_reason"] not in ("stop", "tool_calls"):
        return False, None
    if task == "BFCL":
        return tool_score(calls, answer, text), None
    if calls or not text.strip():
        return False, None
    if task == "IFEval":
        random.seed(42)
        sample = ifeval.InputExample(**answer)
        check = ifeval.test_instruction_following_strict(sample, {sample.prompt: text})
        return check.follow_all_instructions, None
    if task == "GSM8K":
        return math_score(text, answer)
    if task == "MMLU":
        return re.fullmatch(r"[a-d]\.?", text.strip(), re.I) is not None and text.strip()[0].upper() == answer, None
    raise ValueError(task)


def read_rows():
    raw = (ROOT / "frozen.jsonl").read_bytes()
    fingerprint = hashlib.sha256(raw).hexdigest()
    if fingerprint not in (ROOT / "protocol.txt").read_text():
        raise ValueError("Frozen prompt hash changed")
    rows = list(map(json.loads, raw.splitlines()))
    if Counter(row["task"] for row in rows) != {task: 25 for task in TASKS} or len({r["id"] for r in rows}) != 100:
        raise ValueError("Unexpected coverage")
    return rows


def compare(folder):
    rows = read_rows()
    results = []
    for arm in ["base", "cyberdef"]:
        if {p.stem for p in (folder / arm).glob("*.json")} != {row["id"] for row in rows}:
            raise RuntimeError(f"Incomplete or unexpected {arm} results")
    for row in rows:
        rec = {"id": row["id"], "task": row["task"]}
        for arm in ["base", "cyberdef"]:
            r = json.loads((folder / arm / (row["id"] + ".json")).read_text())
            if r["id"] != row["id"] or r["model"] != "nemotron-lightning":
                raise ValueError("Unexpected response ID or model")
            choice = r["choice"]
            msg = choice["message"]
            if msg.get("reasoning") or msg.get("reasoning_content") or "<think>" in (msg.get("content") or ""):
                raise ValueError("Thinking enabled unexpectedly")
            passed, diagnostic = grade(row, choice)
            rec[arm] = int(passed)
            rec[arm + "_last_number"] = int(diagnostic) if diagnostic is not None else ""
            rec[arm + "_finish"] = choice["finish_reason"]
            rec[arm + "_calls"] = len(msg.get("tool_calls") or [])
            rec[arm + "_in"] = r["usage"]["prompt_tokens"]
            rec[arm + "_out"] = r["usage"]["completion_tokens"]
        results.append(rec)
    return results


def summarize(rows):
    a = sum(x["base"] for x in rows)
    b = sum(x["cyberdef"] for x in rows)
    return dict(
        n=len(rows),
        base=a,
        cyberdef=b,
        delta_points=round(100 * (b - a) / len(rows), 2),
        gained=sum(x["base"] < x["cyberdef"] for x in rows),
        lost=sum(x["base"] > x["cyberdef"] for x in rows),
    )


def report():
    results = compare(ROOT / "responses")
    table = {task: summarize([x for x in results if x["task"] == task]) for task in TASKS}
    table["Total"] = summarize(results)
    with (ROOT / "paired.csv").open("w") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0]))
        writer.writeheader()
        writer.writerows(results)
    (ROOT / "scores.json").write_text(json.dumps(table, indent=2))
    print(json.dumps(table, indent=2))
    for arm in ["base", "cyberdef"]:
        print(
            arm,
            Counter(x[arm + "_finish"] for x in results),
            "GSM last number",
            sum(x[arm + "_last_number"] or 0 for x in results),
        )
    print("different token counts", sum(x["base_in"] != x["cyberdef_in"] for x in results))


if __name__ == "__main__":
    report()
