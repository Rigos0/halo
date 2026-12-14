import hashlib
import json
import random
from pathlib import Path

import pyarrow.parquet as pq


def load_lines(name):
    return [json.loads(row) for row in (Path("source") / name).read_text().splitlines() if row.strip()]


def schema(obj):
    if isinstance(obj, list):
        return [schema(item) for item in obj]
    if not isinstance(obj, dict):
        return obj
    data = {k: schema(v) for k, v in obj.items()}
    mapping = {
        "dict": "object",
        "float": "number",
        "tuple": "array",
        "bool": "boolean",
        "int": "integer",
        "str": "string",
    }
    if isinstance(data.get("type"), str):
        data["type"] = mapping.get(data["type"], data["type"])
    return data


def prepare():
    rng = random.Random(42)
    rows = []

    def add(task, key, prompt, answer, limit, tools=None):
        messages = prompt if isinstance(prompt, list) else [{"role": "user", "content": prompt}]
        request = dict(
            model="nemotron-lightning",
            messages=messages,
            temperature=0,
            top_p=1.0,
            seed=42,
            max_tokens=limit,
            chat_template_kwargs={"enable_thinking": False},
        )
        if tools:
            request.update(tools=tools, tool_choice="auto")
        rows.append(dict(task=task, id=f"{task}-{key}", request=request, answer=answer))

    instructions = load_lines("ifeval.jsonl")
    assert len(instructions) == 541
    for row in rng.sample(instructions, 25):
        add("IFEval", row["key"], row["prompt"], row, 2048)
    mmlu = pq.read_table("source/mmlu.parquet").to_pylist()
    subjects = sorted({row["subject"] for row in mmlu})
    assert len(subjects) == 57
    for subject in rng.sample(subjects, 25):
        index = rng.choice([i for i, x in enumerate(mmlu) if x["subject"] == subject])
        question = mmlu[index]
        options = "\n".join(f"{letter}. {text}" for letter, text in zip("ABCD", question["choices"], strict=True))
        add(
            "MMLU",
            f"{index}-{subject}",
            question["question"]
            + "\n"
            + options
            + "\nReply with only the letter of the correct answer (A, B, C, or D).",
            "ABCD"[question["answer"]],
            32,
        )
    math = pq.read_table("source/gsm.parquet").to_pylist()
    assert len(math) == 1319
    for index in rng.sample(range(len(math)), 25):
        row = math[index]
        add(
            "GSM8K",
            index,
            row["question"]
            + "\nShow your calculation, then finish with a separate line containing #### followed by the numeric answer only.",
            row["answer"].split("####")[-1].strip(),
            1024,
        )
    for category in ["simple_python", "multiple", "parallel", "parallel_multiple", "irrelevance"]:
        name = f"BFCL_v4_{category}.json"
        answers = (
            {}
            if category == "irrelevance"
            else {row["id"]: row["ground_truth"] for row in load_lines("answer-" + name)}
        )
        for row in rng.sample(load_lines(name), 5):
            assert len(row["question"]) == 1
            tools = [dict(type="function", function=schema(fn)) for fn in row["function"]]
            answer = answers[row["id"]] if answers else []
            add("BFCL", row["id"], row["question"][0], answer, 768, tools)
    assert len(rows) == len({r["id"] for r in rows}) == 100
    return rows


if __name__ == "__main__":
    dataset = prepare()
    content = "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in dataset)
    path = Path("frozen.jsonl")
    if path.exists() and path.read_text() != content:
        raise ValueError("Frozen dataset mismatch")
    path.write_text(content)
    print(hashlib.sha256(content.encode()).hexdigest())
