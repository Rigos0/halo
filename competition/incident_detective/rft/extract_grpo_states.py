import argparse
import hashlib
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "windows_hunt"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay_server
import rows as rft_rows

ALLOWED_CONTRAST_CASES = {
    "bayport",
    "brookfield",
    "elmhurst",
    "highplain",
    "redwood",
    "westmere",
    "cloud-data-exfil",
    "paws-yarn-ball",
}
ALLOWED_TEACHER_CASES = {"alderbrook", "cedar", "northstar"}
FORBIDDEN_TOKENS = ("currentis", "juniper", "botsv1", "botsv2", "botsv3", "otrf")


def load_catalog(practice, names):
    scenarios = {}
    questions = {}
    for name in names:
        folder = practice / name
        if not folder.exists():
            continue
        for case, case_dir, config in replay_server.iter_cases(folder):
            scenarios[config["scenario"].strip()] = case
            for q in config["questions"]:
                questions[(case, q["id"])] = (q, config, str(case_dir))
    return scenarios, questions


def assert_clean(messages, dev_scenarios, label):
    if rft_rows.locate(dev_scenarios, messages):
        raise ValueError(f"Dev leak detected in {label}")
    non_sys = json.dumps([m for m in messages if m.get("role") != "system"]).lower()
    for token in FORBIDDEN_TOKENS:
        if token in non_sys:
            raise ValueError(f"Forbidden token {token!r} in {label}")


def normalize_prompt(messages):
    cleaned = []
    for m in messages:
        role = m["role"]
        if role == "tool":
            cleaned.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m.get("content", "")})
        elif role == "assistant" and m.get("tool_calls"):
            cleaned.append({"role": "assistant", "tool_calls": m["tool_calls"]})
        else:
            cleaned.append({"role": role, "content": m.get("content", "")})
    return cleaned


def load_grades(rft_root, filenames):
    grades = {}
    for fn in filenames:
        path = rft_root / fn
        if not path.exists():
            continue
        tag = fn.replace(".jsonl", "")
        for line in path.read_text(errors="replace").splitlines():
            if line.startswith("{"):
                rec = json.loads(line)
                grades[(tag, rec["case"], rec["question"])] = rec
    return grades


def extract_windows_states(rft_root, train_sc, train_q, dev_sc):
    grades = load_grades(rft_root, ["s0-run1-win-train.jsonl", "s2-run1-win-train.jsonl"])
    by_key = defaultdict(list)
    with (rft_root / "capture.jsonl").open() as stream:
        for line in stream:
            entry = json.loads(line)
            if "win-train" not in entry.get("tag", ""):
                continue
            key = rft_rows.locate(train_sc, entry["messages"])
            if not key or "splunk" in key[0]:
                continue
            grade = grades.get((entry["tag"], key[0], key[1]))
            if not grade:
                continue
            ptok = (entry.get("usage") or {}).get("prompt_tokens", 999999)
            if ptok > 30500:
                continue
            by_key[(entry["tag"], key[0], key[1])].append((entry, grade))

    dq_states = {}
    id_states = {}
    for (tag, case, qid), items in sorted(by_key.items()):
        items.sort(key=lambda pair: len(pair[0]["messages"]))
        last_entry, grade = items[-1]
        kind = grade.get("kind", "")
        qobj, cfg, _ = train_q[(case, qid)]
        prompt = normalize_prompt(last_entry["messages"])
        assert_clean(prompt, dev_sc, f"win:{case}:{qid}")
        state = {
            "state_id": f"win:{case.split('/')[-1]}:{qid}:{tag}",
            "domain": "windows",
            "category": kind,
            "case": case,
            "question": qid,
            "messages": prompt,
            "tools": last_entry["tools"],
            "answer": qobj.get("answer"),
            "accept": qobj.get("accept") or [],
            "accept_queries": qobj.get("accept_queries") or [],
            "data_file": (cfg.get("data_files") or [""])[0],
            "orig_correct": bool(grade.get("correct")),
            "orig_response": last_entry["response"],
        }
        if kind == "detection_query":
            prev = dq_states.get((case, qid))
            if prev is None or (prev["orig_correct"] and not state["orig_correct"]):
                dq_states[(case, qid)] = state
        elif kind in ("technique", "event_id", "tactic", "chain_entity"):
            prev = id_states.get((case, qid))
            if prev is None or (prev["orig_correct"] and not state["orig_correct"]):
                id_states[(case, qid)] = state

    selected_ids = []
    for target_kind, limit in (("technique", 22), ("event_id", 16), ("tactic", 12), ("chain_entity", 6)):
        cands = [s for s in id_states.values() if s["category"] == target_kind]
        cands.sort(key=lambda s: (s["orig_correct"], s["state_id"]))
        selected_ids.extend(cands[:limit])
    return list(dq_states.values()) + selected_ids


def extract_splunk_states(rft_root, dev_sc):
    base_d = rft_root / "decisions-rm-01"
    states = []
    seen_prompts = set()

    def add_state(state):
        sig = hashlib.sha256(json.dumps(state["messages"], sort_keys=True).encode()).hexdigest()
        if sig in seen_prompts:
            return False
        assert_clean(state["messages"], dev_sc, state["state_id"])
        seen_prompts.add(sig)
        states.append(state)
        return True

    teachers = [json.loads(l) for l in (base_d / "verified-teacher-01.jsonl").read_text().splitlines() if l.strip()]
    for rec in teachers:
        case_short = rec["case"].rsplit("/", 1)[-1]
        if case_short not in ALLOWED_TEACHER_CASES:
            raise ValueError(f"Unexpected teacher case {case_short}")
        rec_steps = set(rec.get("recovery") or [])
        decisive_steps = set(rec.get("decisive") or [])
        for row in rec["rows"]:
            target = row["messages"][-1]
            fn = (target.get("tool_calls") or [{}])[0].get("function", {})
            fname = fn.get("name", "")
            prompt = normalize_prompt(row["messages"][:-1])
            tools = json.loads(row["tools_json"])
            step = row["step"]
            if fname == "submit":
                ans = json.loads(fn["arguments"]).get("answer", "")
                cat = "splunk_timing_close" if rec.get("kind") == "attack_timing" else "splunk_close"
                add_state(
                    {
                        "state_id": f"teacher_close:{case_short}:{rec['question']}:s{step}",
                        "domain": "splunk",
                        "category": cat,
                        "case": rec["case"],
                        "question": rec["question"],
                        "kind": rec.get("kind", ""),
                        "messages": prompt,
                        "tools": tools,
                        "answer": ans,
                        "accept": [ans],
                        "teacher_positive": target,
                    }
                )
            elif fname == "splunk_query" and (step in rec_steps or (step > 0 and step in decisive_steps)):
                cat = "splunk_recovery" if step in rec_steps else "splunk_mid"
                add_state(
                    {
                        "state_id": f"teacher_{cat}:{case_short}:{rec['question']}:s{step}",
                        "domain": "splunk",
                        "category": cat,
                        "case": rec["case"],
                        "question": rec["question"],
                        "kind": rec.get("kind", ""),
                        "messages": prompt,
                        "tools": tools,
                        "teacher_positive": target,
                    }
                )

    fresh = [json.loads(l) for l in (base_d / "fresh.jsonl").read_text().splitlines() if l.strip()]
    for rec in fresh:
        case_short = rec["case"].rsplit("/", 1)[-1]
        if case_short not in ALLOWED_TEACHER_CASES:
            raise ValueError(f"Unexpected fresh case {case_short}")
        for row in rec["rows"]:
            target = row["messages"][-1]
            fn = (target.get("tool_calls") or [{}])[0].get("function", {})
            if fn.get("name") == "submit":
                ans = json.loads(fn["arguments"]).get("answer", "")
                add_state(
                    {
                        "state_id": f"fresh_close:{case_short}:{rec['question']}:s{row['step']}",
                        "domain": "splunk",
                        "category": "splunk_close",
                        "case": rec["case"],
                        "question": rec["question"],
                        "kind": rec.get("kind", ""),
                        "messages": normalize_prompt(row["messages"][:-1]),
                        "tools": json.loads(row["tools_json"]),
                        "answer": ans,
                        "accept": [ans],
                        "teacher_positive": target,
                    }
                )

    contrast_dir = base_d / "contrast-01/release-01"
    ctrain = [json.loads(l) for l in (contrast_dir / "train.jsonl").read_text().splitlines() if l.strip()]
    by_q = defaultdict(list)
    by_q_step = {}
    for row in ctrain:
        if row["case"] not in ALLOWED_CONTRAST_CASES:
            raise ValueError(f"Unexpected contrast case {row['case']}")
        by_q[row["question"]].append(row)
        by_q_step[(row["question"], row["step"])] = row

    contrasts = [json.loads(l) for l in (contrast_dir / "contrasts.jsonl").read_text().splitlines() if l.strip()]
    mid_by_case = defaultdict(list)
    for c in contrasts:
        row = by_q_step.get((c["question_id"], len(c["history"])))
        if row:
            mid_by_case[row["case"]].append((c, row))
    for case_name, items in sorted(mid_by_case.items()):
        for c, row in items[:6]:
            add_state(
                {
                    "state_id": f"contrast_mid:{row['case']}:{row['question']}:s{row['step']}",
                    "domain": "splunk",
                    "category": "splunk_contrast_mid",
                    "case": row["case"],
                    "question": row["question"],
                    "kind": row.get("kind", ""),
                    "messages": normalize_prompt(row["messages"][:-1]),
                    "tools": json.loads(row["tools_json"]),
                    "preferred_query": c["preferred"],
                    "rejected_query": c["rejected"],
                    "teacher_positive": None,
                }
            )

    close_by_case = defaultdict(list)
    for qid, qrows in sorted(by_q.items()):
        qrows.sort(key=lambda r: r["step"])
        last = qrows[-1]
        target = last["messages"][-1]
        fn = (target.get("tool_calls") or [{}])[0].get("function", {})
        if fn.get("name") != "submit":
            continue
        close_by_case[last["case"]].append((qid, last, fn))

    for case_name, items in sorted(close_by_case.items()):
        items.sort(key=lambda item: (0 if "time" in str(item[1].get("kind", "")) else 1, item[0]))
        for qid, last, fn in items[:6]:
            ans = json.loads(fn["arguments"]).get("answer", "")
            cat = "splunk_timing_close" if "time" in str(last.get("kind", "")) else "splunk_close"
            add_state(
                {
                    "state_id": f"contrast_close:{last['case']}:{qid}:s{last['step']}",
                    "domain": "splunk",
                    "category": cat,
                    "case": last["case"],
                    "question": qid,
                    "kind": last.get("kind", ""),
                    "messages": normalize_prompt(last["messages"][:-1]),
                    "tools": json.loads(last["tools_json"]),
                    "answer": ans,
                    "accept": [ans],
                    "teacher_positive": None,
                }
            )

    return states


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rft-root", type=Path, default=Path("../incident-detective-data/rft"))
    parser.add_argument("--practice-root", type=Path, default=Path("../incident-detective-data/practice"))
    parser.add_argument("--out-dir", type=Path, default=Path("../incident-detective-data/rft/grpo-rg-02"))
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    train_sc, train_q = load_catalog(args.practice_root, ["run1-win-train", "run1-splunk-train"])
    dev_sc, _ = load_catalog(args.practice_root, ["run1-win-dev", "run1-splunk-dev"])

    win_states = extract_windows_states(args.rft_root, train_sc, train_q, dev_sc)
    splunk_states = extract_splunk_states(args.rft_root, dev_sc)
    (args.out_dir / "states_win.jsonl").write_text("".join(json.dumps(s) + "\n" for s in win_states))
    (args.out_dir / "states_splunk.jsonl").write_text("".join(json.dumps(s) + "\n" for s in splunk_states))

    win_counts = defaultdict(int)
    for s in win_states:
        win_counts[s["category"]] += 1
    splunk_counts = defaultdict(int)
    for s in splunk_states:
        splunk_counts[s["category"]] += 1
    print(f"Extracted {len(win_states)} Windows states: {dict(win_counts)}")
    print(f"Extracted {len(splunk_states)} Splunk states: {dict(splunk_counts)}")


if __name__ == "__main__":
    main()
