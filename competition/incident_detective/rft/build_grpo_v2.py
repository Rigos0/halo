import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "windows_hunt"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import extract_grpo_states as extractor

HITS_RE = re.compile(r"\((\d+)/(\d+) result rows hit")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
TACTIC_RE = re.compile(r"^TA\d{4}$", re.IGNORECASE)
TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)
MIN_REASONING_CHARS = 60
MAX_REASONING_CHARS = 14000
MAX_PROMPT_CHARS = 115000


def parse_tool_call(msg):
    calls = msg.get("tool_calls") or []
    if len(calls) != 1:
        return None, None, None
    fn = calls[0].get("function") or {}
    name = fn.get("name") or ""
    raw_args = fn.get("arguments")
    if isinstance(raw_args, dict):
        parsed = raw_args
        raw_args = json.dumps(raw_args)
    elif isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
        except json.JSONDecodeError:
            return None, None, None
    else:
        return None, None, None
    if not isinstance(parsed, dict):
        return None, None, None
    return name, parsed, raw_args


def format_completion(msg):
    rc = (msg.get("reasoning_content") or "").strip()
    if len(rc) < MIN_REASONING_CHARS or len(rc) > MAX_REASONING_CHARS:
        return None
    name, parsed, _ = parse_tool_call(msg)
    if not name:
        return None
    return {
        "role": "assistant",
        "content": "",
        "reasoning_content": rc,
        "tool_calls": [
            {
                "id": "call_00",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(parsed)},
            }
        ],
    }


def norm_text(value):
    return re.sub(r"\s+", " ", str(value or "").strip()).lower()


def norm_spl(query):
    return re.sub(r"\s+", " ", str(query or "").strip()).lower()


def is_exact_match(submitted, answer, accept, category):
    sub = str(submitted or "").strip()
    if not sub:
        return False
    targets = [str(answer or "").strip()] + [str(a).strip() for a in (accept or []) if a]
    targets = [t for t in targets if t]
    if category == "tactic" and not TACTIC_RE.match(sub):
        return False
    if category == "technique" and not TECH_RE.match(sub):
        return False
    if category == "splunk_timing_close" or any(ISO_UTC_RE.match(t) for t in targets):
        return any(sub == t for t in targets)
    sub_n = norm_text(sub)
    if any(sub_n == norm_text(t) for t in targets):
        return True
    if category == "event_id":
        sub_ids = {tok for tok in re.findall(r"\d+", sub)}
        for t in targets:
            t_ids = {tok for tok in re.findall(r"\d+", t)}
            if t_ids and sub_ids == t_ids:
                return True
    return False


def precision_from_detail(detail):
    m = HITS_RE.search(detail or "")
    if not m:
        return 1.0
    hits, total = int(m.group(1)), int(m.group(2))
    return hits / total if total > 0 else 0.0


def looks_like_sql(ans):
    s = str(ans or "").strip().lower()
    return s.startswith("select ") and " from " in s


def previous_queries(messages):
    seen = set()
    for m in messages:
        if m.get("role") != "assistant":
            continue
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function") or {}
            if fn.get("name") in ("splunk_query", "splunk_search"):
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except json.JSONDecodeError:
                    continue
                q = args.get("query") or args.get("keywords") or ""
                if q:
                    seen.add(norm_spl(q))
    return seen


def completion_key(msg):
    tc = msg["tool_calls"][0]["function"]
    return tc["name"], tc["arguments"]


def make_group(state, pos_msg, neg_msg, dev_sc, tag):
    if pos_msg is None or neg_msg is None:
        return None
    if completion_key(pos_msg) == completion_key(neg_msg):
        return None
    prompt = state["messages"]
    if len(json.dumps(prompt)) > MAX_PROMPT_CHARS:
        return None
    extractor.assert_clean(prompt + [pos_msg, neg_msg], dev_sc, f"{tag}:{state['state_id']}")
    return {
        "prompt": prompt,
        "completions": [[pos_msg], [neg_msg]],
        "rewards": [1.0, 0.0],
        "tools_json": json.dumps(state["tools"]),
    }


def extract_sql_candidates(sampled_win_path, out_path):
    rows = [json.loads(l) for l in sampled_win_path.read_text().splitlines() if l.strip()]
    out = []
    for st in rows:
        if st.get("category") != "detection_query":
            continue
        subs = []
        for ch in st.get("sampled") or []:
            name, parsed, _ = parse_tool_call(ch)
            if name == "submit":
                subs.append(str(parsed.get("answer") or ""))
            else:
                subs.append("")
        out.append(
            {
                "state_id": st["state_id"],
                "case": st["case"],
                "data_file": st["data_file"],
                "answer": st["answer"],
                "accept_queries": st.get("accept_queries") or [],
                "submissions": subs,
            }
        )
    out_path.write_text("".join(json.dumps(r) + "\n" for r in out))
    total_sub = sum(sum(1 for s in r["submissions"] if s.strip()) for r in out)
    print(f"Wrote {len(out)} SQL states ({total_sub} non-empty submissions) to {out_path}")


def pick_best_pos(cands):
    cands.sort(key=lambda item: (-item[0], abs(len(item[1]["reasoning_content"]) - 600)))
    return cands[0][1]


def prompt_sha(messages):
    return hashlib.sha256(json.dumps(messages, sort_keys=True).encode()).hexdigest()


def build_w1(win_states, sql_grades_map, dev_sc, v1_by_prompt=None, limit=18):
    groups = []
    hard_sql_count = 0
    v1_by_prompt = v1_by_prompt or {}
    for st in win_states:
        if st.get("category") != "detection_query":
            continue
        graded = sql_grades_map.get(st["state_id"]) or []
        samples = st.get("sampled") or []
        if len(graded) != len(samples):
            continue
        pos_cands = []
        hard_sql_negs = []
        other_negs = []
        for ch, gr in zip(samples, graded):
            fmt = format_completion(ch)
            if not fmt:
                continue
            name, parsed, _ = parse_tool_call(ch)
            ans = str(parsed.get("answer") or "") if name == "submit" else ""
            val = float(gr.get("val") or 0.0)
            prec = precision_from_detail(gr.get("detail") or "")
            if name == "submit" and val >= 0.5 and prec >= 0.5:
                pos_cands.append((val + prec + 1.0, fmt))
            elif name == "submit" and looks_like_sql(ans) and (val == 0.0 or prec < 0.25):
                hard_sql_negs.append((0 if val == 0.0 else 1, fmt))
            elif name == "submit" and val == 0.0:
                other_negs.append((0, fmt))
        if not pos_cands:
            v1_row = v1_by_prompt.get(prompt_sha(st["messages"]))
            if v1_row:
                v1_pos = format_completion(v1_row["completions"][0][0])
                if v1_pos:
                    pos_cands.append((1.0, v1_pos))
        if not pos_cands:
            continue
        pos_msg = pick_best_pos(pos_cands)
        neg_msg = None
        neg_kind = None
        if hard_sql_negs and (hard_sql_count < int(limit * 0.65) or not other_negs):
            hard_sql_negs.sort(key=lambda x: (x[0], abs(len(x[1]["reasoning_content"]) - 600)))
            neg_msg = hard_sql_negs[0][1]
            neg_kind = "hard_sql"
        elif other_negs:
            other_negs.sort(key=lambda x: (x[0], abs(len(x[1]["reasoning_content"]) - 600)))
            neg_msg = other_negs[0][1]
            neg_kind = "other"
        elif hard_sql_negs:
            neg_msg = hard_sql_negs[0][1]
            neg_kind = "hard_sql"
        grp = make_group(st, pos_msg, neg_msg, dev_sc, "W1")
        if grp:
            groups.append(("W1_" + neg_kind, st["state_id"], grp))
            if neg_kind == "hard_sql":
                hard_sql_count += 1
        if len(groups) >= limit:
            break
    return groups


def build_w2(win_states, dev_sc):
    caps = {"technique": 4, "event_id": 3, "tactic": 2, "chain_entity": 1}
    counts = Counter()
    groups = []
    for st in win_states:
        cat = st.get("category")
        if cat not in caps or counts[cat] >= caps[cat]:
            continue
        pos_cands = []
        wrong_sub_negs = []
        tool_negs = []
        for ch in st.get("sampled") or []:
            fmt = format_completion(ch)
            if not fmt:
                continue
            name, parsed, _ = parse_tool_call(ch)
            if name == "submit":
                ans = str(parsed.get("answer") or "")
                if is_exact_match(ans, st.get("answer"), st.get("accept"), cat):
                    pos_cands.append((1.0, fmt))
                else:
                    wrong_sub_negs.append((0 if ans.strip() else 1, fmt))
            else:
                tool_negs.append((1, fmt))
        if not pos_cands:
            continue
        negs = wrong_sub_negs or tool_negs
        if not negs:
            continue
        negs.sort(key=lambda x: (x[0], abs(len(x[1]["reasoning_content"]) - 600)))
        grp = make_group(st, pick_best_pos(pos_cands), negs[0][1], dev_sc, "W2")
        if grp:
            groups.append((f"W2_{cat}", st["state_id"], grp))
            counts[cat] += 1
    return groups


def make_timing_edit_negative(pos_msg, variant=0):
    name, parsed, _ = parse_tool_call(pos_msg)
    if name != "submit":
        return None
    ans = str(parsed.get("answer") or "").strip()
    if not ISO_UTC_RE.match(ans):
        return None
    variants = [
        ans[:-1] + ".847 UTC",
        ans[:-1] + ".267Z",
        ans[:-1],
        ans[:-1].replace("T", " ") + " UTC",
    ]
    bad_ans = variants[variant % len(variants)]
    bad_rc = pos_msg["reasoning_content"]
    if ans in bad_rc:
        bad_rc = bad_rc.replace(ans, bad_ans)
    return {
        "role": "assistant",
        "content": "",
        "reasoning_content": bad_rc,
        "tool_calls": [
            {
                "id": "call_00",
                "type": "function",
                "function": {"name": "submit", "arguments": json.dumps({"answer": bad_ans})},
            }
        ],
    }


def build_s1_and_s2(splunk_states, dev_sc, s1_limit=16, s2_limit=8):
    s1_groups = []
    s2_groups = []
    s2_onpolicy = 0
    s2_minedit = 0
    org_counts = Counter()

    def state_priority(st):
        sid = st["state_id"]
        if sid.startswith("teacher_close:"):
            return 0
        if sid.startswith("fresh_close:"):
            return 1
        return 2

    close_states = [s for s in splunk_states if s.get("category") in ("splunk_close", "splunk_timing_close")]
    close_states.sort(key=lambda s: (state_priority(s), s["state_id"]))

    for st in close_states:
        cat = st["category"]
        ans_gt = str(st.get("answer") or "").strip()
        is_timing = cat == "splunk_timing_close" or bool(ISO_UTC_RE.match(ans_gt))
        pos_cands = []
        wrong_sub_negs = []
        redundant_negs = []
        bash_negs = []
        for ch in st.get("sampled") or []:
            fmt = format_completion(ch)
            if not fmt:
                continue
            name, parsed, _ = parse_tool_call(ch)
            if name == "submit":
                sub = str(parsed.get("answer") or "")
                if is_exact_match(sub, st.get("answer"), st.get("accept"), "splunk_timing_close" if is_timing else cat):
                    pos_cands.append((2.0, fmt))
                else:
                    wrong_sub_negs.append((0 if sub.strip() else 1, fmt))
            elif name == "bash_exec":
                bash_negs.append((0, fmt))
            else:
                redundant_negs.append((0, fmt))

        if not pos_cands and st.get("teacher_positive"):
            tpos = format_completion(st["teacher_positive"])
            if tpos:
                pos_cands.append((1.0, tpos))
        if not pos_cands:
            continue
        pos_msg = pick_best_pos(pos_cands)

        if is_timing and len(s2_groups) < s2_limit:
            negs = wrong_sub_negs or redundant_negs or bash_negs
            if wrong_sub_negs:
                wrong_sub_negs.sort(key=lambda x: (x[0], abs(len(x[1]["reasoning_content"]) - 500)))
                grp = make_group(st, pos_msg, wrong_sub_negs[0][1], dev_sc, "S2")
                if grp:
                    s2_groups.append(("S2_onpolicy_fmt", st["state_id"], grp))
                    s2_onpolicy += 1
            elif s2_minedit < s2_limit // 2:
                neg_msg = make_timing_edit_negative(pos_msg, variant=s2_minedit)
                grp = make_group(st, pos_msg, neg_msg, dev_sc, "S2")
                if grp:
                    s2_groups.append(("S2_minedit", st["state_id"], grp))
                    s2_minedit += 1
            elif negs and s2_onpolicy < (s2_limit - s2_limit // 2):
                negs.sort(key=lambda x: (x[0], abs(len(x[1]["reasoning_content"]) - 500)))
                grp = make_group(st, pos_msg, negs[0][1], dev_sc, "S2")
                if grp:
                    s2_groups.append(("S2_onpolicy_close", st["state_id"], grp))
                    s2_onpolicy += 1
            continue

        if len(s1_groups) >= s1_limit:
            continue
        org = st["case"].rsplit("/", 1)[-1]
        if org_counts[org] >= 3:
            continue
        negs = redundant_negs + wrong_sub_negs + bash_negs
        if not negs:
            continue
        negs.sort(key=lambda x: (x[0], abs(len(x[1]["reasoning_content"]) - 500)))
        grp = make_group(st, pos_msg, negs[0][1], dev_sc, "S1")
        if grp:
            s1_groups.append(("S1_close", st["state_id"], grp))
            org_counts[org] += 1

    return s1_groups, s2_groups


def query_diff_tokens(preferred, rejected):
    p_toks = set(re.findall(r"[a-zA-Z0-9_:=<>!./\"'-]+", norm_spl(preferred)))
    r_toks = set(re.findall(r"[a-zA-Z0-9_:=<>!./\"'-]+", norm_spl(rejected)))
    return p_toks - r_toks, r_toks - p_toks


def build_s3(splunk_states, dev_sc, limit=16):
    groups = []
    org_counts = Counter()

    rec_and_mid = [s for s in splunk_states if s.get("category") in ("splunk_recovery", "splunk_mid")]
    rec_and_mid.sort(key=lambda s: (0 if s["category"] == "splunk_recovery" else 1, s["state_id"]))
    for st in rec_and_mid:
        if len(groups) >= limit:
            break
        tpos = format_completion(st.get("teacher_positive") or {})
        if not tpos:
            continue
        prev_q = previous_queries(st["messages"])
        t_name, t_args, _ = parse_tool_call(tpos)
        t_q = norm_spl((t_args or {}).get("query") or "")
        negs = []
        for ch in st.get("sampled") or []:
            fmt = format_completion(ch)
            if not fmt:
                continue
            name, parsed, _ = parse_tool_call(ch)
            if name == "bash_exec":
                negs.append((0, "bash", fmt))
            elif name == "submit":
                negs.append((1, "premature_submit", fmt))
            elif name in ("splunk_query", "splunk_search"):
                q = norm_spl(parsed.get("query") or parsed.get("keywords") or "")
                if q in prev_q:
                    negs.append((0, "repeat_query", fmt))
                elif "index=" not in q and name == "splunk_query":
                    negs.append((1, "unscoped_spl", fmt))
                elif t_q and q != t_q and st["category"] == "splunk_recovery" and (
                    name == "splunk_search" or "stats count by" not in q or "sourcetype=" not in q
                ):
                    negs.append((2, "weak_recovery", fmt))
        if not negs:
            continue
        org = st["case"].rsplit("/", 1)[-1]
        if st["category"] != "splunk_recovery" and org_counts[org] >= 4:
            continue
        negs.sort(key=lambda x: (x[0], abs(len(x[2]["reasoning_content"]) - 500)))
        grp = make_group(st, tpos, negs[0][2], dev_sc, "S3")
        if grp:
            groups.append((f"S3_{st['category']}_{negs[0][1]}", st["state_id"], grp))
            org_counts[org] += 1

    contrast_mids = [s for s in splunk_states if s.get("category") == "splunk_contrast_mid"]
    contrast_added = 0
    for st in contrast_mids:
        if len(groups) >= limit or contrast_added >= 6:
            break
        pref = st.get("preferred_query") or ""
        rej = st.get("rejected_query") or ""
        p_only, r_only = query_diff_tokens(pref, rej)
        if not p_only:
            continue
        prev_q = previous_queries(st["messages"])
        pos_cands = []
        neg_cands = []
        for ch in st.get("sampled") or []:
            fmt = format_completion(ch)
            if not fmt:
                continue
            name, parsed, _ = parse_tool_call(ch)
            if name == "splunk_query":
                q = norm_spl(parsed.get("query") or "")
                q_toks = set(re.findall(r"[a-zA-Z0-9_:=<>!./\"'-]+", q))
                if q in prev_q:
                    neg_cands.append((0, fmt))
                elif p_only.issubset(q_toks) and not (r_only and r_only.issubset(q_toks)):
                    pos_cands.append((1.0, fmt))
                elif r_only and r_only.issubset(q_toks) and not p_only.issubset(q_toks):
                    neg_cands.append((0, fmt))
            elif name in ("bash_exec", "submit"):
                neg_cands.append((1, fmt))
        if not pos_cands or not neg_cands:
            continue
        neg_cands.sort(key=lambda x: (x[0], abs(len(x[1]["reasoning_content"]) - 500)))
        grp = make_group(st, pick_best_pos(pos_cands), neg_cands[0][1], dev_sc, "S3c")
        if grp:
            groups.append(("S3_contrast_mid", st["state_id"], grp))
            contrast_added += 1

    return groups


def classify_v1_row(row):
    is_splunk = "splunk" in json.dumps(row["tools_json"]).lower()
    if is_splunk:
        return "v1_splunk_open"
    tc = row["completions"][0][0]["tool_calls"][0]["function"]
    args = json.loads(tc["arguments"])
    ans = str(args.get("answer") or "")
    if TACTIC_RE.match(ans):
        return "v1_win_tactic"
    return "v1_win_sql"


def write_jsonl_with_sha(path, rows):
    raw = "".join(json.dumps(r) + "\n" for r in rows).encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def build_datasets(v1_path, sampled_win_path, sql_grades_path, sampled_splunk_path, practice_root, out_dir):
    dev_sc, _ = extractor.load_catalog(practice_root, ["run1-win-dev", "run1-splunk-dev"])
    v1_rows = [json.loads(l) for l in v1_path.read_text().splitlines() if l.strip()]
    win_states = [json.loads(l) for l in sampled_win_path.read_text().splitlines() if l.strip()]
    splunk_states = [json.loads(l) for l in sampled_splunk_path.read_text().splitlines() if l.strip()]
    sql_grades_list = json.loads(sql_grades_path.read_text())
    sql_grades_map = {r["state_id"]: r["graded"] for r in sql_grades_list}

    v1_by_prompt = {prompt_sha(r["prompt"]): r for r in v1_rows}
    w1 = build_w1(win_states, sql_grades_map, dev_sc, v1_by_prompt=v1_by_prompt, limit=18)
    w2 = build_w2(win_states, dev_sc)
    s1, s2 = build_s1_and_s2(splunk_states, dev_sc, s1_limit=16, s2_limit=8)
    s3 = build_s3(splunk_states, dev_sc, limit=16)

    v2_new_tagged = w1 + w2 + s1 + s2 + s3
    v2_new = [grp for _, _, grp in v2_new_tagged]

    v1_by_type = defaultdict(list)
    for row in v1_rows:
        v1_by_type[classify_v1_row(row)].append(row)

    anchors = (
        v1_by_type["v1_win_sql"][:4]
        + v1_by_type["v1_win_tactic"][:1]
        + v1_by_type["v1_splunk_open"][:4]
    )

    v2_full = list(v1_rows) + list(v2_new)
    v2_cont = list(anchors) + list(v2_new)

    s1_extra, s2_extra = build_s1_and_s2(splunk_states, dev_sc, s1_limit=24, s2_limit=8)
    s3_extra = build_s3(splunk_states, dev_sc, limit=22)
    v3_splunk = (
        list(v1_by_type["v1_win_sql"])
        + list(v1_by_type["v1_win_tactic"])
        + list(v1_by_type["v1_splunk_open"][:11])
        + [grp for _, _, grp in (w1 + w2 + s1_extra + s2_extra + s3_extra)]
    )

    s2_minedit_only = [item for item in s2 if item[0] == "S2_minedit"]
    v25_clean = (
        list(v1_rows)
        + [grp for _, _, grp in (w1 + w2 + s1[:4] + s2_minedit_only + s3)]
    )

    rng = random.Random(42)
    for ds in (v2_full, v2_cont, v3_splunk, v25_clean):
        rng.shuffle(ds)

    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "v1_counts": {k: len(v) for k, v in v1_by_type.items()},
        "v2_new_counts": dict(Counter(tag for tag, _, _ in v2_new_tagged)),
        "v2_new_total": len(v2_new),
        "v2_new_items": [(tag, sid) for tag, sid, _ in v2_new_tagged],
        "datasets": {
            "v2_full": {
                "count": len(v2_full),
                "sha256": write_jsonl_with_sha(out_dir / "v2_full.jsonl", v2_full),
            },
            "v2_cont": {
                "count": len(v2_cont),
                "sha256": write_jsonl_with_sha(out_dir / "v2_cont.jsonl", v2_cont),
            },
            "v3_splunk": {
                "count": len(v3_splunk),
                "sha256": write_jsonl_with_sha(out_dir / "v3_splunk.jsonl", v3_splunk),
            },
            "v25_clean": {
                "count": len(v25_clean),
                "sha256": write_jsonl_with_sha(out_dir / "v25_clean.jsonl", v25_clean),
            },
        },
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({k: v for k, v in manifest.items() if k != "v2_new_items"}, indent=2))


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ex = sub.add_parser("extract-sql")
    p_ex.add_argument("--sampled-win", type=Path, required=True)
    p_ex.add_argument("--output", type=Path, required=True)

    p_b = sub.add_parser("build")
    p_b.add_argument("--v1", type=Path, default=Path("../incident-detective-data/rft/grpo-rg-01/mix-v1-groups.jsonl"))
    p_b.add_argument("--sampled-win", type=Path, required=True)
    p_b.add_argument("--sql-grades", type=Path, required=True)
    p_b.add_argument("--sampled-splunk", type=Path, required=True)
    p_b.add_argument("--practice-root", type=Path, default=Path("../incident-detective-data/practice"))
    p_b.add_argument("--out-dir", type=Path, default=Path("../incident-detective-data/rft/grpo-rg-02"))

    args = parser.parse_args()
    if args.cmd == "extract-sql":
        extract_sql_candidates(args.sampled_win, args.output)
    else:
        build_datasets(
            args.v1,
            args.sampled_win,
            args.sql_grades,
            args.sampled_splunk,
            args.practice_root,
            args.out_dir,
        )


if __name__ == "__main__":
    main()
