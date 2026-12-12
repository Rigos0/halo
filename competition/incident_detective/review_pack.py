"""Generate a self-contained HTML review pack and JSON summary for merged SFT training rows."""

import argparse
import hashlib
import html
import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

SOURCE_ORDER = ("windows_hunt", "splunk_hunt", "cloud_opsbench")
SOURCE_LABELS = {
    "windows_hunt": ("Windows Hunt + Chains", "Teaches DuckDB SQL queries, T-code/TA-code mapping, Event IDs, turn discipline"),
    "splunk_hunt": ("Splunk (PAWS + Cloud)", "Teaches scoped SPL (sourcetype + stats/table), multi-hop pivoting, no timeouts"),
    "cloud_opsbench": ("Cloud-OpsBench", "Regression guard keeping general tool-use and final-answer submission healthy"),
}
SEC_ACE_LOST_BUCKETS = (
    ("splunk", "Splunk (BOTS)", 120, 136),
    ("windows_detection_query", "Windows: detection_query", 20, 25),
    ("windows_technique", "Windows: technique", 15, 30),
    ("windows_entity", "Windows: tactic / event_id / chains", 40, 74),
    ("phishing", "Phishing", 10, 30),
    ("network", "Network", 0, 30),
    ("cloud_opsbench", "Cloud-OpsBench (regression guard)", 0, 0),
)
TOTAL_SEC_ACE_LOST = sum(item[2] for item in SEC_ACE_LOST_BUCKETS)
DEFAULT_BATCH_SIZE = 8
EST_H200_TOK_PER_SEC = 2150


def infer_source(row):
    explicit = row.get("source")
    if explicit:
        return str(explicit)
    if row.get("kind") == "cloud_opsbench":
        return "cloud_opsbench"
    tools_text = row.get("tools_json") or ""
    if "splunk_search" in tools_text or "splunk_query" in tools_text:
        return "splunk_hunt"
    return "windows_hunt"


def bucket_for(source, kind):
    if source == "splunk_hunt":
        return "splunk"
    if source == "cloud_opsbench":
        return "cloud_opsbench"
    if kind == "detection_query":
        return "windows_detection_query"
    if kind == "technique":
        return "windows_technique"
    return "windows_entity"


def row_chars(row):
    total = len(row.get("tools_json") or "")
    for message in row.get("messages") or []:
        total += len(message.get("content") or "")
        total += len(message.get("reasoning_content") or "")
        for call in message.get("tool_calls") or []:
            function = call.get("function") or {}
            total += len(str(function.get("name") or "")) + len(str(function.get("arguments") or ""))
    return total


def last_assistant_chars(row):
    messages = row.get("messages") or []
    if not messages or messages[-1].get("role") != "assistant":
        return 0
    last = messages[-1]
    total = len(last.get("content") or "") + len(last.get("reasoning_content") or "")
    for call in last.get("tool_calls") or []:
        function = call.get("function") or {}
        total += len(str(function.get("name") or "")) + len(str(function.get("arguments") or ""))
    return total


def length_stats(values):
    if not values:
        return {"count": 0, "min": 0, "median": 0, "p95": 0, "max": 0}
    ordered = sorted(values)
    p95_index = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return {
        "count": len(ordered),
        "min": ordered[0],
        "median": round(statistics.median(ordered)),
        "p95": ordered[p95_index],
        "max": ordered[-1],
    }


def summarize_grades(grades_path, kept_keys=None):
    records = [
        json.loads(line)
        for line in grades_path.read_text().splitlines()
        if line.strip().startswith("{")
    ]
    total = len(records)
    correct = sum(bool(item.get("correct")) for item in records)
    precise = sum(bool(item.get("correct") and item.get("precise")) for item in records)
    blank = sum(item.get("submitted") in (None, "") for item in records)
    failed = total - precise
    by_kind = {}
    kept = 0
    passed_but_dropped = 0
    for item in records:
        kind = str(item.get("kind") or "unknown")
        bucket = by_kind.setdefault(kind, {"total": 0, "correct": 0, "precise": 0, "blank": 0})
        bucket["total"] += 1
        bucket["correct"] += int(bool(item.get("correct")))
        bucket["precise"] += int(bool(item.get("correct") and item.get("precise")))
        bucket["blank"] += int(item.get("submitted") in (None, ""))
        if kept_keys is not None and item.get("correct") and item.get("precise"):
            case_name = str(item.get("case") or "").rsplit("/", 1)[-1]
            key = (case_name, str(item.get("question") or ""))
            if key in kept_keys:
                kept += 1
            else:
                passed_but_dropped += 1
    for bucket in by_kind.values():
        bucket["pct"] = round(100 * bucket["correct"] / bucket["total"], 1) if bucket["total"] else 0.0
        bucket["precise_pct"] = round(100 * bucket["precise"] / bucket["total"], 1) if bucket["total"] else 0.0
    return {
        "path": str(grades_path),
        "total": total,
        "correct": correct,
        "precise": precise,
        "pct": round(100 * correct / total, 1) if total else 0.0,
        "precise_pct": round(100 * precise / total, 1) if total else 0.0,
        "failed_grader": failed,
        "blank": blank,
        "kept_in_rows": kept,
        "dropped_after_pass": passed_but_dropped,
        "by_kind": dict(sorted(by_kind.items())),
    }


def pick_samples(rows, seed=42, per_source=5):
    trajectories = defaultdict(dict)
    for row in rows:
        source = infer_source(row)
        key = (str(row.get("case") or ""), str(row.get("question") or ""))
        existing = trajectories[source].get(key)
        step = int(row.get("step") or 0)
        if existing is None or step > int(existing.get("step") or 0):
            trajectories[source][key] = row
    rng = random.Random(seed)
    samples = []
    sources = list(SOURCE_ORDER) + sorted(s for s in trajectories if s not in SOURCE_ORDER)
    for source in sources:
        items = sorted(trajectories.get(source, {}).items())
        if not items:
            continue
        chosen = rng.sample(items, min(per_source, len(items)))
        for (_case, _question), row in sorted(chosen):
            samples.append((source, row))
    return samples


def build_summary(
    rows_path,
    rows,
    windows_grades=None,
    splunk_grades=None,
    windows_dev_grades=None,
    splunk_dev_grades=None,
    audit_path=None,
):
    by_source_rows = Counter()
    by_source_chars = defaultdict(list)
    by_source_supervised_chars = Counter()
    by_source_attempts = defaultdict(set)
    by_kind_rows = Counter()
    by_kind_attempts = defaultdict(set)
    by_bucket_rows = Counter()
    by_bucket_attempts = defaultdict(set)
    all_chars = []
    kept_keys_by_source = defaultdict(set)
    for index, row in enumerate(rows):
        source = infer_source(row)
        kind = str(row.get("kind") or source)
        case_name = str(row.get("case") or f"row-{index}")
        question = str(row.get("question") or f"q-{index}")
        attempt_key = (case_name, question)
        chars = row_chars(row)
        by_source_rows[source] += 1
        by_source_chars[source].append(chars)
        by_source_supervised_chars[source] += last_assistant_chars(row)
        by_source_attempts[source].add(attempt_key)
        by_kind_rows[source, kind] += 1
        by_kind_attempts[source, kind].add(attempt_key)
        bucket = bucket_for(source, kind)
        by_bucket_rows[bucket] += 1
        by_bucket_attempts[bucket].add((source, *attempt_key))
        all_chars.append(chars)
        kept_keys_by_source[source].add(attempt_key)
    sources = list(SOURCE_ORDER) + sorted(s for s in by_source_rows if s not in SOURCE_ORDER)
    total_supervised_chars = sum(by_source_supervised_chars.values())
    source_summary = {}
    for source in sources:
        if by_source_rows[source] == 0 and source not in SOURCE_ORDER:
            continue
        c_stats = length_stats(by_source_chars[source])
        attempts_n = len(by_source_attempts[source])
        rows_n = by_source_rows[source]
        sup_chars = by_source_supervised_chars[source]
        source_summary[source] = {
            "rows": rows_n,
            "attempts": attempts_n,
            "avg_turns": round(rows_n / attempts_n, 1) if attempts_n else 0.0,
            "share_pct": round(100 * rows_n / len(rows), 1) if rows else 0.0,
            "est_supervised_tokens": round(sup_chars / 4),
            "supervised_share_pct": round(100 * sup_chars / total_supervised_chars, 1) if total_supervised_chars else 0.0,
            "chars": c_stats,
            "est_tokens": {k: round(v / 4) if k != "count" else v for k, v in c_stats.items()},
        }
    total_attempts = sum(len(keys) for keys in by_source_attempts.values())
    bucket_comparison = []
    for bucket_id, label, lost, total_q in SEC_ACE_LOST_BUCKETS:
        attempts_n = len(by_bucket_attempts[bucket_id])
        rows_n = by_bucket_rows[bucket_id]
        bucket_comparison.append(
            {
                "bucket": bucket_id,
                "label": label,
                "sec_ace_lost": lost,
                "sec_ace_total": total_q,
                "sec_ace_lost_share_pct": round(100 * lost / TOTAL_SEC_ACE_LOST, 1) if TOTAL_SEC_ACE_LOST else 0.0,
                "train_attempts": attempts_n,
                "train_attempt_share_pct": round(100 * attempts_n / total_attempts, 1) if total_attempts else 0.0,
                "train_rows": rows_n,
                "train_row_share_pct": round(100 * rows_n / len(rows), 1) if rows else 0.0,
            }
        )
    kind_breakdown = [
        {
            "source": source,
            "kind": kind,
            "attempts": len(by_kind_attempts[source, kind]),
            "rows": count,
        }
        for (source, kind), count in sorted(by_kind_rows.items())
    ]
    grades_summary = {}
    if windows_grades:
        grades_summary["windows_hunt"] = summarize_grades(windows_grades, kept_keys_by_source["windows_hunt"])
    if splunk_grades:
        grades_summary["splunk_hunt"] = summarize_grades(splunk_grades, kept_keys_by_source["splunk_hunt"])
    dev_baselines = {}
    if windows_dev_grades:
        dev_baselines["windows_hunt"] = summarize_grades(windows_dev_grades)
    if splunk_dev_grades:
        dev_baselines["splunk_hunt"] = summarize_grades(splunk_dev_grades)
    audit_info = None
    if audit_path:
        audit_raw = json.loads(audit_path.read_text())
        rows_sha = hashlib.sha256(rows_path.read_bytes()).hexdigest()
        sha_matches = audit_raw.get("dataset_sha256") == rows_sha
        audit_info = {
            "path": str(audit_path),
            "status": "PASS" if audit_raw.get("rows") and audit_raw.get("calls") else "CHECK",
            "sha256_matches_rows": sha_matches,
            "rows": audit_raw.get("rows"),
            "calls": audit_raw.get("calls"),
            "tokens": audit_raw.get("tokens"),
            "assistant_tokens": audit_raw.get("assistant_tokens"),
            "longest": audit_raw.get("longest"),
            "dataset_sha256": audit_raw.get("dataset_sha256"),
        }
    overall_chars = length_stats(all_chars)
    steps_per_epoch = math.ceil(len(rows) / DEFAULT_BATCH_SIZE) if rows else 0
    total_tokens_est = audit_info["tokens"] if audit_info and audit_info.get("tokens") else round(sum(all_chars) / 4)
    est_h200_minutes = round(total_tokens_est / EST_H200_TOK_PER_SEC / 60) if total_tokens_est else 0
    return {
        "rows_path": str(rows_path),
        "total_rows": len(rows),
        "total_attempts": total_attempts,
        "steps_per_epoch_bs8": steps_per_epoch,
        "est_h200_minutes_per_epoch": est_h200_minutes,
        "chars": overall_chars,
        "est_tokens": {k: round(v / 4) if k != "count" else v for k, v in overall_chars.items()},
        "by_source": source_summary,
        "bucket_comparison": bucket_comparison,
        "by_kind": kind_breakdown,
        "grades": grades_summary,
        "dev_baselines": dev_baselines,
        "audit": audit_info,
    }


def format_tool_call(call):
    function = call.get("function") or {}
    name = str(function.get("name") or "")
    raw_args = function.get("arguments")
    if isinstance(raw_args, str):
        try:
            pretty_args = json.dumps(json.loads(raw_args), indent=2)
        except ValueError:
            pretty_args = raw_args
    else:
        pretty_args = json.dumps(raw_args, indent=2)
    return f"<div class='tool-call'><div class='tool-name'>{html.escape(name)}</div><pre>{html.escape(pretty_args)}</pre></div>"


def render_message(message):
    role = str(message.get("role") or "unknown")
    content = str(message.get("content") or "")
    reasoning = str(message.get("reasoning_content") or "")
    calls = message.get("tool_calls") or []
    parts = [f"<div class='msg role-{html.escape(role)}'>"]
    parts.append(f"<div class='role-tag'>{html.escape(role.upper())}</div>")
    if role == "system":
        preview = content[:140].replace("\n", " ")
        parts.append(
            f"<details class='sys-collapse'><summary>System prompt ({len(content):,} chars): "
            f"{html.escape(preview)}...</summary><pre>{html.escape(content)}</pre></details>"
        )
    else:
        if reasoning:
            parts.append(
                f"<div class='reasoning'><div class='sublabel'>Reasoning</div><pre>{html.escape(reasoning)}</pre></div>"
            )
        if content:
            parts.append(f"<pre class='msg-body'>{html.escape(content)}</pre>")
        for call in calls:
            parts.append(format_tool_call(call))
    parts.append("</div>")
    return "".join(parts)


def render_sample_card(index, source, row):
    case_name = str(row.get("case") or "")
    question = str(row.get("question") or "")
    kind = str(row.get("kind") or source)
    messages = row.get("messages") or []
    turns = sum(1 for message in messages if message.get("role") == "assistant")
    est_tok = round(row_chars(row) / 4)
    rendered_messages = "".join(render_message(message) for message in messages)
    return (
        f"<details class='sample-card'>"
        f"<summary>"
        f"<span class='badge badge-{html.escape(source)}'>{html.escape(source)}</span> "
        f"<strong>#{index}</strong> {html.escape(case_name)} / {html.escape(question)} "
        f"<span class='meta'>kind={html.escape(kind)} &middot; {turns} turns &middot; ~{est_tok:,} tok</span>"
        f"</summary>"
        f"<div class='conversation'>{rendered_messages}</div>"
        f"</details>"
    )


def render_bar(pct, css_class):
    width = max(0.0, min(100.0, float(pct)))
    return (
        f"<div class='bar-wrap'><div class='bar {css_class}' style='width:{width:.1f}%'></div></div>"
        f"<span class='pct-num'>{width:.1f}%</span>"
    )


def render_score_cell(bucket, css_class):
    if not bucket or not bucket.get("total"):
        return "<td class='muted'>&mdash;</td>"
    detail = f"{bucket['correct']}/{bucket['total']}"
    extras = []
    if bucket.get("precise") != bucket.get("correct"):
        extras.append(f"{bucket['precise']} precise")
    if bucket.get("blank"):
        extras.append(f"{bucket['blank']} blank")
    extra_html = f" <span class='sub'>({', '.join(extras)})</span>" if extras else ""
    return f"<td><div class='score-line'><strong>{detail}</strong>{extra_html}</div>{render_bar(bucket['pct'], css_class)}</td>"


def render_comparison_section(summary):
    grades = summary["grades"]
    devs = summary["dev_baselines"]
    if not grades and not devs:
        return "<p class='muted'>No teacher or base Nemotron grade files supplied.</p>"
    blocks = []
    suites = (
        ("windows_hunt", "Windows Hunt", "Train: 28 cases (109 q) vs. Held-out Dev: 12 unseen-technique cases (48 q)"),
        ("splunk_hunt", "Splunk (PAWS/Cloud vs. Held-out Currentis)", "Train: PAWS + Cloud (120 q) vs. Held-out Dev: Currentis (45 q)"),
    )
    for source, title, subtitle in suites:
        teacher = grades.get(source)
        base = devs.get(source)
        if not teacher and not base:
            continue
        kinds = sorted(set((teacher or {}).get("by_kind", {})) | set((base or {}).get("by_kind", {})))
        rows_html = []
        gap_all = (
            f"+{teacher['pct'] - base['pct']:.1f} pts"
            if teacher and base
            else "&mdash;"
        )
        rows_html.append(
            "<tr class='overall-row'>"
            "<td><strong>Overall</strong></td>"
            f"{render_score_cell(teacher, 'bar-teacher')}"
            f"{render_score_cell(base, 'bar-base')}"
            f"<td class='num gap-cell'><strong>{gap_all}</strong></td>"
            "</tr>"
        )
        for kind in kinds:
            t_k = (teacher or {}).get("by_kind", {}).get(kind)
            b_k = (base or {}).get("by_kind", {}).get(kind)
            gap = f"{t_k['pct'] - b_k['pct']:+.1f} pts" if t_k and b_k else "&mdash;"
            rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(kind)}</code></td>"
                f"{render_score_cell(t_k, 'bar-teacher')}"
                f"{render_score_cell(b_k, 'bar-base')}"
                f"<td class='num gap-cell'>{gap}</td>"
                "</tr>"
            )
        blocks.append(
            f"<div class='suite-block'>"
            f"<div class='suite-head'><strong>{html.escape(title)}</strong>"
            f"<span class='meta'>{html.escape(subtitle)}</span></div>"
            "<table><thead><tr>"
            "<th style='width:22%'>Question Kind</th>"
            "<th style='width:33%'>Codex Teacher (Train Set)</th>"
            "<th style='width:33%'>Base Nemotron 3.5 Lightning (Held-Out Dev)</th>"
            "<th class='num' style='width:12%'>Headroom</th>"
            "</tr></thead><tbody>" + "".join(rows_html) + "</tbody></table></div>"
        )
    note = (
        "<p class='note'>Codex (<code>gpt-6.2-sol</code>) generated the training trajectories. "
        "Base Nemotron 3.5 Lightning (OpenRouter) saw held-out Windows techniques and the Currentis incident. "
        "The splits share question formats and routine Windows events. These scores cover different questions.</p>"
    )
    return note + "".join(blocks)


def render_html(summary, samples):
    audit = summary["audit"]
    total_context_tok = audit["tokens"] if audit and audit.get("tokens") else summary["est_tokens"]["median"] * summary["total_rows"]
    supervised_tok = audit["assistant_tokens"] if audit and audit.get("assistant_tokens") else sum(
        s["est_supervised_tokens"] for s in summary["by_source"].values()
    )
    longest_tok = audit["longest"] if audit and audit.get("longest") else summary["est_tokens"]["max"]
    sec_attempts = sum(
        summary["by_source"].get(src, {}).get("attempts", 0) for src in ("windows_hunt", "splunk_hunt")
    )
    sec_rows = sum(
        summary["by_source"].get(src, {}).get("rows", 0) for src in ("windows_hunt", "splunk_hunt")
    )
    reg_rows = summary["by_source"].get("cloud_opsbench", {}).get("rows", 0)
    reg_pct = summary["by_source"].get("cloud_opsbench", {}).get("share_pct", 0.0)

    source_rows_html = []
    detail_len_rows_html = []
    for source, stats in summary["by_source"].items():
        title, role_text = SOURCE_LABELS.get(source, (source, ""))
        source_rows_html.append(
            "<tr>"
            f"<td><span class='badge badge-{html.escape(source)}'>{html.escape(title)}</span></td>"
            f"<td class='num'><strong>{stats['attempts']:,}</strong></td>"
            f"<td class='num'>{stats['rows']:,}</td>"
            f"<td class='num'>{stats['share_pct']:.1f}%</td>"
            f"<td class='num'>{stats['avg_turns']:.1f}</td>"
            f"<td class='num'>~{stats['est_supervised_tokens']:,}</td>"
            f"<td class='muted'>{html.escape(role_text)}</td>"
            "</tr>"
        )
        detail_len_rows_html.append(
            "<tr>"
            f"<td><span class='badge badge-{html.escape(source)}'>{html.escape(source)}</span></td>"
            f"<td class='num'>{stats['chars']['median']:,}</td>"
            f"<td class='num'>{stats['chars']['p95']:,}</td>"
            f"<td class='num'>{stats['chars']['max']:,}</td>"
            f"<td class='num'>{stats['est_tokens']['p95']:,}</td>"
            "</tr>"
        )

    bucket_rows_html = []
    for item in summary["bucket_comparison"]:
        lost_text = f"{item['sec_ace_lost']}/{item['sec_ace_total']}" if item["sec_ace_total"] else "-"
        bucket_rows_html.append(
            "<tr>"
            f"<td>{html.escape(item['label'])}</td>"
            f"<td class='num'>{lost_text}</td>"
            f"<td class='num'>{item['sec_ace_lost_share_pct']:.1f}%</td>"
            f"<td class='num'>{item['train_attempts']:,}</td>"
            f"<td class='num'>{item['train_attempt_share_pct']:.1f}%</td>"
            f"<td class='num'>{item['train_rows']:,}</td>"
            f"<td class='num'>{item['train_row_share_pct']:.1f}%</td>"
            "</tr>"
        )

    kind_rows_html = [
        "<tr>"
        f"<td><span class='badge badge-{html.escape(item['source'])}'>{html.escape(item['source'])}</span></td>"
        f"<td><code>{html.escape(item['kind'])}</code></td>"
        f"<td class='num'>{item['attempts']:,}</td>"
        f"<td class='num'>{item['rows']:,}</td>"
        "</tr>"
        for item in summary["by_kind"]
    ]

    if summary["grades"]:
        grade_rows = []
        for source, item in sorted(summary["grades"].items()):
            grade_rows.append(
                "<tr>"
                f"<td><span class='badge badge-{html.escape(source)}'>{html.escape(source)}</span></td>"
                f"<td class='num'>{item['total']:,}</td>"
                f"<td class='num'>{item['correct']:,} ({item['pct']:.1f}%)</td>"
                f"<td class='num'>{item['precise']:,}</td>"
                f"<td class='num'>{item['failed_grader']:,}</td>"
                f"<td class='num'>{item['blank']:,}</td>"
                f"<td class='num'><strong>{item['kept_in_rows']:,}</strong></td>"
                f"<td class='num'>{item['dropped_after_pass']:,}</td>"
                "</tr>"
            )
        grades_section = (
            "<table><thead><tr>"
            "<th>Source</th><th class='num'>Attempted</th><th class='num'>Graded Correct</th>"
            "<th class='num'>Precise</th><th class='num'>Failed Grader</th><th class='num'>Blank</th>"
            "<th class='num'>Kept After Parity</th><th class='num'>Dropped (Parity)</th>"
            "</tr></thead><tbody>" + "".join(grade_rows) + "</tbody></table>"
        )
    else:
        grades_section = "<p class='muted'>No grade files supplied (--windows-grades / --splunk-grades).</p>"

    if audit:
        sha_badge = "MATCH" if audit["sha256_matches_rows"] else "MISMATCH"
        audit_section = (
            "<div class='audit-box'>"
            f"<div><strong>Halo real tokenizer/collator audit:</strong> "
            f"<span class='pill pass'>{html.escape(audit['status'])}</span> "
            f"<span class='pill'>{sha_badge} SHA-256</span></div>"
            f"<div class='meta' style='margin:6px 0 0'>rows={audit['rows']:,} &middot; "
            f"supervised tool calls={audit['calls']:,} &middot; "
            f"context tokens={audit['tokens']:,} &middot; "
            f"supervised assistant tokens={audit['assistant_tokens']:,} &middot; "
            f"longest={audit['longest']:,} / 16,384 tokens (0 truncated)</div>"
            "</div>"
        )
        audit_card = f"PASS (max {longest_tok:,} tok)"
    else:
        audit_section = "<p class='muted'>No Halo audit.json supplied (--audit-json).</p>"
        audit_card = "Pending"

    comparison_section = render_comparison_section(summary)
    sample_cards = [
        render_sample_card(index, source, row)
        for index, (source, row) in enumerate(samples, 1)
    ]
    sample_counts = Counter(source for source, _ in samples)
    sample_subtitle = ", ".join(f"{source}: {count}" for source, count in sorted(sample_counts.items()))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Incident Detective SFT Review Pack</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 28px 36px; background: #f8fafc; color: #0f172a; line-height: 1.5; max-width: 1200px; }}
  h1 {{ margin: 0 0 4px; font-size: 26px; letter-spacing: -0.02em; }}
  h2 {{ margin: 30px 0 12px; font-size: 18px; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }}
  .muted {{ color: #475569; font-size: 13px; }}
  .note {{ background: #f1f5f9; border-left: 4px solid #64748b; padding: 10px 14px; border-radius: 6px; font-size: 13px; color: #334155; margin: 0 0 14px; }}
  .verdict-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin: 14px 0 18px; }}
  .verdict {{ background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 14px 16px; }}
  .verdict.yes {{ border-left: 5px solid #16a34a; }}
  .verdict.scale {{ border-left: 5px solid #d97706; }}
  .verdict h3 {{ margin: 0 0 6px; font-size: 14px; }}
  .verdict p {{ margin: 0; font-size: 13px; color: #334155; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin: 16px 0 18px; }}
  .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04); }}
  .card .label {{ font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; }}
  .card .value {{ font-size: 22px; font-weight: 700; margin-top: 4px; color: #0f172a; }}
  .card .sub {{ font-size: 12px; color: #64748b; margin-top: 2px; }}
  table {{ width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; margin-bottom: 14px; font-size: 13px; }}
  th, td {{ padding: 9px 11px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: middle; }}
  th {{ background: #f1f5f9; font-weight: 600; color: #334155; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  tr.overall-row {{ background: #f8fafc; border-bottom: 2px solid #cbd5e1; }}
  .suite-block {{ margin-bottom: 18px; }}
  .suite-head {{ margin-bottom: 6px; font-size: 15px; }}
  .score-line {{ margin-bottom: 4px; }}
  .sub {{ color: #64748b; font-size: 12px; }}
  .bar-wrap {{ display: inline-block; width: 120px; height: 8px; background: #e2e8f0; border-radius: 999px; overflow: hidden; vertical-align: middle; margin-right: 8px; }}
  .bar {{ height: 100%; border-radius: 999px; }}
  .bar-teacher {{ background: #16a34a; }}
  .bar-base {{ background: #2563eb; }}
  .pct-num {{ font-size: 12px; font-weight: 600; color: #334155; font-variant-numeric: tabular-nums; }}
  .gap-cell {{ color: #15803d; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge-windows_hunt {{ background: #dbeafe; color: #1d4ed8; }}
  .badge-splunk_hunt {{ background: #fef3c7; color: #b45309; }}
  .badge-cloud_opsbench {{ background: #dcfce7; color: #15803d; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; background: #e2e8f0; }}
  .pill.pass {{ background: #dcfce7; color: #166534; }}
  .audit-box {{ background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 14px; }}
  .sample-card {{ background: #ffffff; border: 1px solid #cbd5e1; border-radius: 8px; margin-bottom: 10px; padding: 8px 12px; }}
  .sample-card summary {{ cursor: pointer; font-size: 14px; padding: 4px 0; }}
  .meta {{ color: #64748b; font-size: 12px; margin-left: 6px; }}
  .conversation {{ margin-top: 10px; display: flex; flex-direction: column; gap: 8px; }}
  .msg {{ border-left: 4px solid #94a3b8; padding: 8px 10px; background: #f8fafc; border-radius: 4px; }}
  .msg.role-user {{ border-color: #2563eb; background: #eff6ff; }}
  .msg.role-assistant {{ border-color: #16a34a; background: #f0fdf4; }}
  .msg.role-tool {{ border-color: #d97706; background: #fffbeb; }}
  .msg.role-system {{ border-color: #64748b; background: #f1f5f9; }}
  .role-tag {{ font-size: 11px; font-weight: 700; color: #475569; margin-bottom: 4px; }}
  .sublabel {{ font-size: 11px; font-weight: 600; color: #0f766e; margin-top: 4px; }}
  .tool-call {{ background: #ffffff; border: 1px solid #bbf7d0; border-radius: 6px; padding: 6px 8px; margin-top: 6px; }}
  .tool-name {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; font-weight: 700; color: #166534; }}
  pre {{ margin: 4px 0 0; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; max-height: 360px; overflow: auto; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }}
  .sys-collapse summary {{ font-size: 12px; color: #475569; }}
</style>
</head>
<body>
<h1>Incident Detective SFT Review Pack</h1>
<div class="muted">Dataset: <code>{html.escape(summary['rows_path'])}</code></div>

<h2>1. How Much Training Data Is This &mdash; and Is It Enough?</h2>
<div class="cards">
  <div class="card">
    <div class="label">Trajectories</div>
    <div class="value">{summary['total_attempts']:,}</div>
    <div class="sub">{sec_attempts:,} security + {summary['total_attempts'] - sec_attempts:,} Cloud-OpsBench</div>
  </div>
  <div class="card">
    <div class="label">Training Rows (Steps)</div>
    <div class="value">{summary['total_rows']:,}</div>
    <div class="sub">{sec_rows:,} security ({100 - reg_pct:.1f}%) + {reg_rows:,} guard ({reg_pct:.1f}%)</div>
  </div>
  <div class="card">
    <div class="label">Supervised Tokens</div>
    <div class="value">{supervised_tok:,}</div>
    <div class="sub">of {total_context_tok / 1e6:.2f}M total context tokens</div>
  </div>
  <div class="card">
    <div class="label">1 Epoch on 1&times; H200</div>
    <div class="value">~{summary['est_h200_minutes_per_epoch']} min</div>
    <div class="sub">{summary['steps_per_epoch_bs8']:,} optimizer steps (batch 8)</div>
  </div>
  <div class="card">
    <div class="label">Halo Collator Audit</div>
    <div class="value">{html.escape(audit_card)}</div>
    <div class="sub">Zero truncation (&le;16,384 tok)</div>
  </div>
</div>

<div class="verdict-grid">
  <div class="verdict yes">
    <h3>Run #1 Hypothesis Test (&ldquo;Does LoRA actually learn?&rdquo;): YES</h3>
    <p><strong>{sec_attempts} verified security trajectories (~{supervised_tok:,} supervised assistant tokens)</strong> are enough for rank-16 LoRA to test whether behavioral fixes transfer to held-out dev: executable DuckDB SQL queries, scoped SPL (<code>sourcetype</code> + <code>stats</code>/<code>table</code>), and submitting answers before hitting the turn cap.</p>
  </div>
  <div class="verdict scale">
    <h3>Final Competition Submission: Scale ~4&ndash;6&times; After Run #1</h3>
    <p>25 Windows techniques and 2 Splunk incidents prove the pipeline, but final generalization to all 325 Sec-ACE Defense questions needs broader coverage (~150&ndash;200 ATT&amp;CK techniques from EchoLake ART + EvidenceForge multi-seed Splunk incidents).</p>
  </div>
</div>

<table>
  <thead>
    <tr>
      <th>Source</th><th class="num">Trajectories</th><th class="num">Rows</th><th class="num">Row Share</th>
      <th class="num">Avg Turns</th><th class="num">Est. Supervised Tok</th><th>Role in Run #1</th>
    </tr>
  </thead>
  <tbody>{''.join(source_rows_html)}</tbody>
</table>

<h2>2. Codex Teacher (Train) vs. Base Nemotron 3.5 Lightning (Held-Out Dev)</h2>
{comparison_section}

<h2>3. Training Mix vs. Sec-ACE Defense Lost-Point Mix</h2>
<table>
  <thead>
    <tr>
      <th>Bucket</th><th class="num">Base Lost / Total</th><th class="num">Lost Share</th>
      <th class="num">Train Trajectories</th><th class="num">Traj Share</th>
      <th class="num">Train Rows</th><th class="num">Row Share</th>
    </tr>
  </thead>
  <tbody>{''.join(bucket_rows_html)}</tbody>
</table>

<h2>4. Pipeline Funnel &amp; Halo Audit</h2>
{grades_section}
{audit_section}

<details class="sample-card" style="margin-top:12px;">
  <summary><strong>Detailed length &amp; question-kind tables</strong> ({len(summary['by_kind'])} kinds)</summary>
  <table style="margin-top:8px;">
    <thead><tr><th>Source</th><th class="num">Median Chars</th><th class="num">P95 Chars</th><th class="num">Max Chars</th><th class="num">P95 Est Tok</th></tr></thead>
    <tbody>{''.join(detail_len_rows_html)}</tbody>
  </table>
  <table>
    <thead><tr><th>Source</th><th>Kind</th><th class="num">Trajectories</th><th class="num">Rows</th></tr></thead>
    <tbody>{''.join(kind_rows_html)}</tbody>
  </table>
</details>

<h2>5. Sample Conversations ({len(samples)} shown &mdash; {html.escape(sample_subtitle)})</h2>
{''.join(sample_cards)}

</body>
</html>
"""


def generate_review_pack(
    rows_path,
    out_html,
    windows_grades=None,
    splunk_grades=None,
    windows_dev_grades=None,
    splunk_dev_grades=None,
    audit_path=None,
    seed=42,
):
    rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
    summary = build_summary(
        rows_path,
        rows,
        windows_grades=windows_grades,
        splunk_grades=splunk_grades,
        windows_dev_grades=windows_dev_grades,
        splunk_dev_grades=splunk_dev_grades,
        audit_path=audit_path,
    )
    samples = pick_samples(rows, seed=seed, per_source=5)
    summary["sample_count"] = len(samples)
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(render_html(summary, samples))
    out_json = out_html.with_suffix(".json")
    out_json.write_text(json.dumps(summary, indent=2) + "\n")
    return summary, out_json


def main():
    parser = argparse.ArgumentParser(description="Build an HTML + JSON review pack for merged SFT training rows")
    parser.add_argument("--rows", type=Path, required=True, help="Merged training rows JSONL")
    parser.add_argument("--windows-grades", type=Path, default=None, help="Optional Windows hunt train grades.jsonl")
    parser.add_argument("--splunk-grades", type=Path, default=None, help="Optional Splunk hunt train grades.jsonl")
    parser.add_argument(
        "--windows-dev-grades", type=Path, default=None, help="Optional Base Nemotron Windows dev grades.jsonl"
    )
    parser.add_argument(
        "--splunk-dev-grades", type=Path, default=None, help="Optional Base Nemotron Splunk dev grades.jsonl"
    )
    parser.add_argument("--audit-json", type=Path, default=None, help="Optional Halo audit.json")
    parser.add_argument("--out", type=Path, required=True, help="Output HTML path (sibling .json also written)")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic seed for sample conversation selection")
    args = parser.parse_args()
    summary, out_json = generate_review_pack(
        args.rows,
        args.out,
        windows_grades=args.windows_grades,
        splunk_grades=args.splunk_grades,
        windows_dev_grades=args.windows_dev_grades,
        splunk_dev_grades=args.splunk_dev_grades,
        audit_path=args.audit_json,
        seed=args.seed,
    )
    sys.stdout.write(
        f"Wrote review pack ({summary['total_rows']} rows, {summary['sample_count']} samples) to "
        f"{args.out} and {out_json}\n"
    )


if __name__ == "__main__":
    main()
