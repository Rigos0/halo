"""Generate a self-contained HTML review pack and JSON summary for merged SFT training rows."""

import argparse
import hashlib
import html
import json
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

SOURCE_ORDER = ("windows_hunt", "splunk_hunt", "cloud_opsbench")
SEC_ACE_LOST_BUCKETS = (
    ("splunk", "Splunk (BOTS)", 120, 136),
    ("windows_detection_query", "Windows: detection_query", 20, 25),
    ("windows_technique", "Windows: technique", 15, 30),
    ("windows_entity", "Windows: entity", 40, 74),
    ("phishing", "Phishing", 10, 30),
    ("network", "Network", 0, 30),
    ("cloud_opsbench", "Cloud-OpsBench (regression guard)", 0, 0),
)
TOTAL_SEC_ACE_LOST = sum(item[2] for item in SEC_ACE_LOST_BUCKETS)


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


def summarize_grades(grades_path, kept_keys):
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
    kept = 0
    passed_but_dropped = 0
    for item in records:
        case_name = str(item.get("case") or "").rsplit("/", 1)[-1]
        key = (case_name, str(item.get("question") or ""))
        if item.get("correct") and item.get("precise"):
            if key in kept_keys:
                kept += 1
            else:
                passed_but_dropped += 1
    return {
        "path": str(grades_path),
        "total": total,
        "correct": correct,
        "precise": precise,
        "failed_grader": failed,
        "blank": blank,
        "kept_in_rows": kept,
        "dropped_after_pass": passed_but_dropped,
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


def build_summary(rows_path, rows, windows_grades=None, splunk_grades=None, audit_path=None):
    by_source_rows = Counter()
    by_source_chars = defaultdict(list)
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
        by_source_attempts[source].add(attempt_key)
        by_kind_rows[source, kind] += 1
        by_kind_attempts[source, kind].add(attempt_key)
        bucket = bucket_for(source, kind)
        by_bucket_rows[bucket] += 1
        by_bucket_attempts[bucket].add((source, *attempt_key))
        all_chars.append(chars)
        kept_keys_by_source[source].add(attempt_key)
    sources = list(SOURCE_ORDER) + sorted(s for s in by_source_rows if s not in SOURCE_ORDER)
    source_summary = {}
    for source in sources:
        if by_source_rows[source] == 0 and source not in SOURCE_ORDER:
            continue
        c_stats = length_stats(by_source_chars[source])
        source_summary[source] = {
            "rows": by_source_rows[source],
            "attempts": len(by_source_attempts[source]),
            "share_pct": round(100 * by_source_rows[source] / len(rows), 1) if rows else 0.0,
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
    return {
        "rows_path": str(rows_path),
        "total_rows": len(rows),
        "total_attempts": total_attempts,
        "chars": overall_chars,
        "est_tokens": {k: round(v / 4) if k != "count" else v for k, v in overall_chars.items()},
        "by_source": source_summary,
        "bucket_comparison": bucket_comparison,
        "by_kind": kind_breakdown,
        "grades": grades_summary,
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
    chars = row_chars(row)
    rendered_messages = "".join(render_message(message) for message in messages)
    return (
        f"<details class='sample-card'>"
        f"<summary>"
        f"<span class='badge badge-{html.escape(source)}'>{html.escape(source)}</span> "
        f"<strong>#{index}</strong> {html.escape(case_name)} / {html.escape(question)} "
        f"<span class='meta'>kind={html.escape(kind)} &middot; {turns} assistant turns &middot; {chars:,} chars</span>"
        f"</summary>"
        f"<div class='conversation'>{rendered_messages}</div>"
        f"</details>"
    )


def render_html(summary, samples):
    source_rows_html = []
    for source, stats in summary["by_source"].items():
        source_rows_html.append(
            "<tr>"
            f"<td><span class='badge badge-{html.escape(source)}'>{html.escape(source)}</span></td>"
            f"<td class='num'>{stats['attempts']:,}</td>"
            f"<td class='num'>{stats['rows']:,}</td>"
            f"<td class='num'>{stats['share_pct']:.1f}%</td>"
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
        f"<td>{html.escape(item['kind'])}</td>"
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
                f"<td class='num'>{item['correct']:,}</td>"
                f"<td class='num'>{item['precise']:,}</td>"
                f"<td class='num'>{item['failed_grader']:,}</td>"
                f"<td class='num'>{item['blank']:,}</td>"
                f"<td class='num'>{item['kept_in_rows']:,}</td>"
                f"<td class='num'>{item['dropped_after_pass']:,}</td>"
                "</tr>"
            )
        grades_section = (
            "<table><thead><tr>"
            "<th>Source</th><th class='num'>Graded</th><th class='num'>Correct</th><th class='num'>Precise</th>"
            "<th class='num'>Failed Grader</th><th class='num'>Blank</th>"
            "<th class='num'>Kept in Rows</th><th class='num'>Refused After Pass</th>"
            "</tr></thead><tbody>" + "".join(grade_rows) + "</tbody></table>"
        )
    else:
        grades_section = "<p class='muted'>No grade files supplied (--windows-grades / --splunk-grades).</p>"
    audit = summary["audit"]
    if audit:
        sha_badge = "MATCH" if audit["sha256_matches_rows"] else "MISMATCH"
        audit_section = (
            "<div class='audit-box'>"
            f"<div><strong>Halo audit.json status:</strong> <span class='pill pass'>{html.escape(audit['status'])}</span> "
            f"<span class='pill'>{sha_badge} SHA-256</span></div>"
            f"<div class='meta'>rows={audit['rows']:,} &middot; supervised tool calls={audit['calls']:,} &middot; "
            f"total tokens={audit['tokens']:,} &middot; assistant tokens={audit['assistant_tokens']:,} &middot; "
            f"longest={audit['longest']:,} tokens</div>"
            "</div>"
        )
        audit_card = f"{audit['status']} (max {audit['longest']:,} tok)"
    else:
        audit_section = "<p class='muted'>No Halo audit.json supplied (--audit-json).</p>"
        audit_card = "Pending"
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
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px 32px; background: #f8fafc; color: #0f172a; line-height: 1.45; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; }}
  h2 {{ margin: 28px 0 10px; font-size: 18px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }}
  .muted {{ color: #475569; font-size: 13px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 16px 0 24px; }}
  .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; }}
  .card .label {{ font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 0.04em; }}
  .card .value {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; margin-bottom: 14px; font-size: 13px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid #e2e8f0; text-align: left; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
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
  .sys-collapse summary {{ font-size: 12px; color: #475569; }}
</style>
</head>
<body>
<h1>Incident Detective SFT Review Pack</h1>
<div class="muted">Source rows: {html.escape(summary['rows_path'])}</div>

<div class="cards">
  <div class="card"><div class="label">Total Rows</div><div class="value">{summary['total_rows']:,}</div></div>
  <div class="card"><div class="label">Attempts / Demos</div><div class="value">{summary['total_attempts']:,}</div></div>
  <div class="card"><div class="label">Median / P95 Chars</div><div class="value">{summary['chars']['median']:,} / {summary['chars']['p95']:,}</div></div>
  <div class="card"><div class="label">Max Chars (Est Tok)</div><div class="value">{summary['chars']['max']:,} ({summary['est_tokens']['max']:,})</div></div>
  <div class="card"><div class="label">Halo Audit</div><div class="value">{html.escape(audit_card)}</div></div>
</div>

<h2>1. Dataset Totals by Source</h2>
<table>
  <thead>
    <tr>
      <th>Source</th><th class="num">Attempts</th><th class="num">Rows</th><th class="num">Row Share</th>
      <th class="num">Median Chars</th><th class="num">P95 Chars</th><th class="num">Max Chars</th><th class="num">P95 Est Tok</th>
    </tr>
  </thead>
  <tbody>{''.join(source_rows_html)}</tbody>
</table>

<h2>2. Training Mix vs. Sec-ACE Defense Lost-Point Mix</h2>
<table>
  <thead>
    <tr>
      <th>Bucket</th><th class="num">Base Lost / Total</th><th class="num">Lost Share</th>
      <th class="num">Train Attempts</th><th class="num">Attempt Share</th>
      <th class="num">Train Rows</th><th class="num">Row Share</th>
    </tr>
  </thead>
  <tbody>{''.join(bucket_rows_html)}</tbody>
</table>

<details class="sample-card">
  <summary><strong>Full breakdown by source and question kind</strong> ({len(summary['by_kind'])} kinds)</summary>
  <table style="margin-top:8px;">
    <thead><tr><th>Source</th><th>Kind</th><th class="num">Attempts</th><th class="num">Rows</th></tr></thead>
    <tbody>{''.join(kind_rows_html)}</tbody>
  </table>
</details>

<h2>3. Kept vs. Refused Grading Breakdown</h2>
{grades_section}

<h2>4. Halo Tokenization Audit</h2>
{audit_section}

<h2>5. Sample Conversations ({len(samples)} shown &mdash; {html.escape(sample_subtitle)})</h2>
{''.join(sample_cards)}

</body>
</html>
"""


def generate_review_pack(rows_path, out_html, windows_grades=None, splunk_grades=None, audit_path=None, seed=42):
    rows = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
    summary = build_summary(
        rows_path,
        rows,
        windows_grades=windows_grades,
        splunk_grades=splunk_grades,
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
    parser.add_argument("--windows-grades", type=Path, default=None, help="Optional Windows hunt grades.jsonl")
    parser.add_argument("--splunk-grades", type=Path, default=None, help="Optional Splunk hunt grades.jsonl")
    parser.add_argument("--audit-json", type=Path, default=None, help="Optional Halo audit.json")
    parser.add_argument("--out", type=Path, required=True, help="Output HTML path (sibling .json also written)")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic seed for sample conversation selection")
    args = parser.parse_args()
    summary, out_json = generate_review_pack(
        args.rows,
        args.out,
        windows_grades=args.windows_grades,
        splunk_grades=args.splunk_grades,
        audit_path=args.audit_json,
        seed=args.seed,
    )
    sys.stdout.write(
        f"Wrote review pack ({summary['total_rows']} rows, {summary['sample_count']} samples) to "
        f"{args.out} and {out_json}\n"
    )


if __name__ == "__main__":
    main()
