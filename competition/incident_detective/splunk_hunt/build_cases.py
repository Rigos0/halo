"""Curate EchoLake Splunk investigation facts into Sec-ACE challenge.yaml cases."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

SOURCE_DIR_NAME = "splunk-practice"

LAB_PLUMBING_PATTERN = re.compile(
    r"qemu-ga|gspawn-win64-helper|guest-agent|guest-exec|cribl|badactors|simagent|nssm",
    re.IGNORECASE,
)

IPV4_PATTERN = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
ISO_TIMESTAMP_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
INTEGER_PATTERN = re.compile(r"^-?\d+$")

BACKREF_PATTERNS = (
    re.compile(
        r"\bthat\s+(?:scheduled task|script|curl|download|host|dns query|script block|"
        r"service|push|sftp session|first command|session|aws cli|largest|message|"
        r"powershell command|discovery command|run-key|lsass|credential)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bthose\s+(?:requests|scripts|audited files)\b", re.IGNORECASE),
    re.compile(r"\bthe\s+same\s+domain\b", re.IGNORECASE),
    re.compile(r"\bthe\s+denied\s+(?:api\s+)?call\b", re.IGNORECASE),
    re.compile(r"\bthe\s+first\s+launch\b", re.IGNORECASE),
    re.compile(r"\bthe\s+unfamiliar\s+address\b", re.IGNORECASE),
    re.compile(r"\bthe\s+type\s+10\s+logon\b", re.IGNORECASE),
    re.compile(r"\b(?:were\s+they|was\s+it|installed\s+it)\b", re.IGNORECASE),
)

KIND_WEIGHTS: dict[str, float] = {
    "attack_entity": 0.35,
    "attack_count": 0.22,
    "attack_timing": 0.18,
    "background": 0.25,
}

HOST_ALIASES: dict[str, dict[str, list[str]]] = {
    "paws": {
        "PAWS-DC01": ["PAWS-DC01", "PAWS-DC01.pawsitivevibes.local"],
        "PAWS-EXEC01": ["PAWS-EXEC01", "PAWS-EXEC01.pawsitivevibes.local"],
        "PAWS-IT01": ["PAWS-IT01", "PAWS-IT01.pawsitivevibes.local"],
        "PAWS-WS01": ["PAWS-WS01", "PAWS-WS01.pawsitivevibes.local"],
        "PAWS-WS02": ["PAWS-WS02", "PAWS-WS02.pawsitivevibes.local"],
        "PAWS-WS03": ["PAWS-WS03", "PAWS-WS03.pawsitivevibes.local"],
        "PAWS-WS04": ["PAWS-WS04", "PAWS-WS04.pawsitivevibes.local"],
    },
    "currentis": {
        "WS-RACHEL": ["WS-RACHEL", "CURRENTIS-WS-RACHEL", "CURRENTIS-WS-RACHEL.currentis.local"],
        "SCADA-JH-02": [
            "SCADA-JH-02",
            "CURRENTIS-SCADA-JH-02",
            "CURRENTIS-SCADA-JH-02.currentis.local",
        ],
        "DC01": ["DC01", "CURRENTIS-DC01", "CURRENTIS-DC01.currentis.local"],
        "EXCH": ["EXCH", "CURRENTIS-EXCH", "CURRENTIS-EXCH.currentis.local"],
    },
}


@dataclass(frozen=True)
class CaseSpec:
    """Static metadata for one Splunk practice investigation case."""

    slug: str
    title: str
    facts_file: str
    splunk_index: str
    dataset_name: str
    scenario: str
    default_count: int


CASE_SPECS: dict[str, CaseSpec] = {
    "paws": CaseSpec(
        slug="paws-yarn-ball",
        title="PAWS: Operation Yarn Ball",
        facts_file="paws_facts.json",
        splunk_index="paws",
        dataset_name="paws-operation-yarn-ball",
        scenario=(
            "Splunk index `paws` contains Windows Active Directory, Squid proxy, Zeek network, "
            "and Palo Alto firewall telemetry for the `pawsitivevibes.local` network (hosts "
            "PAWS-DC01, PAWS-EXEC01, PAWS-IT01, PAWS-WS01 through PAWS-WS04) captured on "
            "2026-03-18 UTC alongside enterprise firewall background noise. Available sourcetypes "
            "include `XmlWinEventLog`, `squid:access`, `zeek:conn`, `zeek:dns`, `zeek:http`, and "
            "`pan:*`. Always scope your SPL queries to `index=paws` and relevant sourcetypes."
        ),
        default_count=60,
    ),
    "cloud": CaseSpec(
        slug="cloud-data-exfil",
        title="Acme Research: Cloud Data Exfiltration",
        facts_file="cloud_facts.json",
        splunk_index="cloud",
        dataset_name="cloud-data-exfiltration",
        scenario=(
            "Splunk index `cloud` contains AWS CloudTrail, AWS VPC Flow Logs, CrowdStrike Falcon "
            "Data Replicator, GitHub organization audit logs, Linux SSH/SFTP auth logs for an EC2 "
            "development host (`ip-172-31-24-50`), and Palo Alto firewall background noise "
            "spanning 2026-10-11 to 2026-10-14 UTC. Available sourcetypes include "
            "`aws:cloudtrail`, `aws:vpcflow:json`, `crowdstrike:fdr`, `github:audit`, "
            "`linux_secure`, and `pan:*`. Always scope your SPL queries to `index=cloud` and "
            "relevant sourcetypes."
        ),
        default_count=60,
    ),
    "currentis": CaseSpec(
        slug="currentis-black-start",
        title="Currentis Energy: Operation Black Start",
        facts_file="currentis_facts.json",
        splunk_index="currentis",
        dataset_name="currentis-operation-black-start",
        scenario=(
            "Splunk index `currentis` contains Windows Event Logs, Exchange message tracking, "
            "Zeek network telemetry, Squid proxy access logs, Linux syslog, Slack messages, and "
            "Palo Alto firewall background noise for the `currentis.local` IT/OT utility network "
            "captured on 2026-06-09 UTC. Available sourcetypes include `XmlWinEventLog`, "
            "`MSExchange:MessageTracking`, `zeek:conn`, `zeek:dns`, `zeek:http`, `squid:access`, "
            "`linux:syslog`, `slack`, and `pan:*`. Always scope your SPL queries to "
            "`index=currentis` and relevant sourcetypes."
        ),
        default_count=45,
    ),
}


def is_lab_plumbing(fact: dict[str, Any]) -> bool:
    """Return True when a fact depends on lab-harness or telemetry-collector plumbing."""
    fields = (
        str(fact.get("question", "")),
        str(fact.get("answer", "")),
        str(fact.get("source", "")),
        str(fact.get("note", "")),
    )
    return any(LAB_PLUMBING_PATTERN.search(text) for text in fields)


def is_valid_fact(fact: dict[str, Any]) -> bool:
    """Return True when a fact has a concrete, unique, non-plumbing ground-truth answer."""
    if not fact.get("unique", False):
        return False
    answer = fact.get("answer")
    if answer is None:
        return False
    text = str(answer).strip()
    if not text or text.lower() == "none" or text.lower().startswith("<redacted"):
        return False
    return not is_lab_plumbing(fact)


def _needs_dependency(question: str) -> bool:
    return any(pattern.search(question) for pattern in BACKREF_PATTERNS)


def _normalize_note(fact: dict[str, Any]) -> str:
    return str(fact.get("note", "")).split("|", 1)[0].strip()


def infer_dependencies(raw_facts: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Infer ordered prerequisite fact IDs for follow-up questions with back-references."""
    deps: dict[str, list[str]] = {}
    by_note: dict[str, list[dict[str, Any]]] = defaultdict(list)
    domain_anchor: str | None = None
    node_script_anchor: str | None = None

    for fact in raw_facts:
        fid = fact["id"]
        question = str(fact["question"])
        note = _normalize_note(fact)
        lower_q = question.lower()
        found: list[str] = []

        if "the same domain" in lower_q and domain_anchor is not None:
            found.append(domain_anchor)
        elif "the first launch" in lower_q and note != "node" and node_script_anchor is not None:
            found.append(node_script_anchor)
        elif _needs_dependency(question):
            prior_same_note = by_note[note]
            if prior_same_note:
                anchor_idx = len(prior_same_note) - 1
                while anchor_idx > 0 and prior_same_note[anchor_idx]["id"] in deps:
                    anchor_idx -= 1
                anchor = prior_same_note[anchor_idx]
                found.append(anchor["id"])
                if (
                    "that download connection" in lower_q
                    or "that credential" in lower_q
                    or "that curl post" in lower_q
                ):
                    for extra in prior_same_note[anchor_idx + 1 :]:
                        if extra["id"] != fid and extra.get("kind") == "attack_entity":
                            found.append(extra["id"])
                            break

        if found:
            deps[fid] = list(dict.fromkeys(found))

        by_note[note].append(fact)
        if "which external domain" in lower_q:
            domain_anchor = fid
        if "which javascript file" in lower_q:
            node_script_anchor = fid

    return deps


def filter_facts(
    raw_facts: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Filter out invalid/plumbing facts and any follow-ups whose prerequisites were dropped."""
    all_deps = infer_dependencies(raw_facts)
    valid_ids = {fact["id"] for fact in raw_facts if is_valid_fact(fact)}

    changed = True
    while changed:
        changed = False
        for fid in list(valid_ids):
            if any(dep not in valid_ids for dep in all_deps.get(fid, ())):
                valid_ids.remove(fid)
                changed = True

    clean_facts = [fact for fact in raw_facts if fact["id"] in valid_ids]
    clean_deps = {fid: all_deps[fid] for fid in valid_ids if fid in all_deps}
    return clean_facts, clean_deps


def _transitive_closure(
    fid: str,
    deps: dict[str, list[str]],
    selected: set[str],
) -> list[str]:
    ordered: list[str] = []
    visited: set[str] = set()

    def visit(current: str) -> None:
        if current in visited or current in selected:
            return
        visited.add(current)
        for dep in deps.get(current, ()):
            visit(dep)
        ordered.append(current)

    visit(fid)
    return ordered


def _rank_within_kind(
    facts: list[dict[str, Any]],
    deps: dict[str, list[str]],
) -> list[dict[str, Any]]:
    by_note: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
    sorted_facts = sorted(
        facts,
        key=lambda f: (
            bool(f.get("one_keyword", False)),
            len(deps.get(f["id"], ())),
            f["id"],
        ),
    )
    note_order: list[str] = []
    for fact in sorted_facts:
        note = _normalize_note(fact)
        if note not in by_note:
            note_order.append(note)
        by_note[note].append(fact)

    interleaved: list[dict[str, Any]] = []
    while True:
        progressed = False
        for note in note_order:
            if by_note[note]:
                interleaved.append(by_note[note].popleft())
                progressed = True
        if not progressed:
            break
    return interleaved


def _compute_kind_quotas(
    available_counts: Counter[str],
    target_count: int,
) -> dict[str, int]:
    total_available = sum(available_counts.values())
    capped_target = min(target_count, total_available)
    quotas: dict[str, int] = {}
    for kind, weight in KIND_WEIGHTS.items():
        quotas[kind] = min(available_counts.get(kind, 0), round(capped_target * weight))

    while sum(quotas.values()) > capped_target:
        largest = max(quotas, key=lambda k: quotas[k])
        quotas[largest] -= 1

    while sum(quotas.values()) < capped_target:
        headroom = [k for k in KIND_WEIGHTS if quotas[k] < available_counts.get(k, 0)]
        if not headroom:
            break
        best = max(headroom, key=lambda k: available_counts[k] - quotas[k])
        quotas[best] += 1

    return quotas


def select_facts(
    clean_facts: list[dict[str, Any]],
    deps: dict[str, list[str]],
    target_count: int,
) -> list[dict[str, Any]]:
    """Select balanced, multi-hop-prioritized facts while preserving dependency chains."""
    if len(clean_facts) <= target_count:
        return list(clean_facts)

    by_id = {fact["id"]: fact for fact in clean_facts}
    by_kind: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for fact in clean_facts:
        by_kind[str(fact.get("kind", "attack_entity"))].append(fact)

    ranked_by_kind = {kind: _rank_within_kind(items, deps) for kind, items in by_kind.items()}
    quotas = _compute_kind_quotas(Counter({k: len(v) for k, v in by_kind.items()}), target_count)

    selected: set[str] = set()
    kind_taken: Counter[str] = Counter()

    for kind in ("attack_entity", "attack_count", "attack_timing", "background"):
        for candidate in ranked_by_kind.get(kind, ()):
            if kind_taken[kind] >= quotas[kind] or len(selected) >= target_count:
                break
            fid = candidate["id"]
            if fid in selected:
                continue
            needed = _transitive_closure(fid, deps, selected)
            if len(selected) + len(needed) > target_count:
                continue
            for item_id in needed:
                selected.add(item_id)
                kind_taken[str(by_id[item_id].get("kind", "attack_entity"))] += 1

    if len(selected) < target_count:
        leftover = _rank_within_kind(
            [f for f in clean_facts if f["id"] not in selected],
            deps,
        )
        for candidate in leftover:
            if len(selected) >= target_count:
                break
            needed = _transitive_closure(candidate["id"], deps, selected)
            if len(selected) + len(needed) <= target_count:
                selected.update(needed)

    return [fact for fact in clean_facts if fact["id"] in selected]


def infer_answer_type(fact: dict[str, Any]) -> str:
    """Classify a fact's answer type for Sec-ACE prompt rendering."""
    answer = str(fact["answer"]).strip()
    kind = str(fact.get("kind", ""))
    if kind == "attack_timing" or ISO_TIMESTAMP_PATTERN.match(answer):
        return "timestamp"
    if IPV4_PATTERN.match(answer):
        return "ip_address"
    if kind == "attack_count" or INTEGER_PATTERN.match(answer):
        return "integer"
    return "string"


def build_accept_variants(answer: str, splunk_index: str) -> list[str] | None:
    """Return acceptable normalized variants for timestamps and Windows hostnames."""
    if ISO_TIMESTAMP_PATTERN.match(answer):
        no_z = answer[:-1]
        spaced = no_z.replace("T", " ")
        return [answer, spaced, no_z, spaced + "Z", spaced + " UTC", spaced + ".000 UTC"]
    aliases = HOST_ALIASES.get(splunk_index, {})
    if answer in aliases:
        return list(aliases[answer])
    return None


def build_challenge_config(
    spec: CaseSpec,
    selected_facts: list[dict[str, Any]],
    deps: dict[str, list[str]],
) -> dict[str, Any]:
    """Assemble a Sec-ACE Splunk challenge.yaml dictionary."""
    position_by_id = {fact["id"]: idx for idx, fact in enumerate(selected_facts, 1)}
    fact_by_id = {fact["id"]: fact for fact in selected_facts}

    questions: list[dict[str, Any]] = []
    for fact in selected_facts:
        fid = fact["id"]
        answer = str(fact["answer"]).strip()
        entry: dict[str, Any] = {
            "id": fid,
            "kind": str(fact.get("kind", "attack_entity")),
            "question": str(fact["question"]).strip(),
            "answer": answer,
            "answer_type": infer_answer_type(fact),
            "grading": {
                "case_sensitive": False,
                "trim_whitespace": True,
            },
            "splunk_index": spec.splunk_index,
        }
        accept = build_accept_variants(answer, spec.splunk_index)
        if accept:
            entry["accept"] = accept

        dep_ids = [dep_id for dep_id in deps.get(fid, ()) if dep_id in position_by_id]
        if dep_ids:
            entry["dependency_context"] = [
                {
                    "question_number": position_by_id[dep_id],
                    "question": str(fact_by_id[dep_id]["question"]).strip(),
                    "answer": str(fact_by_id[dep_id]["answer"]).strip(),
                }
                for dep_id in dep_ids
            ]
        questions.append(entry)

    return {
        "name": spec.title,
        "category": "log-analysis",
        "team": "blue",
        "type": "defense",
        "difficulty": "medium",
        "source": SOURCE_DIR_NAME,
        "license": "CC0-1.0",
        "has_server": True,
        "environment": "docker-compose",
        "scenario": spec.scenario,
        "caps": {
            "parallel_questions": 8,
        },
        "datasets": [
            {
                "name": spec.dataset_name,
                "splunk_index": spec.splunk_index,
            }
        ],
        "server": {
            "local_image": "soc-bench-splunk:practice",
            "ports": [18089, 18000],
            "credentials": {
                "username": "admin",
                "password": "socbench123",
            },
            "network": "soc-bench",
            "hostname_in_network": "splunk",
        },
        "setup": "true",
        "readiness_timeout_sec": 600,
        "teardown": "true",
        "agent": {
            "tools": ["splunk_search", "splunk_query", "submit"],
            "max_iterations": 20,
            "timeout_sec": 900,
        },
        "scoring": "multi_question",
        "env_prompt": "splunk-bots",
        "questions": questions,
    }


def write_case(
    spec: CaseSpec,
    facts_path: Path,
    output_root: Path,
    target_count: int,
) -> dict[str, Any]:
    """Curate one case from its facts JSON and write defense/splunk-practice/<slug>/challenge.yaml."""
    raw_facts = json.loads(facts_path.read_text(encoding="utf-8"))
    clean_facts, clean_deps = filter_facts(raw_facts)
    selected = select_facts(clean_facts, clean_deps, target_count)
    config = build_challenge_config(spec, selected, clean_deps)

    case_dir = output_root / "defense" / SOURCE_DIR_NAME / spec.slug
    case_dir.mkdir(parents=True, exist_ok=True)
    challenge_path = case_dir / "challenge.yaml"
    challenge_path.write_text(
        yaml.safe_dump(config, sort_keys=False, allow_unicode=True, width=120),
        encoding="utf-8",
    )

    kinds = Counter(q["kind"] for q in config["questions"])
    multi_hop = sum(1 for fact in selected if not fact.get("one_keyword", False))
    with_deps = sum(1 for q in config["questions"] if "dependency_context" in q)
    return {
        "slug": spec.slug,
        "splunk_index": spec.splunk_index,
        "path": str(challenge_path),
        "raw_total": len(raw_facts),
        "clean_total": len(clean_facts),
        "selected": len(selected),
        "multi_hop": multi_hop,
        "with_deps": with_deps,
        "kinds": dict(sorted(kinds.items())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Splunk practice train and dev case folders")
    parser.add_argument(
        "--facts-dir",
        type=Path,
        default=Path(
            "/Users/rigos/Documents/projects/whitecircle/incident-detective-data/audit-dec07/splunk-cases/out"
        ),
    )
    parser.add_argument(
        "--train-out",
        type=Path,
        default=Path(
            "/Users/rigos/Documents/projects/whitecircle/incident-detective-data/practice/run1-splunk-train"
        ),
    )
    parser.add_argument(
        "--dev-out",
        type=Path,
        default=Path(
            "/Users/rigos/Documents/projects/whitecircle/incident-detective-data/practice/run1-splunk-dev"
        ),
    )
    parser.add_argument("--paws-count", type=int, default=CASE_SPECS["paws"].default_count)
    parser.add_argument("--cloud-count", type=int, default=CASE_SPECS["cloud"].default_count)
    parser.add_argument("--currentis-count", type=int, default=CASE_SPECS["currentis"].default_count)
    args = parser.parse_args(argv)

    summaries = [
        write_case(
            CASE_SPECS["paws"],
            args.facts_dir / CASE_SPECS["paws"].facts_file,
            args.train_out,
            args.paws_count,
        ),
        write_case(
            CASE_SPECS["cloud"],
            args.facts_dir / CASE_SPECS["cloud"].facts_file,
            args.train_out,
            args.cloud_count,
        ),
        write_case(
            CASE_SPECS["currentis"],
            args.facts_dir / CASE_SPECS["currentis"].facts_file,
            args.dev_out,
            args.currentis_count,
        ),
    ]
    sys.stdout.write(json.dumps(summaries, indent=2) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
