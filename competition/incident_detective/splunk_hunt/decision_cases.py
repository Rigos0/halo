"""Compute case answers independently of Splunk, then write disjoint practice inputs."""

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

import yaml

if __package__:
    from . import build_cases, decision_index
else:
    import build_cases
    import decision_index

SCENARIOS = {
    "northstar": ("northstar-stolen-credentials", 371),
    "alderbrook": ("alderbrook-insider-exfiltration", 617),
    "cedar": ("cedar-vale-invoice-phishing", 823),
    "juniper": ("juniper-vale-macos-dns", 941),
    "lantern": ("lantern-works-web-compromise", 2917),
}
NETWORK = {"conn", "dns", "ssl", "files", "smb_mapping", "smb_files", "smtp", "http", "x509"}
ENDPOINT = {"src_ip", "dst_ip", "dst_port", "src_port", "outcome", "direction", "protocol", "logon_type"}
COLUMNS = (
    "ts",
    "uid",
    "id.orig_h",
    "id.resp_h",
    "id.resp_p",
    "server_name",
    "query",
    "rcode_name",
    "name",
    "orig_bytes",
    "resp_bytes",
    "established",
    "service",
    "hostname",
    "object",
    "action",
    "principal",
    "src_ip",
    "dst_ip",
    "direction",
    "outcome",
    "sensor",
    "host_header",
    "status_code",
    "method",
    "subject",
    "uri",
    "qtype_name",
    "duration",
)
KINDS = {"count": "attack_count", "time": "attack_timing", "entity": "attack_entity"}
CASEBOOK = Path(__file__).with_name("decisions")


def project(kind, row):
    if kind == "http" and "host" in row:
        row["host_header"] = row.pop("host")
    if kind != "ecar":
        return row
    if row["object"] not in ("USER_SESSION", "FLOW"):
        return None
    event = {k: row[k] for k in ("hostname", "object", "action", "principal") if k in row}
    event["ts"] = row["timestamp_ms"] / 1000
    event.update({k: v for k, v in row["properties"].items() if k in ENDPOINT})
    return event


def load_events(bundle, org, target, db):
    scenario, seed = SCENARIOS[org]
    manifest = json.loads((bundle / "GENERATION_MANIFEST.json").read_text())
    if (
        manifest["scenario"],
        manifest["generation_seed"],
        manifest["evidenceforge_version"],
        manifest["output_target"],
    ) != (scenario, seed, "3.0.0", "splunk"):
        raise ValueError(f"Unexpected source for {org}")
    names = ", ".join(f'"{key}"' for key in COLUMNS)
    db.execute(f"CREATE TABLE events (kind TEXT, {names})")
    insert = f"INSERT INTO events VALUES ({','.join('?' for _ in range(len(COLUMNS) + 1))})"
    target.mkdir(parents=True)
    events = defaultdict(list)
    for path in sorted((bundle / "data").rglob("*.json")):
        kind = path.stem
        if kind not in NETWORK and kind != "ecar":
            continue
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != manifest["files"][str(path.relative_to(bundle))]:
            raise ValueError(f"Source digest mismatch for {path.name}")
        for line in content.splitlines():
            event = project(kind, json.loads(line))
            if event is None:
                continue
            event["sensor"] = path.parent.name
            if type(event.get("ts")) not in (int, float):
                raise ValueError(f"Missing event time in {path}")
            db.execute(insert, (kind, *(event.get(k) for k in COLUMNS)))
            events[kind].append((event["ts"], json.dumps(event, separators=(",", ":"), allow_nan=False)))
    if not {"conn", "dns", "ssl"} <= events.keys():
        raise ValueError(f"Missing event families for {org}")
    for kind, entries in events.items():
        with (target / f"{kind}.jsonl").open("x") as out:
            for _, line in sorted(entries, key=lambda pair: pair[0]):
                out.write(line + "\n")
    return {kind: len(entries) for kind, entries in events.items()}


def compute_answer(db, statement, params, kind):
    result = db.execute(statement, params).fetchmany(2)
    if len(result) != 1 or len(result[0]) != 1 or result[0][0] is None:
        raise ValueError(f"Expected a single, unambiguous answer for {params}")
    value = result[0][0]
    if kind == "time":
        return datetime.fromtimestamp(int(value), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if kind == "count" and (type(value) is not int or value < 1):
        raise ValueError(f"Invalid event count for {params}")
    return str(value)


def make_task(db, org, item, rule):
    name = item["id"]
    kind = rule["kind"]
    args = item.get("args", {})
    if any(not re.fullmatch(r"[a-zA-Z0-9._@-]+", str(s)) for s in args.values()):
        raise ValueError(f"Invalid anchor for {name}")
    text = item["text"].format(**args)
    if any(str(arg) not in text for arg in args.values()):
        raise ValueError(f"Missing anchor in {name}")
    answer = compute_answer(db, rule["sql"], args, kind)
    if re.search(rf"(?<!\w){re.escape(answer)}(?!\w)", text, re.IGNORECASE):
        raise ValueError(f"Answer in prompt for {name}")
    query = rule["spl"].format(index=org, **args).strip()
    if kind == "time":
        query += ' | eval answer=strftime(floor(answer),"%Y-%m-%dT%H:%M:%SZ")'
    key = f"{org}-{name}"
    fact = {"id": key, "question": text, "answer": answer, "kind": KINDS[kind]}
    reference = {"id": key, "query": query + " | table answer", "answer": answer, "index": org}
    return fact, reference


def build_split(root, destination, split, reserve_book=None):
    if (split == "reserve") != (reserve_book is not None):
        raise ValueError("Provide the independent casebook only for the reserve split")
    folder = reserve_book or CASEBOOK
    book = yaml.safe_load((folder / f"{split}.yaml").read_text())
    rules = yaml.safe_load((folder / f"{split}_rules.yaml").read_text())
    if set(book) != decision_index.INDEXES[split]:
        raise ValueError("Unexpected split membership")
    if split == "reserve":
        prior = set().union(
            *(yaml.safe_load((CASEBOOK / f"{s}_rules.yaml").read_text()) for s in ("train", "transfer"))
        )
        if prior.intersection(rules):
            raise ValueError("Reserve rule names overlap earlier casebooks")
    destination.mkdir(parents=True)
    references, inventory, results = [], {}, {}
    for org, questions in book.items():
        db = sqlite3.connect(":memory:")
        try:
            counts = load_events(root / org, org, destination / "source" / org, db)
            times = db.execute("SELECT MIN(ts), MAX(ts) FROM events").fetchone()
            sources = ["endpoint:ecar" if k == "ecar" else f"zeek:{k}" for k in sorted(counts)]
            first, last = (datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d") for t in times)
            scenario = (
                f"The {org.title()} incident desk collected telemetry from {first} to {last} UTC in "
                f"Splunk index {org!r}. Available sourcetypes are {', '.join(sources)}. "
                f"Scope searches to index={org}. Times are in UTC. Each sensor records its own observations."
                + (" HTTP Host is recorded as host_header." if "http" in counts else "")
            )
            spec = build_cases.CaseSpec(org, org.title(), "", org, SCENARIOS[org][0], scenario, len(questions))
            facts = []
            for item in questions:
                fact, reference = make_task(db, org, item, rules[item["rule"]])
                if fact["id"] in results:
                    raise ValueError(f"Repeated task ID {fact['id']}")
                facts.append(fact)
                references.append(reference)
                results[fact["id"]] = {
                    "author": item["author"],
                    "rule": item["rule"],
                    "kind": fact["kind"],
                    "answer_sha256": hashlib.sha256(fact["answer"].encode()).hexdigest(),
                }
            config = build_cases.build_challenge_config(spec, facts, {})
            config["license"] = "MIT"
            out = destination / f"decision-{split}" / "defense" / build_cases.SOURCE_DIR_NAME / org
            out.mkdir(parents=True)
            (out / "challenge.yaml").write_text(yaml.safe_dump(config, sort_keys=False, width=120))
            inventory[org] = {"events": counts, "questions": len(facts), "dates": [first, last]}
        finally:
            db.close()
    report = {"split": split, "organizations": inventory, "tasks": results}
    (destination / "answers.json").write_text(json.dumps(references, indent=2) + "\n")
    (destination / "audit.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("split", choices=decision_index.INDEXES)
    parser.add_argument("--reserve-book", type=Path)
    args = parser.parse_args()
    summary = build_split(**vars(args))
    sys.stdout.write(json.dumps(summary["organizations"], indent=2) + "\n")
