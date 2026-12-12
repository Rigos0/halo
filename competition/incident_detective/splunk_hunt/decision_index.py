"""Build and verify a single split of the defensive practice index in a disposable CPU VM."""

import argparse
import hashlib
import importlib
import json
import math
import os
import re
import sys
import tarfile
import tempfile
import time
from collections import defaultdict
from pathlib import Path

if __package__:
    from . import ingest, splunk_tool
else:
    import ingest
    import splunk_tool

try:
    import modal
except ModuleNotFoundError as error:
    if error.name != "modal":
        raise
    modal = None
else:
    if __package__:
        from . import modal_splunk
    else:
        import modal_splunk

INDEXES = {"train": {"alderbrook", "cedar", "northstar"}, "transfer": {"juniper"}, "reserve": {"lantern"}}
ARCHIVE = "splunk-indexes.tar.zst"
READ_ONLY_STAGES = frozenset(
    [
        "stats",
        "eventstats",
        "streamstats",
        "sort",
        "where",
        "dedup",
        "head",
        "tail",
        "rename",
        "table",
        "eval",
        "fields",
        "rex",
        "search",
        "append",
        "join",
        "bin",
        "mvexpand",
        "fillnull",
        "regex",
        "spath",
    ]
)


def require_fresh_scope(scope, entries):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,80}", scope) or scope == "splunk-indexes":
        raise ValueError(f"Invalid volume scope {scope!r}")
    if any(entry.path.strip("/").split("/")[0] == scope for entry in entries):
        raise FileExistsError(f"Volume scope {scope} already exists")


def source_files(source, split):
    if source.is_symlink():
        raise ValueError(f"Expected a source directory for {split}")
    files = {}
    for folder in sorted(source.iterdir()):
        if folder.is_symlink() or not folder.is_dir() or folder.name not in INDEXES[split]:
            raise ValueError(f"Unexpected {split} index {folder.name}")
        paths = sorted(folder.iterdir())
        if not paths:
            raise ValueError(f"No sources in {folder.name}")
        for path in paths:
            if path.is_symlink() or not path.is_file() or not re.fullmatch(r"[a-z][a-z0-9_]*\.jsonl", path.name):
                raise ValueError(f"Unexpected input {path.name}")
            kind = "endpoint:ecar" if path.stem == "ecar" else f"zeek:{path.stem}"
            files[folder.name, kind] = path
    if not files:
        raise ValueError("No sources to index")
    return files


def fingerprint(digests):
    return {"count": len(digests), "sha256": hashlib.sha256("".join(sorted(digests)).encode()).hexdigest()}


def source_fingerprint(path):
    digests = []
    previous = 0
    with path.open("rb") as stream:
        for i, line in enumerate(stream, 1):
            event = json.loads(line)
            epoch = event.get("ts") if isinstance(event, dict) else None
            if type(epoch) not in (int, float) or not math.isfinite(epoch) or epoch <= 0:
                raise ValueError(f"Invalid epoch ts in {path.name} at row {i}")
            if epoch < previous:
                raise ValueError(f"Unsorted timestamps in {path.name} at row {i}")
            previous = epoch
            digests.append(hashlib.sha256(line.rstrip(b"\r\n")).hexdigest())
    if not digests:
        raise ValueError(f"Empty source {path.name}")
    return fingerprint(digests)


def read_references(path, indexes):
    checks = json.loads(path.read_text())
    if not isinstance(checks, list) or not checks:
        raise ValueError("Expected a nonempty array of reference checks")
    seen = set()
    for check in checks:
        index, key, query = check["index"], check["id"], check["query"]
        if index not in indexes or not key or (index, key) in seen:
            raise ValueError(f"Unexpected index or duplicate reference {index}/{key}")
        seen.add((index, key))
        selector = rf"index={index}(?=[\s|)\]]|$)"
        if not re.match(selector, query) or re.search(r"(?i)\bindex\b", re.sub(selector, "", query)):
            raise ValueError(f"Reference {key} must search only {index}")
        if "`" in query or any(
            not stage.strip() or stage.split()[0].lower() not in READ_ONLY_STAGES for stage in query.split("|")[1:]
        ):
            raise ValueError(f"Unsupported search stage in reference {key}")
        unquoted = re.sub(r'"(?:[^"\\]|\\.)*"', "", query)
        if re.search(rf"\[(?!\s*search\s+{selector})", unquoted):
            raise ValueError(f"Subqueries in reference {key} must search only {index}")
        if not str(check["answer"]).strip() or check["answer"] is None:
            raise ValueError(f"Missing answer for {key}")
    return checks


def challenges(cases, split, checks):
    if cases.name != f"decision-{split}":
        raise ValueError("Practice split does not match the cases")
    read_yaml = importlib.import_module("yaml").safe_load
    expected = {(c["index"], c["id"]): str(c["answer"]) for c in checks}
    files = sorted((cases / "defense/splunk-practice").glob("*/challenge.yaml"))
    if {p.parent.name for p in files} != INDEXES[split]:
        raise ValueError("Expected the complete practice split")
    for path in files:
        site = path.parent.name
        cfg = read_yaml(path.read_text())
        if cfg["datasets"][0]["splunk_index"] != site:
            raise ValueError("Practice dataset differs from its index")
        for task in cfg["questions"]:
            if task["splunk_index"] != site or expected.pop((site, task["id"]), None) != str(task["answer"]):
                raise ValueError(f"Unverified or duplicate task in {site}")
    if expected:
        raise ValueError("Unused reference checks")
    return files


def bundle_sources(root, files, checks):
    indexes = sorted({index for index, _ in files})
    kinds = sorted({kind for _, kind in files})
    app = root / "app" / ingest.APP_NAME
    ingest.write_app_configs(app, indexes=tuple(indexes))
    props = "\n\n".join(ingest.render_epoch_json_stanza(kind) for kind in kinds)
    (app / "local/props.conf").write_text(props + "\n")
    (app / "local/inputs.conf").write_text(ingest.render_batch_inputs_conf("/staging", list(files)))
    expected = {index: {} for index in indexes}
    with tarfile.open(root / "sources.tar.gz", "w:gz", compresslevel=2) as bundle:
        bundle.add(app, arcname=f"app/{ingest.APP_NAME}")
        for (index, kind), path in files.items():
            expected[index][kind] = source_fingerprint(path)
            bundle.add(path, arcname=f"staging/{index}/{ingest.sanitize_sourcetype_dir(kind)}/{path.name}")
        request = {"expected": expected, "queries": [check["query"] for check in checks]}
        (root / "verification.json").write_text(json.dumps(request))
        bundle.add(root / "verification.json", arcname="verification.json")
    return expected


def search(query):
    response = splunk_tool.urllib_post(
        "https://127.0.0.1:8089/services/search/jobs/export",
        (splunk_tool.DEFAULT_USER, splunk_tool.DEFAULT_PASS),
        {"search": query, "output_mode": "json", "earliest_time": "0", "latest_time": "now", "max_count": "0"},
        False,
        180,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Splunk export failed with status {response.status_code}")
    for line in response.text.splitlines():
        if line.strip():
            part = json.loads(line)
            if any(message["type"] in ("ERROR", "FATAL") for message in part.get("messages", [])):
                raise RuntimeError("Splunk reported an export error")
            if "result" in part and not part.get("preview"):
                yield part["result"]


def wait_for_counts(expected):
    wanted = {(idx, kind): data["count"] for idx, kinds in expected.items() for kind, data in kinds.items()}
    deadline = time.monotonic() + 600
    while True:
        live = {
            (row["index"], row["sourcetype"]): int(row["count"])
            for row in search("| tstats count where index=* by index sourcetype")
        }
        if any(count > wanted.get(pair, 0) for pair, count in live.items()):
            raise ValueError(f"Unexpected indexed sources or excess events {live}")
        if live == wanted and not any(p.is_file() for p in Path("/tmp/staging").rglob("*")):
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Expected {wanted}, observed {live}")
        time.sleep(5)


def verify_events(expected, rows):
    digests = defaultdict(list)
    for row in rows:
        index, kind = row["index"], row["sourcetype"]
        if kind not in expected.get(index, {}):
            raise ValueError(f"Unexpected indexed source {index}/{kind}")
        if row.get("values_ts") != "1" or not 0 <= float(row.get("error_s", "inf")) <= 0.000002:
            raise ValueError(f"Incorrect time or repeated ts in {index}/{kind}")
        digests[index, kind].append(row["digest"])
    for index, sources in expected.items():
        for kind, wanted in sources.items():
            if fingerprint(digests[index, kind]) != wanted:
                raise ValueError(f"Raw event multiset differs in {index}/{kind}")


def stage_earliest_sources(root=Path("/tmp")):
    expected = json.loads((root / "verification.json").read_text())["expected"]
    initial = {}
    for index, sources in expected.items():
        files = {}
        for kind in sources:
            (path,) = (root / "staging" / index / ingest.sanitize_sourcetype_dir(kind)).glob("*.jsonl")
            with path.open("rb") as stream:
                files[kind] = json.loads(next(stream))["ts"], path
        earliest = min(files, key=lambda kind: (files[kind][0], kind))
        initial[index] = {earliest: sources[earliest]}
        for kind, (_, path) in files.items():
            if kind == earliest:
                continue
            held = root / "pending" / path.relative_to(root / "staging")
            held.parent.mkdir(parents=True, exist_ok=True)
            path.rename(held)
    (root / "initial.json").write_text(json.dumps(initial))


def release_sources(root):
    pending = root / "pending"
    if pending.exists():
        wait_for_counts(json.loads((root / "initial.json").read_text()))
        for path in pending.glob("*/*/*.jsonl"):
            target = root / "staging" / path.relative_to(pending)
            owner = target.parent.stat()
            os.chown(path, owner.st_uid, owner.st_gid)
            path.rename(target)


def verify_in_vm():
    root = Path("/tmp")
    release_sources(root)
    request = json.loads((root / "verification.json").read_text())
    expected = request["expected"]
    wait_for_counts(expected)
    clock = '| makeresults | eval utc=strftime(1704067200,"%Y-%m-%dT%H:%M:%SZ") | table utc'
    if [row.get("utc") for row in search(clock)] != ["2024-01-01T00:00:00Z"]:
        raise ValueError("Expected UTC Splunk clock")
    rows = search(
        "search index=* | eval digest=sha256(_raw), values_ts=mvcount(ts), error_s=abs(_time-tonumber(ts)) "
        "| fields index sourcetype digest values_ts error_s | fields - _*"
    )
    verify_events(expected, rows)
    answers = []
    for query in request["queries"]:
        results = list(search(f"search {query}"))
        answers.append(results[0].get("answer") if len(results) == 1 else None)
    Path("/tmp/answers.json").write_text(json.dumps(answers))


def check_answers(checks, answers):
    failed = [
        f"{check['index']}/{check['id']}"
        for check, actual in zip(checks, answers, strict=True)
        if str(check["answer"]) != actual
    ]
    if failed:
        raise ValueError(f"Reference answer mismatch for {', '.join(failed)}")


def pack_script(indexes):
    moves = "\n".join(f"mv /tmp/splunk-var/lib/splunk/{index} /tmp/pack/var/lib/splunk/" for index in indexes)
    return f"""set -euo pipefail
docker exec --user splunk splunk-indexer /opt/splunk/bin/splunk stop
docker rm -f splunk-indexer
mkdir -p /tmp/pack/etc/apps /tmp/pack/etc/system/local /tmp/pack/var/lib/splunk
cp -a /tmp/app/{ingest.APP_NAME} /tmp/pack/etc/apps/
cp /tmp/archive-server.conf /tmp/pack/etc/system/local/server.conf
{moves}
tar --numeric-owner --exclude=inputs.conf -C /tmp/pack -cf - etc var | zstd -T2 -3 -o /tmp/{ARCHIVE}
sha256sum /tmp/{ARCHIVE}
"""


def index_sources(root, expected, checks):
    app = modal.App.lookup(
        modal_splunk.APP_NAME_MODAL, environment_name=modal_splunk.ENVIRONMENT_NAME, create_if_missing=True
    )
    run = modal_splunk.exec_checked
    box = modal.Sandbox.create(
        "dockerd",
        app=app,
        runtime="vm",
        image=modal_splunk.build_host_image(files=("decision_index.py", "ingest.py", "splunk_tool.py")),
        cpu=8,
        memory=16384,
        timeout=2400,
        readiness_probe=modal.Probe.with_exec("docker", "info", interval_ms=1000),
    )
    try:
        box.wait_until_ready(timeout=240)
        run(box, "docker", "pull", modal_splunk.SPLUNK_IMAGE, timeout=600, stream=True)
        box.filesystem.copy_from_local(root / "sources.tar.gz", "/tmp/sources.tar.gz")
        run(box, "tar", "-C", "/tmp", "-xzf", "/tmp/sources.tar.gz")
        run(
            box,
            "bash",
            "-ec",
            "cd /opt/splunk_hunt && python3 -c 'import decision_index; decision_index.stage_earliest_sources()'",
        )
        modal_splunk.start_indexer(box, utc=True, pipelines=1)
        run(
            box,
            "bash",
            "-ec",
            "cd /opt/splunk_hunt && python3 -c 'import decision_index; decision_index.verify_in_vm()'",
        )
        check_answers(checks, json.loads(box.filesystem.read_bytes("/tmp/answers.json")))
        digest = run(box, "bash", "-ec", pack_script(expected)).splitlines()[-1].split()[0]
        archive = root / ARCHIVE
        box.filesystem.copy_to_local(f"/tmp/{ARCHIVE}", archive)
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("Archive digest changed in transit")
        return digest
    finally:
        box.terminate(wait=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--split", choices=INDEXES, required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--references", type=Path, required=True)
    parser.add_argument("--cases", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    files = source_files(args.source, args.split)
    checks = read_references(args.references, {index for index, _ in files})
    tasks = challenges(args.cases, args.split, checks) if args.cases else []
    publish(args.scope, args.split, args.report, files, checks, tasks)


def publish(scope, split, report, files, checks, tasks):
    require_fresh_scope(scope, [])
    if report.exists():
        raise FileExistsError(report)
    if modal is None:
        raise RuntimeError("Install the project's Modal CLI to build this snapshot")
    modal_splunk.ensure_modal_context()
    volume = modal.Volume.from_name(
        modal_splunk.PRACTICE_VOLUME_NAME, environment_name=modal_splunk.ENVIRONMENT_NAME, version=2
    )
    require_fresh_scope(scope, volume.listdir("/"))
    with tempfile.TemporaryDirectory() as folder, modal.enable_output():
        root = Path(folder)
        expected = bundle_sources(root, files, checks)
        digest = index_sources(root, expected, checks)
        prefix = f"/{scope}/splunk-indexes"
        manifest = {
            "split": split,
            "scope": scope,
            "archive_path": f"{prefix}/{ARCHIVE}",
            "archive_bytes": (root / ARCHIVE).stat().st_size,
            "archive_sha256": digest,
            "image": modal_splunk.SPLUNK_IMAGE,
            "verified_counts": expected,
            "reference_checks": len(checks),
        }
        local = root / "manifest.json"
        local.write_text(json.dumps(manifest, indent=2) + "\n")
        require_fresh_scope(scope, volume.listdir("/"))
        with volume.batch_upload(force=False) as upload:
            upload.put_file(root / ARCHIVE, manifest["archive_path"])
            upload.put_file(local, f"{prefix}/manifest.json")
            for path in tasks:
                upload.put_file(path, f"/{scope}/decision-{split}/defense/splunk-practice/{path.parent.name}/challenge.yaml")
        report.parent.mkdir(parents=True, exist_ok=True)
        with report.open("x") as stream:
            json.dump(manifest, stream, indent=2)
            stream.write("\n")
        sys.stdout.write(f"Verified {len(checks)} references, indexed {len(files)} sources under {prefix}\n")


if __name__ == "__main__":
    main()
