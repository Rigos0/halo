import hashlib
import json
import sys
import tarfile
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from . import decision_index as di
from . import ingest


def records(root, index="cedar", kind="conn"):
    source = root / index / f"{kind}.jsonl"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text('{"ts":1704067200.232051,"uid":"a"}\n{"ts":1704067201,"uid":"b"}\n')
    return source


def test_bundle_only_includes_declared_indexes_and_query_text(tmp_path):
    source = tmp_path / "source"
    records(source, "northstar", "ecar")
    records(source, "alderbrook", "x509")
    records(source, "cedar", "smb_files")
    files = di.source_files(source, "train")
    checks = [{"query": "index=northstar | stats count as answer", "answer": "secret-label"}]
    expected = di.bundle_sources(tmp_path, files, checks)
    assert expected["northstar"]["endpoint:ecar"]["count"] == 2
    assert set(files) == {("northstar", "endpoint:ecar"), ("alderbrook", "zeek:x509"), ("cedar", "zeek:smb_files")}
    with tarfile.open(tmp_path / "sources.tar.gz") as bundle:
        local = f"app/{ingest.APP_NAME}/local"
        indexes = bundle.extractfile(f"{local}/indexes.conf").read().decode()
        props = bundle.extractfile(f"{local}/props.conf").read().decode()
        inputs = bundle.extractfile(f"{local}/inputs.conf").read().decode()
        assert "juniper" not in indexes and "currentis" not in indexes
        assert "[northstar]" in indexes
        assert "TIMESTAMP_FIELDS = ts" in props and props.count("KV_MODE = none") == 3
        assert "sourcetype = endpoint:ecar" in inputs and "staging/northstar/endpoint__ecar" in inputs
        assert "staging/northstar/endpoint__ecar/ecar.jsonl" in bundle.getnames()
        request = json.load(bundle.extractfile("verification.json"))
        assert request == {"expected": expected, "queries": [checks[0]["query"]]}


def test_train_transfer_and_foreign_indexes_stay_separate(tmp_path):
    records(tmp_path, "juniper")
    assert set(di.source_files(tmp_path, "transfer")) == {("juniper", "zeek:conn")}
    with pytest.raises(ValueError, match="Unexpected train index"):
        di.source_files(tmp_path, "train")
    records(tmp_path)
    with pytest.raises(ValueError, match="Unexpected transfer index"):
        di.source_files(tmp_path, "transfer")


@pytest.mark.parametrize("scope", ["", "nested/scope", "..", "splunk-indexes", "scope;cd"])
def test_scopes_cannot_escape_or_replace_shared_data(scope):
    with pytest.raises(ValueError, match="Invalid volume scope"):
        di.require_fresh_scope(scope, [])


def test_scopes_are_fresh_even_without_a_manifest():
    existing = [SimpleNamespace(path="/earlier/other")]
    di.require_fresh_scope("earlier-2", existing)
    with pytest.raises(FileExistsError, match="already exists"):
        di.require_fresh_scope("earlier", existing)


@pytest.mark.parametrize("raw", ["true", "null", "-1", "NaN", '"1704067200"'])
def test_non_epoch_source_fails_locally(tmp_path, raw):
    source = records(tmp_path)
    source.write_text('{"ts":' + raw + "}\n")
    with pytest.raises(ValueError, match="Invalid epoch"):
        di.source_fingerprint(source)


def test_starts_each_index_with_its_earliest_source(tmp_path, monkeypatch):
    source = tmp_path / "source"
    records(source, "northstar", "ecar")
    records(source, "cedar", "ecar")
    records(source, "cedar").write_text('{"ts":1704067199}\n')
    expected = di.bundle_sources(tmp_path, di.source_files(source, "train"), [])
    with tarfile.open(tmp_path / "sources.tar.gz") as archive:
        archive.extractall(tmp_path, filter="data")
    staged = tmp_path / "staging"
    before = {p: p.read_bytes() for p in staged.rglob("*.jsonl")}
    di.stage_earliest_sources(tmp_path)
    held = staged / "cedar/endpoint__ecar/ecar.jsonl"
    assert set(staged.rglob("*.jsonl")) == before.keys() - {held}
    calls = []
    monkeypatch.setattr(di, "wait_for_counts", calls.append)
    di.release_sources(tmp_path)
    assert calls == [{"northstar": expected["northstar"], "cedar": {"zeek:conn": expected["cedar"]["zeek:conn"]}}]
    assert {p: p.read_bytes() for p in staged.rglob("*.jsonl")} == before


def test_reject_unsorted_input(tmp_path):
    path = records(tmp_path)
    path.write_bytes(b"".join(reversed(path.read_bytes().splitlines(keepends=True))))
    with pytest.raises(ValueError, match="Unsorted"):
        di.source_fingerprint(path)


def test_exact_multiset_not_just_counts_or_unique_digests(tmp_path):
    path = records(tmp_path)
    first, second = path.read_bytes().splitlines()
    path.write_bytes(b"\n".join([first, first, second]))
    expected = {"cedar": {"zeek:conn": di.source_fingerprint(path)}}
    fields = {"index": "cedar", "sourcetype": "zeek:conn", "values_ts": "1", "error_s": "0"}
    a = fields | {"digest": hashlib.sha256(first).hexdigest()}
    b = fields | {"digest": hashlib.sha256(second).hexdigest()}
    di.verify_events(expected, [b, a, a])
    with pytest.raises(ValueError, match="multiset differs"):
        di.verify_events(expected, [a, b, b])
    with pytest.raises(ValueError, match="Unexpected indexed source"):
        di.verify_events(expected, [a, b, a | {"index": "juniper"}])
    for change in ({"values_ts": "2"}, {"error_s": "0.001"}, {"error_s": "NaN"}):
        with pytest.raises(ValueError, match="Incorrect time"):
            di.verify_events(expected, [a | change, b, a])


def test_references_require_scoped_exact_results(tmp_path):
    path = tmp_path / "checks.json"
    entry = {"id": "q1", "index": "cedar", "query": "index=cedar | stats count as answer", "answer": "2"}
    path.write_text(json.dumps([entry]))
    checks = di.read_references(path, {"cedar"})
    di.check_answers(checks, ["2"])
    for mismatch in ["2.0", None, ["2"]]:
        with pytest.raises(ValueError, match="cedar/q1"):
            di.check_answers(checks, [mismatch])
    for query in (
        "index=* | head 1",
        "index=cedar | append [search index=juniper]",
        "index=cedar | append [search sourcetype=zeek:conn]",
    ):
        path.write_text(json.dumps([entry | {"query": query}]))
        with pytest.raises(ValueError, match="must search only"):
            di.read_references(path, {"cedar"})
    path.write_text(json.dumps([entry | {"query": "index=cedar | collect index=cedar"}]))
    with pytest.raises(ValueError, match="Unsupported search stage"):
        di.read_references(path, {"cedar"})
    query = 'index=cedar [search index=cedar | fields uid] | rex "(?<value>[0-9]+)" | table answer'
    path.write_text(json.dumps([entry | {"query": query}]))
    assert di.read_references(path, {"cedar"}) == [entry | {"query": query}]


def test_queries_reject_server_errors_and_ignore_previews(monkeypatch):
    reply = di.splunk_tool.HttpResponse(200, '{"preview":true,"result":{"v":"1"}}\n{"result":{"v":"2"}}')
    monkeypatch.setattr(di.splunk_tool, "urllib_post", lambda *args: reply)
    assert list(di.search("search index=cedar")) == [{"v": "2"}]
    reply.text = '{"messages":[{"type":"ERROR","text":"failed to parse"}]}'
    with pytest.raises(RuntimeError, match="export error"):
        list(di.search("search index=cedar"))


def test_only_verified_archive_and_manifest_are_published(tmp_path, monkeypatch):
    source = tmp_path / "source"
    records(source)
    refs = tmp_path / "checks.json"
    refs.write_text(
        json.dumps([{"id": "q1", "index": "cedar", "query": "index=cedar | stats count as answer", "answer": "2"}])
    )
    report = tmp_path / "local.json"
    uploaded = {}

    def put_file(path, dest):
        uploaded[dest] = path.read_bytes()

    def batch_upload(*, force):
        assert force is False
        return nullcontext(SimpleNamespace(put_file=put_file))

    def build(root, expected, checks):
        assert expected["cedar"]["zeek:conn"]["count"] == 2
        di.check_answers(checks, ["2"])
        (root / di.ARCHIVE).write_bytes(b"snapshot")
        return hashlib.sha256(b"snapshot").hexdigest()

    volume = SimpleNamespace(listdir=lambda path: [], batch_upload=batch_upload)
    modal = SimpleNamespace(
        Volume=SimpleNamespace(from_name=lambda *args, **kwargs: volume), enable_output=nullcontext
    )
    launcher = SimpleNamespace(
        ensure_modal_context=lambda: None,
        ENVIRONMENT_NAME="private",
        PRACTICE_VOLUME_NAME="practice",
        SPLUNK_IMAGE="pinned",
    )
    monkeypatch.setattr(di, "modal", modal)
    monkeypatch.setattr(di, "modal_splunk", launcher, raising=False)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "build",
            "--source",
            str(source),
            "--split",
            "train",
            "--scope",
            "trial",
            "--references",
            str(refs),
            "--report",
            str(report),
        ],
    )

    def failed_build(root, expected, checks):
        di.check_answers(checks, ["0"])

    monkeypatch.setattr(di, "index_sources", failed_build)
    with pytest.raises(ValueError, match="cedar/q1"):
        di.main()
    assert not uploaded and not report.exists()
    monkeypatch.setattr(di, "index_sources", build)
    di.main()
    prefix = "/trial/splunk-indexes"
    assert uploaded.pop(f"{prefix}/splunk-indexes.tar.zst") == b"snapshot"
    manifest = json.loads(uploaded.pop(f"{prefix}/manifest.json"))
    assert not uploaded
    assert manifest["split"] == "train"
    assert manifest["archive_sha256"] == hashlib.sha256(b"snapshot").hexdigest()
    assert manifest["verified_counts"]["cedar"]["zeek:conn"]["count"] == 2
    assert manifest["reference_checks"] == 1
    assert json.loads(report.read_text()) == manifest
    assert "answer" not in json.dumps(manifest)
