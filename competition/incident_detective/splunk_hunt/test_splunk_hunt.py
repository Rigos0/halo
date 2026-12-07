"""Offline unit tests for splunk_tool, ingest, and build_cases."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from .build_cases import (
    CASE_SPECS,
    build_accept_variants,
    build_challenge_config,
    filter_facts,
    infer_answer_type,
    infer_dependencies,
    is_lab_plumbing,
    is_valid_fact,
    select_facts,
    write_case,
)
from .ingest import (
    DATASET_SPECS,
    INDEX_NAMES,
    PANW_FILES,
    copy_lines_gz,
    preprocess_exchange_csv_gz,
    preprocess_xml_gz,
    preprocess_xml_lines,
    render_batch_inputs_conf,
    render_indexes_conf,
    render_props_conf,
    render_server_conf,
    render_transforms_conf,
    verify_counts,
    write_app_configs,
)
from .splunk_tool import (
    HttpResponse,
    SplunkConfig,
    SplunkTools,
    format_results,
    parse_export_results,
    parse_tool_command,
    rewrite_spl_query,
)


def _export_ndjson(results: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps({"preview": False, "result": r}) for r in results) + "\n"


def test_rewrite_spl_query_injects_index_and_search_prefix() -> None:
    assert rewrite_spl_query("sourcetype=zeek:conn | head 5", "paws") == (
        "search index=paws sourcetype=zeek:conn | head 5"
    )
    assert rewrite_spl_query("index=cloud eventName=GetObject", "paws") == (
        "search index=cloud eventName=GetObject"
    )
    assert rewrite_spl_query("INDEX=currentis | stats count", "paws") == (
        "search INDEX=currentis | stats count"
    )
    assert rewrite_spl_query("| tstats count where index=paws by sourcetype", "paws") == (
        "| tstats count where index=paws by sourcetype"
    )
    assert rewrite_spl_query("search index=paws EventID=1", "paws") == (
        "search index=paws EventID=1"
    )


def test_format_results_exact_cisco_parity() -> None:
    long_raw = "A" * 600
    long_val = "B" * 250
    records = [
        {
            "_time": "2026-03-18T00:19:27.000+00:00",
            "_raw": long_raw,
            "_indextime": "1773800000",
            "host": "PAWS-WS02",
            "detail": long_val,
            "k1": "v1",
            "k2": "v2",
            "k3": "v3",
            "k4": "v4",
            "k5": "v5",
            "k6": "v6",
            "k7": "v7",
        }
    ]
    formatted = format_results(records)
    lines = formatted.splitlines()
    assert lines[0] == "Found 1 results:"
    assert lines[1] == ""
    assert lines[2] == "--- Result 1 ---"
    assert lines[3] == "  _time: 2026-03-18T00:19:27.000+00:00"
    assert lines[4] == f"  _raw: {'A' * 500}"
    assert "  _indextime:" not in formatted
    assert f"  detail: {'B' * 200}" in lines
    assert "  k6: v6" not in lines
    assert "  k5: v5" in lines


def test_format_results_truncates_after_15_items() -> None:
    records = [{"_time": f"t{i}", "val": str(i)} for i in range(18)]
    formatted = format_results(records)
    assert "Found 18 results:" in formatted
    assert "--- Result 15 ---" in formatted
    assert "--- Result 16 ---" not in formatted
    assert formatted.endswith("\n... and 3 more results")


def test_splunk_tools_search_and_query_payloads_and_empty_messages() -> None:
    seen: list[dict[str, Any]] = []

    def fake_transport(
        endpoint: str,
        auth: tuple[str, str],
        data: dict[str, Any],
        verify_ssl: bool,
        timeout: int,
    ) -> HttpResponse:
        seen.append({"endpoint": endpoint, "auth": auth, "data": data, "verify_ssl": verify_ssl})
        return HttpResponse(status_code=200, text="")

    tools = SplunkTools(
        SplunkConfig(url="https://splunk.local:8089/", username="admin", password="pw", index="paws"),
        transport=fake_transport,
    )
    msg_search = tools.search("schtasks", max_results=12)
    assert msg_search == (
        "No results found for keywords: 'schtasks'. "
        "Try different terms or use splunk_query for more control."
    )
    assert seen[0]["endpoint"] == "https://splunk.local:8089/services/search/jobs/export"
    assert seen[0]["data"] == {
        "search": "search index=paws schtasks | head 12",
        "output_mode": "json",
        "earliest_time": "0",
        "latest_time": "now",
        "max_count": 12,
    }

    msg_query = tools.query("sourcetype=zeek:dns | stats count")
    assert msg_query == "No results found. Try adjusting your query."
    assert seen[1]["data"]["search"] == "search index=paws sourcetype=zeek:dns | stats count"
    assert seen[1]["data"]["max_count"] == 50


def test_splunk_tools_retry_on_503_and_transient_errors() -> None:
    calls = 0
    sleeps: list[float] = []

    def flaky_transport(
        endpoint: str,
        auth: tuple[str, str],
        data: dict[str, Any],
        verify_ssl: bool,
        timeout: int,
    ) -> HttpResponse:
        nonlocal calls
        calls += 1
        if calls == 1:
            return HttpResponse(status_code=503, text="busy")
        if calls == 2:
            raise ConnectionResetError("reset by peer")
        return HttpResponse(status_code=200, text=_export_ndjson([{"_time": "t1", "x": "ok"}]))

    tools = SplunkTools(
        SplunkConfig(index="cloud"),
        transport=flaky_transport,
        sleep_fn=sleeps.append,
        jitter_fn=lambda a, b: 0.1,
    )
    out = tools.search("ok")
    assert calls == 3
    assert len(sleeps) == 2
    assert "Found 1 results:" in out
    assert "  x: ok" in out


def test_splunk_tools_auth_and_http_errors() -> None:
    tools_401 = SplunkTools(
        SplunkConfig(),
        transport=lambda *_: HttpResponse(status_code=401, text="Unauthorized"),
    )
    assert tools_401.search("x") == "[ERROR] Authentication failed"

    tools_400 = SplunkTools(
        SplunkConfig(),
        transport=lambda *_: HttpResponse(status_code=400, text="Bad SPL syntax"),
    )
    assert tools_400.query("bad") == "[ERROR] HTTP 400: Bad SPL syntax"


def test_parse_export_results_ignores_malformed_lines() -> None:
    text = 'not json\n{"info": 1}\n{"result": {"a": "1"}}\n{"result": {"b": "2"}}\n'
    assert parse_export_results(text) == [{"a": "1"}, {"b": "2"}]


def test_parse_tool_command_variants() -> None:
    assert parse_tool_command("python3 splunk_tool.py search schtasks") == (
        "splunk_search",
        {"keywords": "schtasks", "max_results": 20},
    )
    assert parse_tool_command(
        'SPLUNK_INDEX=paws python3 /opt/splunk_hunt/splunk_tool.py search "patch-kb5041234.exe" --max-results 10'
    ) == ("splunk_search", {"keywords": "patch-kb5041234.exe", "max_results": 10})
    assert parse_tool_command(
        'python3 splunk_tool.py --index cloud query "sourcetype=aws:cloudtrail | stats count"'
    ) == ("splunk_query", {"query": "sourcetype=aws:cloudtrail | stats count"})
    assert parse_tool_command(
        """python3 splunk_tool.py --json-call '{"tool": "splunk_search", "arguments": {"keywords": "cmdkey", "max_results": 5}}'"""
    ) == ("splunk_search", {"keywords": "cmdkey", "max_results": 5})
    assert parse_tool_command("ls -la /tmp") is None
    assert parse_tool_command("python3 splunk_tool.py search") is None
    assert parse_tool_command("python3 splunk_tool.py query 'unterminated") is None


def test_preprocess_xml_flattens_large_multiline_events(tmp_path: Path) -> None:
    script_lines = "\n".join(f"Write-Host 'line {i}'" for i in range(300))
    xml_doc = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<Events>\n"
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
        "    <System>\n"
        "      <EventID>4104</EventID>\n"
        '      <TimeCreated SystemTime="2026-03-18T00:17:51.123456Z" />\n'
        "    </System>\n"
        "    <EventData>\n"
        f'      <Data Name="ScriptBlockText">{script_lines}</Data>\n'
        "    </EventData>\n"
        "  </Event>\n"
        '  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>1</EventID></System></Event>\n'
        "</Events>\n"
    )
    events = preprocess_xml_lines(xml_doc.splitlines(keepends=True))
    assert len(events) == 2
    assert "\n" not in events[0]
    assert 'SystemTime="2026-03-18T00:17:51.123456Z"' in events[0]
    assert "Write-Host 'line 299'" in events[0]

    src = tmp_path / "powershell.xml.gz"
    dst = tmp_path / "powershell.xml"
    with gzip.open(src, "wt", encoding="utf-8") as handle:
        handle.write(xml_doc)
    count = preprocess_xml_gz(src, dst)
    assert count == 2
    assert len(dst.read_text(encoding="utf-8").splitlines()) == 2


def test_preprocess_xml_rejects_truncated_event() -> None:
    with pytest.raises(ValueError, match="Truncated"):
        preprocess_xml_lines(["<Events>\n", '  <Event xmlns="x">\n', "    <System />\n"])


def test_preprocess_exchange_csv_gz(tmp_path: Path) -> None:
    raw = (
        "#Date: 2026-06-09T01:38:27.529Z\n"
        "2026-06-09T01:38:27.529Z,row1\n"
        "\ufeff#Software: Microsoft Exchange Server\n"
        "#Fields: date-time,detail\n"
        "2026-06-09T01:38:40.546Z,row2\n"
    )
    src = tmp_path / "exchange.log.gz"
    dst = tmp_path / "exchange.csv"
    with gzip.open(src, "wt", encoding="utf-8") as handle:
        handle.write(raw)
    count = preprocess_exchange_csv_gz(src, dst)
    assert count == 2
    lines = dst.read_text(encoding="utf-8").splitlines()
    assert lines == [
        "date-time,detail",
        "2026-06-09T01:38:27.529Z,row1",
        "2026-06-09T01:38:40.546Z,row2",
    ]


def test_copy_lines_gz_with_limit(tmp_path: Path) -> None:
    src = tmp_path / "pan.json.gz"
    dst = tmp_path / "pan.json"
    with gzip.open(src, "wt", encoding="utf-8") as handle:
        handle.write('{"a": 1}\n\n{"a": 2}\n{"a": 3}\n')
    assert copy_lines_gz(src, dst, limit=2) == 2
    assert dst.read_text(encoding="utf-8").splitlines() == ['{"a": 1}', '{"a": 2}']


def test_render_splunk_configs_cover_all_sourcetypes(tmp_path: Path) -> None:
    props = render_props_conf()
    all_sourcetypes = {spec.sourcetype for spec in DATASET_SPECS} | {st for _, st in PANW_FILES}
    for st in all_sourcetypes:
        assert f"[{st}]" in props
    assert 'TIME_PREFIX = SystemTime="' in props
    assert "TRUNCATE = 0" in props
    assert "TIMESTAMP_FIELDS = eventTime" in props
    assert "TIMESTAMP_FIELDS = @timestamp,created_at" in props
    assert "TIMESTAMP_FIELDS = receive_time" in props

    indexes = render_indexes_conf()
    for name in INDEX_NAMES:
        assert f"[{name}]" in indexes

    transforms = render_transforms_conf()
    assert "[xml_eventdata_kv]" in transforms
    assert "[xml_system_kv]" in transforms
    assert "[squid_access_kv]" in transforms
    assert "REPEAT_MATCH = true" in transforms

    free_srv = render_server_conf(free_license=True, enable_ssl=True)
    assert "allowRemoteLogin = always" in free_srv
    assert "active_group = Free" in free_srv
    assert "enableSplunkdSSL" not in free_srv

    modal_srv = render_server_conf(free_license=False, enable_ssl=False)
    assert "active_group" not in modal_srv
    assert "enableSplunkdSSL = false" in modal_srv

    inputs = render_batch_inputs_conf("/staging", [("paws", "zeek:conn")])
    assert "[batch:///staging/paws/zeek__conn]" in inputs
    assert "move_policy = sinkhole" in inputs

    app_dir = tmp_path / "practice_splunk"
    write_app_configs(app_dir)
    assert (app_dir / "default" / "app.conf").is_file()
    assert "export = system" in (app_dir / "metadata" / "default.meta").read_text(encoding="utf-8")
    assert (app_dir / "local" / "indexes.conf").is_file()
    assert (app_dir / "local" / "props.conf").is_file()
    assert (app_dir / "local" / "transforms.conf").is_file()


def test_verify_counts_detects_mismatches() -> None:
    expected = {"paws": {"zeek:conn": 100, "XmlWinEventLog": 50}}
    assert verify_counts({"paws": {"zeek:conn": 100, "XmlWinEventLog": 50}}, expected) == []
    errs = verify_counts({"paws": {"zeek:conn": 99, "extra": 1}}, expected)
    assert len(errs) == 3


def test_lab_plumbing_and_validity_filters() -> None:
    assert is_lab_plumbing({"question": "Which ancestor?", "answer": "qemu-ga.exe"})
    assert is_lab_plumbing({"question": "gspawn-win64-helper count", "answer": "21"})
    assert is_lab_plumbing({"question": "Which process?", "answer": "cribl.exe"})
    assert is_lab_plumbing({"question": "Which service?", "answer": "BadActorsSimAgent"})
    assert not is_lab_plumbing({"question": "Which task?", "answer": "SecurityPatchRecovery"})

    assert not is_valid_fact({"unique": False, "answer": "x", "question": "q"})
    assert not is_valid_fact({"unique": True, "answer": None, "question": "q"})
    assert not is_valid_fact({"unique": True, "answer": "<redacted: read it>", "question": "q"})
    assert is_valid_fact({"unique": True, "answer": "SecurityPatchRecovery", "question": "q"})


def test_dependency_inference_orphan_dropping_and_selection(tmp_path: Path) -> None:
    sample_facts = [
        {
            "id": "paws-001",
            "kind": "attack_entity",
            "question": "What is the name of the scheduled task created on PAWS-WS02?",
            "answer": "SecurityPatchRecovery",
            "unique": True,
            "one_keyword": False,
            "note": "schtasks",
        },
        {
            "id": "paws-002",
            "kind": "attack_entity",
            "question": "What trigger (/sc value) does that scheduled task use?",
            "answer": "ONLOGON",
            "unique": True,
            "one_keyword": False,
            "note": "schtasks",
        },
        {
            "id": "paws-096",
            "kind": "background",
            "question": "Which nssm-managed service keeps restarting?",
            "answer": "BadActorsSimAgent",
            "unique": True,
            "one_keyword": False,
            "note": "bg-nssm",
        },
        {
            "id": "paws-097",
            "kind": "background",
            "question": "How many times was it restarted?",
            "answer": "208",
            "unique": True,
            "one_keyword": False,
            "note": "bg-nssm",
        },
        {
            "id": "paws-053",
            "kind": "attack_timing",
            "question": "When did the Defender exclusion script block run (UTC)?",
            "answer": "2026-03-18T00:17:51Z",
            "unique": True,
            "one_keyword": True,
            "note": "defender",
        },
        {
            "id": "paws-066",
            "kind": "background",
            "question": "How many hosts report Sysmon events?",
            "answer": "7",
            "unique": True,
            "one_keyword": False,
            "note": "bg-sysmon",
        },
        {
            "id": "paws-068",
            "kind": "background",
            "question": "What is the IPv4 address of PAWS-DC01?",
            "answer": "192.168.4.20",
            "unique": True,
            "one_keyword": True,
            "note": "bg-hostip",
        },
    ]

    raw_deps = infer_dependencies(sample_facts)
    assert raw_deps["paws-002"] == ["paws-001"]
    assert raw_deps["paws-097"] == ["paws-096"]

    clean, clean_deps = filter_facts(sample_facts)
    clean_ids = [f["id"] for f in clean]
    assert "paws-096" not in clean_ids
    assert "paws-097" not in clean_ids
    assert "paws-002" in clean_ids

    selected = select_facts(clean, clean_deps, target_count=4)
    assert len(selected) == 4
    selected_ids = [f["id"] for f in selected]
    if "paws-002" in selected_ids:
        assert selected_ids.index("paws-001") < selected_ids.index("paws-002")

    cfg = build_challenge_config(CASE_SPECS["paws"], clean, clean_deps)
    assert cfg["has_server"] is True
    assert cfg["env_prompt"] == "splunk-bots"
    assert cfg["datasets"][0]["splunk_index"] == "paws"
    assert cfg["agent"]["tools"] == ["splunk_search", "splunk_query", "submit"]
    assert cfg["caps"]["parallel_questions"] == 8

    q_by_id = {q["id"]: q for q in cfg["questions"]}
    assert q_by_id["paws-002"]["dependency_context"][0]["question_number"] == 1
    assert q_by_id["paws-002"]["dependency_context"][0]["answer"] == "SecurityPatchRecovery"
    assert q_by_id["paws-053"]["answer_type"] == "timestamp"
    assert "2026-03-18 00:17:51" in q_by_id["paws-053"]["accept"]
    assert q_by_id["paws-068"]["answer_type"] == "ip_address"

    facts_file = tmp_path / "paws_facts.json"
    facts_file.write_text(json.dumps(sample_facts), encoding="utf-8")
    summary = write_case(CASE_SPECS["paws"], facts_file, tmp_path / "out", target_count=4)
    assert summary["selected"] == 4
    written = yaml.safe_load(Path(summary["path"]).read_text(encoding="utf-8"))
    assert len(written["questions"]) == 4


def test_answer_type_and_accept_variants() -> None:
    assert infer_answer_type({"kind": "attack_count", "answer": "42"}) == "integer"
    assert infer_answer_type({"kind": "attack_entity", "answer": "10.0.0.1"}) == "ip_address"
    assert infer_answer_type({"kind": "attack_timing", "answer": "2026-06-09T01:38:40Z"}) == "timestamp"
    assert "CURRENTIS-WS-RACHEL.currentis.local" in (build_accept_variants("WS-RACHEL", "currentis") or [])
    assert "PAWS-DC01.pawsitivevibes.local" in (build_accept_variants("PAWS-DC01", "paws") or [])
