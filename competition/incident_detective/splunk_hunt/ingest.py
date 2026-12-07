"""Splunk configuration generator, event preprocessor, and ingestion verifier."""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

APP_NAME = "practice_splunk"
INDEX_NAMES = ("paws", "cloud", "currentis")
DEFAULT_PANW_PER_FILE = 30000


@dataclass(frozen=True)
class SourceSpec:
    """Mapping of one raw gzipped source file to its Splunk index and sourcetype."""

    index: str
    dataset_dir: str
    filename: str
    sourcetype: str
    kind: str
    expected_events: int


DATASET_SPECS: tuple[SourceSpec, ...] = (
    SourceSpec("paws", "paws-operation-yarn-ball", "application.xml.gz", "XmlWinEventLog", "xml", 2148),
    SourceSpec("paws", "paws-operation-yarn-ball", "powershell.xml.gz", "XmlWinEventLog", "xml", 2582),
    SourceSpec("paws", "paws-operation-yarn-ball", "security.xml.gz", "XmlWinEventLog", "xml", 66986),
    SourceSpec("paws", "paws-operation-yarn-ball", "sysmon.xml.gz", "XmlWinEventLog", "xml", 685735),
    SourceSpec("paws", "paws-operation-yarn-ball", "system.xml.gz", "XmlWinEventLog", "xml", 2208),
    SourceSpec("paws", "paws-operation-yarn-ball", "taskscheduler.xml.gz", "XmlWinEventLog", "xml", 4904),
    SourceSpec("paws", "paws-operation-yarn-ball", "wineventlog_other.xml.gz", "XmlWinEventLog", "xml", 6),
    SourceSpec("paws", "paws-operation-yarn-ball", "wmi.xml.gz", "XmlWinEventLog", "xml", 20351),
    SourceSpec("paws", "paws-operation-yarn-ball", "proxylog.log.gz", "squid:access", "text", 63320),
    SourceSpec("paws", "paws-operation-yarn-ball", "zeek_conn.jsonl.gz", "zeek:conn", "jsonl", 326812),
    SourceSpec("paws", "paws-operation-yarn-ball", "zeek_dns.jsonl.gz", "zeek:dns", "jsonl", 80972),
    SourceSpec("paws", "paws-operation-yarn-ball", "zeek_http.jsonl.gz", "zeek:http", "jsonl", 39859),
    SourceSpec("cloud", "cloud-data-exfiltration", "aws_cloudtrail.jsonl.gz", "aws:cloudtrail", "jsonl", 261801),
    SourceSpec("cloud", "cloud-data-exfiltration", "aws_vpc_flow.jsonl.gz", "aws:vpcflow:json", "jsonl", 73752),
    SourceSpec("cloud", "cloud-data-exfiltration", "crowdstrike_fdr.jsonl.gz", "crowdstrike:fdr", "jsonl", 12293),
    SourceSpec("cloud", "cloud-data-exfiltration", "github_audit.jsonl.gz", "github:audit", "jsonl", 228),
    SourceSpec("cloud", "cloud-data-exfiltration", "linux_auth.log.gz", "linux_secure", "text", 887),
    SourceSpec(
        "currentis",
        "currentis-operation-black-start",
        "microsoft_winevtlog.xml.gz",
        "XmlWinEventLog",
        "xml",
        93104,
    ),
    SourceSpec("currentis", "currentis-operation-black-start", "zeek_dns.jsonl.gz", "zeek:dns", "jsonl", 45235),
    SourceSpec("currentis", "currentis-operation-black-start", "zeek_conn.jsonl.gz", "zeek:conn", "jsonl", 30897),
    SourceSpec("currentis", "currentis-operation-black-start", "squid_access.log.gz", "squid:access", "text", 979),
    SourceSpec("currentis", "currentis-operation-black-start", "linux_syslog.log.gz", "linux:syslog", "text", 268),
    SourceSpec("currentis", "currentis-operation-black-start", "zeek_http.jsonl.gz", "zeek:http", "jsonl", 768),
    SourceSpec("currentis", "currentis-operation-black-start", "slack_messages.jsonl.gz", "slack", "jsonl", 404),
    SourceSpec(
        "currentis",
        "currentis-operation-black-start",
        "exchange_message_tracking.log.gz",
        "MSExchange:MessageTracking",
        "exchange_csv",
        4,
    ),
)

PANW_FILES: tuple[tuple[str, str], ...] = (
    ("pan_config.json.gz", "pan:config"),
    ("pan_correlation.json.gz", "pan:correlation"),
    ("pan_decryption.json.gz", "pan:decryption"),
    ("pan_globalprotect.json.gz", "pan:globalprotect"),
    ("pan_hipmatch.json.gz", "pan:hipmatch"),
    ("pan_system.json.gz", "pan:system"),
    ("pan_threat.json.gz", "pan:threat"),
    ("pan_traffic.json.gz", "pan:traffic"),
    ("pan_userid.json.gz", "pan:userid"),
)


@dataclass(frozen=True)
class StagedFile:
    """Preprocessed file ready for Splunk batch ingestion."""

    index: str
    sourcetype: str
    staged_path: str
    event_count: int


def sanitize_sourcetype_dir(sourcetype: str) -> str:
    """Convert a Splunk sourcetype name into a safe directory name."""
    return sourcetype.replace(":", "__").replace("/", "_")


def render_app_conf() -> str:
    """Render default/app.conf for the practice Splunk app."""
    return "\n".join(
        [
            "[install]",
            "is_configured = 1",
            "",
            "[ui]",
            "is_visible = 0",
            "label = Practice Splunk Indexes",
            "",
            "[launcher]",
            "version = 1.0.0",
            "description = Pre-indexed EchoLake and PANW investigation datasets",
            "",
        ]
    )


def render_indexes_conf(indexes: tuple[str, ...] = INDEX_NAMES) -> str:
    """Render local/indexes.conf declaring the practice indexes."""
    blocks: list[str] = []
    for name in indexes:
        blocks.extend(
            [
                f"[{name}]",
                f"homePath = $SPLUNK_DB/{name}/db",
                f"coldPath = $SPLUNK_DB/{name}/colddb",
                f"thawedPath = $SPLUNK_DB/{name}/thaweddb",
                "maxTotalDataSizeMB = 512000",
                "frozenTimePeriodInSecs = 315360000",
                "",
            ]
        )
    return "\n".join(blocks)


def render_props_conf() -> str:
    """Render local/props.conf for all EchoLake and PANW sourcetypes."""
    sections = [
        "\n".join(
            [
                "[XmlWinEventLog]",
                "SHOULD_LINEMERGE = false",
                "LINE_BREAKER = ([\\r\\n]+)",
                "TRUNCATE = 0",
                "MAX_EVENTS = 10000",
                'TIME_PREFIX = SystemTime="',
                "TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6NZ",
                "MAX_TIMESTAMP_LOOKAHEAD = 64",
                "TZ = UTC",
                "KV_MODE = xml",
                "REPORT-xml_eventdata = xml_eventdata_kv, xml_system_kv",
            ]
        ),
        "\n".join(
            [
                "[squid:access]",
                "SHOULD_LINEMERGE = false",
                "LINE_BREAKER = ([\\r\\n]+)",
                "TRUNCATE = 0",
                "TIME_FORMAT = %s.%3N",
                "MAX_TIMESTAMP_LOOKAHEAD = 20",
                "TZ = UTC",
                "REPORT-squid = squid_access_kv",
            ]
        ),
        "\n".join(
            [
                "[zeek:conn]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = ts",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[zeek:dns]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = ts",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[zeek:http]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = ts",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[aws:cloudtrail]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = eventTime",
                "TIME_FORMAT = %Y-%m-%dT%H:%M:%SZ",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[aws:vpcflow:json]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = start",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[crowdstrike:fdr]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = timestamp",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[github:audit]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = @timestamp,created_at",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[linux_secure]",
                "SHOULD_LINEMERGE = false",
                "LINE_BREAKER = ([\\r\\n]+)",
                "TRUNCATE = 0",
                "TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%6N%:z",
                "MAX_TIMESTAMP_LOOKAHEAD = 40",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[linux:syslog]",
                "SHOULD_LINEMERGE = false",
                "LINE_BREAKER = ([\\r\\n]+)",
                "TRUNCATE = 0",
                "TIME_FORMAT = %b %e %H:%M:%S",
                "MAX_TIMESTAMP_LOOKAHEAD = 20",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[slack]",
                "INDEXED_EXTRACTIONS = json",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = ts",
                "TZ = UTC",
            ]
        ),
        "\n".join(
            [
                "[MSExchange:MessageTracking]",
                "INDEXED_EXTRACTIONS = csv",
                "HEADER_FIELD_LINE_NUMBER = 1",
                "KV_MODE = none",
                "SHOULD_LINEMERGE = false",
                "TRUNCATE = 0",
                "TIMESTAMP_FIELDS = date-time, date_time",
                "TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ",
                "MAX_TIMESTAMP_LOOKAHEAD = 32",
                "TZ = UTC",
            ]
        ),
    ]
    for _, sourcetype in PANW_FILES:
        sections.append(
            "\n".join(
                [
                    f"[{sourcetype}]",
                    "INDEXED_EXTRACTIONS = json",
                    "KV_MODE = none",
                    "SHOULD_LINEMERGE = false",
                    "TRUNCATE = 0",
                    "TIMESTAMP_FIELDS = receive_time",
                    "TIME_FORMAT = %Y/%m/%d %H:%M:%S",
                    "TZ = UTC",
                ]
            )
        )
    return "\n\n".join(sections) + "\n"


def render_transforms_conf() -> str:
    """Render local/transforms.conf for XML EventData and Squid field extractions."""
    return "\n".join(
        [
            "[xml_eventdata_kv]",
            """REGEX = <Data Name=['"]([^'"]+)['"]>([^<]*)</Data>""",
            "FORMAT = $1::$2",
            "REPEAT_MATCH = true",
            "MV_ADD = true",
            "",
            "[xml_system_kv]",
            "REGEX = <(EventID|Channel|Computer|EventRecordID|Level|Task|Opcode|Keywords)(?:\\s[^>]*)?>([^<]+)</\\1>",
            "FORMAT = $1::$2",
            "REPEAT_MATCH = true",
            "",
            "[squid_access_kv]",
            "REGEX = ^(\\S+)\\s+(\\d+)\\s+(\\S+)\\s+([^/\\s]+)/(\\d+)\\s+(\\d+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)",
            "FORMAT = ts::$1 duration::$2 client_ip::$3 action::$4 status::$5 bytes::$6 method::$7 uri::$8 user::$9 hierarchy::$10 content_type::$11",
            "",
        ]
    )


def render_default_meta() -> str:
    """Render metadata/default.meta exporting app props and transforms globally."""
    return "\n".join(
        [
            "[]",
            "access = read : [ * ], write : [ admin ]",
            "export = system",
            "",
        ]
    )


def render_server_conf(
    *,
    free_license: bool = True,
    enable_ssl: bool = True,
    parallel_pipelines: int | None = None,
) -> str:
    """Render etc/system/local/server.conf for local replay, indexing, or Modal serving."""
    lines = ["[general]", "allowRemoteLogin = always"]
    if parallel_pipelines is not None:
        lines.append(f"parallelIngestionPipelines = {parallel_pipelines}")
    if free_license:
        lines.extend(["", "[license]", "active_group = Free"])
    if not enable_ssl:
        lines.extend(["", "[sslConfig]", "enableSplunkdSSL = false"])
    lines.append("")
    return "\n".join(lines)


def render_batch_inputs_conf(staging_root: str, pairs: list[tuple[str, str]]) -> str:
    """Render temporary local/inputs.conf batch stanzas for sinkhole ingestion."""
    root = staging_root.rstrip("/")
    blocks: list[str] = []
    for index, sourcetype in sorted(set(pairs)):
        sub = sanitize_sourcetype_dir(sourcetype)
        blocks.extend(
            [
                f"[batch://{root}/{index}/{sub}]",
                "move_policy = sinkhole",
                "disabled = false",
                f"index = {index}",
                f"sourcetype = {sourcetype}",
                "crcSalt = <SOURCE>",
                "",
            ]
        )
    return "\n".join(blocks)


def write_app_configs(app_dir: Path, *, indexes: tuple[str, ...] = INDEX_NAMES) -> None:
    """Write app.conf, metadata/default.meta, indexes.conf, props.conf, and transforms.conf."""
    default_dir = app_dir / "default"
    local_dir = app_dir / "local"
    meta_dir = app_dir / "metadata"
    default_dir.mkdir(parents=True, exist_ok=True)
    local_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)
    (default_dir / "app.conf").write_text(render_app_conf(), encoding="utf-8")
    (meta_dir / "default.meta").write_text(render_default_meta(), encoding="utf-8")
    (local_dir / "indexes.conf").write_text(render_indexes_conf(indexes), encoding="utf-8")
    (local_dir / "props.conf").write_text(render_props_conf(), encoding="utf-8")
    (local_dir / "transforms.conf").write_text(render_transforms_conf(), encoding="utf-8")


def preprocess_xml_lines(lines: Any) -> list[str]:
    """Split multi-line Windows Event Log XML into one flattened <Event> element per line."""
    events: list[str] = []
    in_event = False
    buffer: list[str] = []
    for raw_line in lines:
        stripped = raw_line.strip()
        if not in_event:
            if stripped.startswith("<Event ") or stripped == "<Event>":
                if stripped.endswith("</Event>"):
                    events.append(stripped)
                else:
                    in_event = True
                    buffer = [stripped]
        else:
            if stripped:
                buffer.append(stripped)
            if stripped.endswith("</Event>"):
                events.append(" ".join(buffer))
                buffer = []
                in_event = False
    if in_event:
        raise ValueError("Truncated <Event> element without closing </Event>")
    return events


def preprocess_xml_gz(src: Path, dst: Path) -> int:
    """Convert a gzipped multi-line Windows XML export into one <Event> per line."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    in_event = False
    buffer: list[str] = []
    with (
        gzip.open(src, "rt", encoding="utf-8", errors="replace") as reader,
        dst.open("w", encoding="utf-8") as writer,
    ):
        for raw_line in reader:
            stripped = raw_line.strip()
            if not in_event:
                if stripped.startswith("<Event ") or stripped == "<Event>":
                    if stripped.endswith("</Event>"):
                        writer.write(stripped + "\n")
                        count += 1
                    else:
                        in_event = True
                        buffer = [stripped]
            else:
                if stripped:
                    buffer.append(stripped)
                if stripped.endswith("</Event>"):
                    writer.write(" ".join(buffer) + "\n")
                    count += 1
                    buffer = []
                    in_event = False
    if in_event:
        raise ValueError(f"Truncated <Event> element in {src}")
    return count


def preprocess_exchange_csv_gz(src: Path, dst: Path) -> int:
    """Strip Exchange comment headers, hoist #Fields as CSV line 1, and write data rows."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    header: str | None = None
    rows: list[str] = []
    with gzip.open(src, "rt", encoding="utf-8-sig", errors="replace") as reader:
        for raw_line in reader:
            line = raw_line.lstrip("\ufeff").rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#Fields:"):
                if header is None:
                    header = line.split(":", 1)[1].strip()
                continue
            if line.startswith("#"):
                continue
            rows.append(line)
    if header is None:
        raise ValueError(f"Missing #Fields header in {src}")
    with dst.open("w", encoding="utf-8") as writer:
        writer.write(header + "\n")
        for row in rows:
            writer.write(row + "\n")
    return len(rows)


def copy_lines_gz(src: Path, dst: Path, *, limit: int | None = None) -> int:
    """Decompress a line-oriented gzipped log file, optionally capping at limit lines."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with (
        gzip.open(src, "rt", encoding="utf-8", errors="replace") as reader,
        dst.open("w", encoding="utf-8") as writer,
    ):
        for raw_line in reader:
            if not raw_line.strip():
                continue
            writer.write(raw_line if raw_line.endswith("\n") else raw_line + "\n")
            count += 1
            if limit is not None and count >= limit:
                break
    return count


def _stage_one_task(task: tuple[str, str, str, str, str, int | None, int | None]) -> StagedFile:
    index, sourcetype, kind, src_str, dst_str, expected, limit = task
    src = Path(src_str)
    dst = Path(dst_str)
    if kind == "xml":
        count = preprocess_xml_gz(src, dst)
    elif kind == "exchange_csv":
        count = preprocess_exchange_csv_gz(src, dst)
    elif kind in ("jsonl", "text"):
        count = copy_lines_gz(src, dst, limit=limit)
    else:
        raise ValueError(f"Unsupported source kind: {kind}")
    if expected is not None and count != expected:
        raise ValueError(f"{src.name}: staged {count} events, expected {expected}")
    return StagedFile(index=index, sourcetype=sourcetype, staged_path=str(dst), event_count=count)


def expected_counts_from_staged(staged: list[StagedFile]) -> dict[str, dict[str, int]]:
    """Aggregate expected event counts grouped by index and sourcetype."""
    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for item in staged:
        counts[item.index][item.sourcetype] += item.event_count
    return {idx: dict(sorted(st_map.items())) for idx, st_map in sorted(counts.items())}


def verify_counts(
    observed: dict[str, dict[str, int]],
    expected: dict[str, dict[str, int]],
) -> list[str]:
    """Compare observed Splunk counts per index/sourcetype against expected counts."""
    errors: list[str] = []
    all_indexes = sorted(set(expected) | set(observed))
    for index in all_indexes:
        exp_map = expected.get(index, {})
        obs_map = observed.get(index, {})
        for sourcetype in sorted(set(exp_map) | set(obs_map)):
            exp_val = exp_map.get(sourcetype, 0)
            obs_val = obs_map.get(sourcetype, 0)
            if obs_val != exp_val:
                errors.append(f"{index}/{sourcetype}: observed {obs_val}, expected {exp_val}")
    return errors


def stage_all_sources(
    echolake_root: Path,
    panw_root: Path,
    staging_root: Path,
    *,
    panw_per_file: int = DEFAULT_PANW_PER_FILE,
    workers: int = 8,
) -> dict[str, Any]:
    """Preprocess all EchoLake and PANW files into staging_root/<index>/<sourcetype>/."""
    tasks: list[tuple[str, str, str, str, str, int | None, int | None]] = []
    for spec in DATASET_SPECS:
        src = echolake_root / spec.dataset_dir / "data" / spec.filename
        if not src.is_file():
            raise FileNotFoundError(f"Missing EchoLake file: {src}")
        stem = spec.filename.removesuffix(".gz")
        if spec.kind == "exchange_csv":
            stem = stem.removesuffix(".log") + ".csv"
        sub = sanitize_sourcetype_dir(spec.sourcetype)
        dst = staging_root / spec.index / sub / stem
        tasks.append((spec.index, spec.sourcetype, spec.kind, str(src), str(dst), spec.expected_events, None))

    if panw_per_file > 0:
        for index in INDEX_NAMES:
            for filename, sourcetype in PANW_FILES:
                src = panw_root / filename
                if not src.is_file():
                    raise FileNotFoundError(f"Missing PANW file: {src}")
                stem = filename.removesuffix(".gz")
                sub = sanitize_sourcetype_dir(sourcetype)
                dst = staging_root / index / sub / stem
                tasks.append((index, sourcetype, "jsonl", str(src), str(dst), panw_per_file, panw_per_file))

    with ProcessPoolExecutor(max_workers=workers) as pool:
        staged = list(pool.map(_stage_one_task, tasks))

    expected = expected_counts_from_staged(staged)
    manifest = {
        "panw_per_file": panw_per_file,
        "expected_counts": expected,
        "files": [
            {
                "index": item.index,
                "sourcetype": item.sourcetype,
                "staged_path": item.staged_path,
                "event_count": item.event_count,
            }
            for item in staged
        ],
    }
    staging_root.mkdir(parents=True, exist_ok=True)
    (staging_root / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare Splunk configs and stage raw sources")
    subparsers = parser.add_subparsers(dest="command", required=True)

    stage_parser = subparsers.add_parser("stage", help="Stage EchoLake and PANW files for indexing")
    stage_parser.add_argument("--echolake-root", type=Path, required=True)
    stage_parser.add_argument("--panw-root", type=Path, required=True)
    stage_parser.add_argument("--staging-root", type=Path, required=True)
    stage_parser.add_argument("--app-dir", type=Path, required=True)
    stage_parser.add_argument("--panw-per-file", type=int, default=DEFAULT_PANW_PER_FILE)
    stage_parser.add_argument("--workers", type=int, default=8)
    stage_parser.add_argument("--container-staging-root", default="/staging")

    args = parser.parse_args(argv)
    if args.command == "stage":
        manifest = stage_all_sources(
            args.echolake_root,
            args.panw_root,
            args.staging_root,
            panw_per_file=args.panw_per_file,
            workers=args.workers,
        )
        write_app_configs(args.app_dir)
        pairs = [(item["index"], item["sourcetype"]) for item in manifest["files"]]
        (args.app_dir / "local" / "inputs.conf").write_text(
            render_batch_inputs_conf(args.container_staging_root, pairs),
            encoding="utf-8",
        )
        sys.stdout.write(json.dumps(manifest["expected_counts"], indent=2) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
