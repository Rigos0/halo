"""Modal orchestrator to pre-index, serve, and stop Splunk 9.1 for practice hunts."""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import modal

try:
    from .ingest import (
        APP_NAME,
        DATASET_SPECS,
        DEFAULT_PANW_PER_FILE,
        INDEX_NAMES,
        PANW_FILES,
        render_server_conf,
    )
except ImportError:
    from ingest import (
        APP_NAME,
        DATASET_SPECS,
        DEFAULT_PANW_PER_FILE,
        INDEX_NAMES,
        PANW_FILES,
        render_server_conf,
    )

APP_NAME_MODAL = "sec-ace-defense"
WORKSPACE_NAME = "era-compute"
ENVIRONMENT_NAME = "halo-competition"
PRACTICE_VOLUME_NAME = "incident-detective-practice"
ARCHIVE_VOLUME_PATH = "/splunk-indexes/splunk-indexes.tar.zst"
MANIFEST_VOLUME_PATH = "/splunk-indexes/manifest.json"
RAW_VOLUME_PREFIX = "/splunk-raw"
SPLUNK_IMAGE = (
    "splunk/splunk@sha256:46ac8d5e1fb6c15fa3abb2cf61d6571dce7d2f720574bd7ab85cb5c2fe0ecab2"
)
LOCAL_REPLAY_PASSWORD = "socbench123"
HERE = Path(__file__).resolve().parent


def ensure_modal_context() -> None:
    """Verify the active Modal profile and environment match era-compute / halo-competition."""
    client = modal.Client.from_env()
    workspace = modal.Workspace.from_context(client=client).hydrate().name
    if workspace != WORKSPACE_NAME:
        raise ValueError(f"Select Modal profile {WORKSPACE_NAME!r}; got {workspace!r}")
    env = os.environ.get("MODAL_ENVIRONMENT", ENVIRONMENT_NAME)
    if env != ENVIRONMENT_NAME:
        raise ValueError(f"Expected MODAL_ENVIRONMENT={ENVIRONMENT_NAME!r}; got {env!r}")


def build_host_image() -> modal.Image:
    """Build the Ubuntu VM sandbox image with Docker, Python 3, curl, and zstd."""
    return (
        modal.Image.from_registry("ubuntu:24.04")
        .env({"DEBIAN_FRONTEND": "noninteractive"})
        .apt_install("ca-certificates", "curl", "docker.io", "python3", "zstd")
        .add_local_dir(
            HERE,
            "/opt/splunk_hunt",
            copy=True,
            ignore=["test_*.py", "__pycache__"],
        )
    )


def exec_checked(box: modal.Sandbox, *args: str, timeout: int = 1800, stream: bool = False) -> str:
    """Run a command inside a Modal sandbox, optionally streaming stdout, and fail on non-zero exit."""
    proc = box.exec(
        *args,
        timeout=timeout,
        stderr=modal.stream_type.StreamType.STDOUT if stream else modal.stream_type.StreamType.PIPE,
        bufsize=1 if stream else -1,
    )
    chunks: list[str] = []
    if stream:
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            chunks.append(line)
    else:
        chunks.append(proc.stdout.read())
    code = proc.wait()
    output = "".join(chunks)
    if code:
        detail = output[-3000:] if stream else (proc.stderr.read()[-3000:] or output[-3000:])
        raise RuntimeError(f"Command failed (exit {code}): {detail}")
    return output


def upload_raw_sources(
    volume: modal.Volume,
    echolake_root: Path,
    panw_root: Path,
    *,
    include_panw: bool,
) -> None:
    """Upload raw gzipped EchoLake and PANW files to the Modal practice volume."""
    uploads: list[tuple[Path, str]] = []
    for spec in DATASET_SPECS:
        local_path = echolake_root / spec.dataset_dir / "data" / spec.filename
        if not local_path.is_file():
            raise FileNotFoundError(f"Missing EchoLake file: {local_path}")
        remote_path = f"{RAW_VOLUME_PREFIX}/echolake/{spec.dataset_dir}/data/{spec.filename}"
        uploads.append((local_path, remote_path))
    if include_panw:
        for filename, _ in PANW_FILES:
            local_path = panw_root / filename
            if not local_path.is_file():
                raise FileNotFoundError(f"Missing PANW file: {local_path}")
            remote_path = f"{RAW_VOLUME_PREFIX}/panw/{filename}"
            uploads.append((local_path, remote_path))

    total_mb = sum(src.stat().st_size for src, _ in uploads) / (1024 * 1024)
    sys.stdout.write(f"Uploading {len(uploads)} raw files ({total_mb:.1f} MiB) to Modal volume...\n")
    sys.stdout.flush()
    with volume.batch_upload(force=True) as batch:
        for local_path, remote_path in uploads:
            batch.put_file(local_path, remote_path)


def _index_wait_and_verify_script() -> str:
    return """
import base64
import json
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

manifest = json.loads(Path("/tmp/staging/manifest.json").read_text())
expected = manifest["expected_counts"]
staging_root = Path("/tmp/staging")
ctx = ssl._create_unverified_context()
auth = base64.b64encode(b"admin:socbench123").decode("ascii")

def export_query(spl):
    form = urllib.parse.urlencode({
        "search": spl,
        "output_mode": "json",
        "earliest_time": "0",
        "latest_time": "+10y",
        "max_count": "0",
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://127.0.0.1:8089/services/search/jobs/export",
        data=form,
        headers={
            "Authorization": "Basic " + auth,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, context=ctx, timeout=180) as resp:
        text = resp.read().decode("utf-8", errors="replace")
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if "result" in obj and not obj.get("preview"):
            rows.append(obj["result"])
    return rows

def remaining_staged_files():
    return [
        p for p in staging_root.rglob("*")
        if p.is_file() and p.name != "manifest.json"
    ]

def poll_counts():
    observed = {}
    for idx in sorted(expected):
        rows = export_query(f"| tstats count where index={idx} by sourcetype")
        observed[idx] = {r["sourcetype"]: int(r["count"]) for r in rows}
    return observed

deadline = time.time() + 1800
while time.time() < deadline:
    left = remaining_staged_files()
    obs = poll_counts()
    totals = {idx: sum(obs.get(idx, {}).values()) for idx in sorted(expected)}
    exp_totals = {idx: sum(expected[idx].values()) for idx in sorted(expected)}
    sys.stdout.write(f"[poll] staged_left={len(left)} indexed={totals} expected={exp_totals}\\n")
    sys.stdout.flush()
    if not left and obs == expected:
        break
    time.sleep(10)
else:
    obs = poll_counts()
    raise SystemExit(f"Timed out waiting for indexing: observed={obs}, expected={expected}")

report = {}
mismatches = []
for idx in sorted(expected):
    rows = export_query(
        f"search index={idx} | stats count, min(_time) as min_t, max(_time) as max_t by sourcetype"
    )
    idx_report = {}
    for r in rows:
        st = r["sourcetype"]
        cnt = int(r["count"])
        idx_report[st] = {
            "count": cnt,
            "min_time": r.get("min_t"),
            "max_time": r.get("max_t"),
        }
    for st in sorted(set(expected[idx]) | set(idx_report)):
        exp_c = expected[idx].get(st, 0)
        obs_c = idx_report.get(st, {}).get("count", 0)
        if obs_c != exp_c:
            mismatches.append(f"{idx}/{st}: observed={obs_c}, expected={exp_c}")
        max_t = float(idx_report.get(st, {}).get("max_time") or 0)
        if max_t > 1795000000:
            mismatches.append(f"{idx}/{st}: max_time={max_t} looks like fallback wall-clock time")
    report[idx] = idx_report

spot_checks = [
    ("paws_xml_schtasks", "search index=paws sourcetype=XmlWinEventLog EventID=1 schtasks | head 5"),
    ("currentis_xml_lsass", "search index=currentis sourcetype=XmlWinEventLog EventID=10 TargetImage=*lsass.exe* | head 5"),
    ("cloud_ct_s3", "search index=cloud sourcetype=aws:cloudtrail eventName=GetObject | head 5"),
]
for label, spl in spot_checks:
    rows = export_query(spl)
    if not rows:
        mismatches.append(f"spot_check {label} returned 0 rows")

if mismatches:
    raise SystemExit("Verification mismatches: " + "; ".join(mismatches))

Path("/tmp/verified_report.json").write_text(json.dumps(report, indent=2))
sys.stdout.write("VERIFIED_REPORT=" + json.dumps(report) + "\\n")
sys.stdout.flush()
"""


def run_index(
    echolake_root: Path,
    panw_root: Path,
    *,
    panw_per_file: int,
    skip_upload: bool,
) -> dict[str, Any]:
    """Index EchoLake and PANW logs on a 16-vCPU Modal VM and archive to the practice volume."""
    started = time.monotonic()
    ensure_modal_context()
    app = modal.App.lookup(APP_NAME_MODAL, environment_name=ENVIRONMENT_NAME, create_if_missing=True)
    volume = modal.Volume.from_name(
        PRACTICE_VOLUME_NAME,
        environment_name=ENVIRONMENT_NAME,
        create_if_missing=True,
        version=2,
    )
    if not skip_upload:
        upload_raw_sources(volume, echolake_root, panw_root, include_panw=panw_per_file > 0)

    image = build_host_image()
    with modal.enable_output():
        box = modal.Sandbox.create(
            "dockerd",
            app=app,
            runtime="vm",
            image=image,
            volumes={"/practice": volume},
            cpu=16,
            memory=32768,
            timeout=7200,
            readiness_probe=modal.Probe.with_exec("docker", "info", interval_ms=1000),
        )
        sys.stdout.write(f"Indexing sandbox: {box.object_id}\n")
        sys.stdout.flush()
        try:
            box.wait_until_ready(timeout=240)
            exec_checked(box, "docker", "pull", SPLUNK_IMAGE, timeout=600, stream=True)

            exec_checked(
                box,
                "python3",
                "/opt/splunk_hunt/ingest.py",
                "stage",
                "--echolake-root",
                f"/practice{RAW_VOLUME_PREFIX}/echolake",
                "--panw-root",
                f"/practice{RAW_VOLUME_PREFIX}/panw",
                "--staging-root",
                "/tmp/staging",
                "--app-dir",
                f"/tmp/app/{APP_NAME}",
                "--panw-per-file",
                str(panw_per_file),
                "--workers",
                "14",
                "--container-staging-root",
                "/staging",
                timeout=600,
                stream=True,
            )

            index_server_conf = render_server_conf(
                free_license=False,
                enable_ssl=True,
                parallel_pipelines=4,
            )
            archive_server_conf = render_server_conf(
                free_license=True,
                enable_ssl=True,
            )
            box.filesystem.write_bytes(index_server_conf.encode("utf-8"), "/tmp/index-server.conf")
            box.filesystem.write_bytes(
                archive_server_conf.encode("utf-8"), "/tmp/archive-server.conf"
            )
            box.filesystem.write_bytes(
                _index_wait_and_verify_script().encode("utf-8"), "/tmp/verify_index.py"
            )

            start_script = (
                "set -euo pipefail\n"
                "mkdir -p /tmp/splunk-etc /tmp/splunk-var\n"
                f"docker run --rm --user root --entrypoint /bin/bash "
                f"-v /tmp/staging:/staging "
                f"-v /tmp/app/{APP_NAME}:/tmp/practice_app:ro "
                f"-v /tmp/index-server.conf:/tmp/index-server.conf:ro "
                f"-v /tmp/splunk-etc:/opt/splunk/etc "
                f"-v /tmp/splunk-var:/opt/splunk/var "
                f"{SPLUNK_IMAGE} -c '\n"
                "cp -a /opt/splunk-etc/. /opt/splunk/etc/\n"
                f"cp -a /tmp/practice_app /opt/splunk/etc/apps/{APP_NAME}\n"
                "mkdir -p /opt/splunk/etc/system/local\n"
                "cp /tmp/index-server.conf /opt/splunk/etc/system/local/server.conf\n"
                "chown -R splunk:splunk /opt/splunk/etc /opt/splunk/var /staging\n"
                "'\n"
                f"docker run -d --name splunk-indexer --user splunk --entrypoint /bin/bash "
                f"-p 127.0.0.1:8089:8089 "
                f"-v /tmp/staging:/staging "
                f"-v /tmp/splunk-etc:/opt/splunk/etc "
                f"-v /tmp/splunk-var:/opt/splunk/var "
                f"{SPLUNK_IMAGE} -c '\n"
                f"/opt/splunk/bin/splunk start --accept-license --answer-yes --no-prompt "
                f"--seed-passwd {LOCAL_REPLAY_PASSWORD}\n"
                "exec sleep infinity\n"
                "'\n"
                "for i in $(seq 1 120); do\n"
                f"  if curl -ksfu admin:{LOCAL_REPLAY_PASSWORD} "
                "https://127.0.0.1:8089/services/server/info >/dev/null 2>&1; then\n"
                "    echo 'Splunk indexer ready'\n"
                "    exit 0\n"
                "  fi\n"
                "  sleep 2\n"
                "done\n"
                "docker logs splunk-indexer | tail -n 80\n"
                "exit 1\n"
            )
            exec_checked(box, "bash", "-ec", start_script, timeout=360, stream=True)

            exec_checked(box, "python3", "/tmp/verify_index.py", timeout=2400, stream=True)

            index_list = " ".join(f"var/lib/splunk/{idx}" for idx in INDEX_NAMES)
            pack_script = (
                "set -euo pipefail\n"
                "docker exec --user splunk splunk-indexer /opt/splunk/bin/splunk stop\n"
                "docker rm -f splunk-indexer\n"
                f"rm -f /tmp/splunk-etc/apps/{APP_NAME}/local/inputs.conf\n"
                "cp /tmp/archive-server.conf /tmp/splunk-etc/system/local/server.conf\n"
                "mkdir -p /tmp/pack/etc/apps /tmp/pack/etc/system/local /tmp/pack/var/lib/splunk\n"
                f"cp -a /tmp/splunk-etc/apps/{APP_NAME} /tmp/pack/etc/apps/\n"
                "cp -a /tmp/splunk-etc/system/local/server.conf /tmp/pack/etc/system/local/\n"
                "if [ -f /tmp/splunk-etc/passwd ]; then cp -a /tmp/splunk-etc/passwd /tmp/pack/etc/; fi\n"
                "if [ -f /tmp/splunk-etc/auth/splunk.secret ]; then "
                "mkdir -p /tmp/pack/etc/auth && cp -a /tmp/splunk-etc/auth/splunk.secret /tmp/pack/etc/auth/; fi\n"
                + "".join(
                    f"cp -a /tmp/splunk-var/lib/splunk/{idx} /tmp/pack/var/lib/splunk/\n"
                    for idx in INDEX_NAMES
                )
                + f"mkdir -p /practice{Path(ARCHIVE_VOLUME_PATH).parent}\n"
                f"tar --numeric-owner -C /tmp/pack -cf - "
                f"etc/apps/{APP_NAME} etc/system/local/server.conf "
                f"$(cd /tmp/pack && for f in etc/passwd etc/auth/splunk.secret; do [ -f \"$f\" ] && echo \"$f\"; done) "
                f"{index_list} "
                f"| zstd -T0 -3 -f -o /practice{ARCHIVE_VOLUME_PATH}.tmp\n"
                f"mv /practice{ARCHIVE_VOLUME_PATH}.tmp /practice{ARCHIVE_VOLUME_PATH}\n"
                f"ls -lh /practice{ARCHIVE_VOLUME_PATH}\n"
                f"rm -rf /practice{RAW_VOLUME_PREFIX}\n"
                "sync\n"
            )
            exec_checked(box, "bash", "-ec", pack_script, timeout=900, stream=True)

            verified = json.loads(
                box.filesystem.read_bytes("/tmp/verified_report.json").decode("utf-8")
            )
            archive_size = int(
                exec_checked(box, "stat", "-c", "%s", f"/practice{ARCHIVE_VOLUME_PATH}").strip()
            )
            elapsed_sec = round(time.monotonic() - started, 1)
            summary = {
                "archive_path": ARCHIVE_VOLUME_PATH,
                "archive_bytes": archive_size,
                "panw_per_file": panw_per_file,
                "elapsed_sec": elapsed_sec,
                "verified_counts": verified,
            }
            box.filesystem.write_bytes(
                json.dumps(summary, indent=2).encode("utf-8"),
                f"/practice{MANIFEST_VOLUME_PATH}",
            )
            exec_checked(box, "sync")
            return summary
        finally:
            box.terminate(wait=True)


def _check_tunnel_auth(url: str, username: str, password: str) -> None:
    endpoint = f"{url.rstrip('/')}/services/server/info?output_mode=json"
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    for _ in range(30):
        try:
            authed_req = urllib.request.Request(
                endpoint,
                headers={"Authorization": f"Basic {token}"},
            )
            with urllib.request.urlopen(authed_req, timeout=15) as resp:
                if resp.status == 200:
                    break
        except Exception:
            time.sleep(2)
    else:
        raise RuntimeError(f"Splunk tunnel did not become ready at {endpoint}")

    unauthed_req = urllib.request.Request(endpoint)
    try:
        with urllib.request.urlopen(unauthed_req, timeout=15) as resp:
            if resp.status != 401:
                raise RuntimeError(f"Expected 401 without credentials; got HTTP {resp.status}")
    except urllib.error.HTTPError as err:
        if err.code != 401:
            raise RuntimeError(f"Expected 401 without credentials; got HTTP {err.code}") from err


def run_serve(state_path: Path, *, timeout_sec: int) -> dict[str, Any]:
    """Start an 8-vCPU / 16 GiB Splunk 9.1 serving sandbox backed by the pre-indexed archive."""
    if state_path.exists():
        raise FileExistsError(f"State file already exists (stop existing server first): {state_path}")
    ensure_modal_context()
    app = modal.App.lookup(APP_NAME_MODAL, environment_name=ENVIRONMENT_NAME, create_if_missing=True)
    volume = modal.Volume.from_name(
        PRACTICE_VOLUME_NAME,
        environment_name=ENVIRONMENT_NAME,
        create_if_missing=False,
        version=2,
    )
    image = build_host_image()
    password = "Pw" + secrets.token_hex(18)
    serve_server_conf = render_server_conf(free_license=False, enable_ssl=False)

    box = modal.Sandbox.create(
        "dockerd",
        app=app,
        runtime="vm",
        image=image,
        volumes={"/practice": volume},
        encrypted_ports=[8089],
        cpu=8,
        memory=16384,
        timeout=timeout_sec,
        readiness_probe=modal.Probe.with_exec("docker", "info", interval_ms=1000),
    )
    try:
        box.wait_until_ready(timeout=240)
        exec_checked(box, "docker", "pull", SPLUNK_IMAGE, timeout=600)
        box.filesystem.write_bytes(serve_server_conf.encode("utf-8"), "/tmp/serve-server.conf")
        box.filesystem.write_bytes(password.encode("utf-8"), "/tmp/splunk-serve-pw")

        boot_script = (
            "set -euo pipefail\n"
            "chmod 600 /tmp/splunk-serve-pw\n"
            f"test -s /practice{ARCHIVE_VOLUME_PATH}\n"
            "mkdir -p /tmp/splunk-etc /tmp/splunk-var /tmp/splunk-unpacked\n"
            f"zstd -dc /practice{ARCHIVE_VOLUME_PATH} | tar -xf - -C /tmp/splunk-unpacked\n"
            f"docker run --rm --user root --entrypoint /bin/bash "
            f"-v /tmp/splunk-unpacked:/tmp/splunk-unpacked:ro "
            f"-v /tmp/serve-server.conf:/tmp/serve-server.conf:ro "
            f"-v /tmp/splunk-etc:/opt/splunk/etc "
            f"-v /tmp/splunk-var:/opt/splunk/var "
            f"{SPLUNK_IMAGE} -c '\n"
            "cp -a /opt/splunk-etc/. /opt/splunk/etc/\n"
            "cp -a /tmp/splunk-unpacked/etc/. /opt/splunk/etc/\n"
            "cp -a /tmp/splunk-unpacked/var/. /opt/splunk/var/\n"
            "rm -f /opt/splunk/etc/passwd /opt/splunk/etc/auth/splunk.secret\n"
            "mkdir -p /opt/splunk/etc/system/local\n"
            "cp /tmp/serve-server.conf /opt/splunk/etc/system/local/server.conf\n"
            "chown -R splunk:splunk /opt/splunk/etc /opt/splunk/var\n"
            "'\n"
            "export PW=$(cat /tmp/splunk-serve-pw)\n"
            f"docker run -d --name splunk-serve --user splunk --entrypoint /bin/bash "
            f"-p 0.0.0.0:8089:8089 "
            f"-e PW "
            f"-v /tmp/splunk-etc:/opt/splunk/etc "
            f"-v /tmp/splunk-var:/opt/splunk/var "
            f"{SPLUNK_IMAGE} -c '\n"
            "/opt/splunk/bin/splunk start --accept-license --answer-yes --no-prompt "
            "--seed-passwd \"$PW\"\n"
            "exec sleep infinity\n"
            "'\n"
            "for i in $(seq 1 120); do\n"
            "  if curl -sfu \"admin:$PW\" http://127.0.0.1:8089/services/server/info >/dev/null 2>&1; then\n"
            "    exit 0\n"
            "  fi\n"
            "  sleep 2\n"
            "done\n"
            "docker logs splunk-serve | tail -n 80\n"
            "exit 1\n"
        )
        exec_checked(box, "bash", "-ec", boot_script, timeout=600)
        tunnel_url = box.tunnels()[8089].url
        _check_tunnel_auth(tunnel_url, "admin", password)

        payload = {
            "sandbox_id": box.object_id,
            "url": tunnel_url,
            "username": "admin",
            "password": password,
        }
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.chmod(state_path, 0o600)
        return payload
    except BaseException:
        box.terminate(wait=True)
        raise


def run_stop(state_path: Path) -> dict[str, Any]:
    """Terminate the running Splunk serving sandbox and remove its state file."""
    ensure_modal_context()
    payload = json.loads(state_path.read_text(encoding="utf-8"))
    sandbox_id = payload["sandbox_id"]
    modal.Sandbox.from_id(sandbox_id).terminate(wait=True)
    state_path.unlink(missing_ok=True)
    return {"stopped": sandbox_id}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pre-index and serve Splunk 9.1 on Modal")
    subparsers = parser.add_subparsers(dest="command", required=True)

    index_parser = subparsers.add_parser("index", help="Build pre-indexed splunk-indexes.tar.zst")
    index_parser.add_argument(
        "--echolake-root",
        type=Path,
        default=Path(
            "/Users/rigos/Documents/projects/whitecircle/incident-detective-data/sources/echolake-datasets/datasets"
        ),
    )
    index_parser.add_argument(
        "--panw-root",
        type=Path,
        default=Path(
            "/Users/rigos/Documents/projects/whitecircle/incident-detective-data/sources/panw-fw-samples"
        ),
    )
    index_parser.add_argument("--panw-per-file", type=int, default=DEFAULT_PANW_PER_FILE)
    index_parser.add_argument("--skip-upload", action="store_true")

    serve_parser = subparsers.add_parser("serve", help="Start serving pre-indexed Splunk on Modal")
    serve_parser.add_argument("--state", type=Path, required=True)
    serve_parser.add_argument("--timeout", type=int, default=14400)

    stop_parser = subparsers.add_parser("stop", help="Stop serving Splunk sandbox")
    stop_parser.add_argument("--state", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "index":
        result = run_index(
            args.echolake_root,
            args.panw_root,
            panw_per_file=args.panw_per_file,
            skip_upload=args.skip_upload,
        )
    elif args.command == "serve":
        result = run_serve(args.state, timeout_sec=args.timeout)
    else:
        result = run_stop(args.state)
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
