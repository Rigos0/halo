"""Which events of an Atomic Red Team capture belong to the test, its harness or the host's background."""

import re
from dataclasses import dataclass, field

from events import POWERSHELL, SECURITY, SYSMON

HARNESS = "harness"
TEST = "test"
BACKGROUND = "background"
UNKNOWN = "unknown"
EXECUTOR = re.compile(r'^"(?:powershell|cmd)\.exe" ', re.IGNORECASE)
HOST_APPLICATION = re.compile(r"Host Application = (.*?)\r?\n\s*Engine Version", re.DOTALL)
SESSION_CHATTER = {"hostname.exe", "whoami.exe", "conhost.exe"}


@dataclass
class Process:
    pid: int
    parent_pid: int | None
    started: str
    image: str
    command: str
    parent_image: str
    owner: str = BACKGROUND
    role: str = ""
    parent: "Process | None" = None
    records: list = field(default_factory=list)


def image_name(path):
    return (path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _number(text, base):
    try:
        return int(text, base)
    except (TypeError, ValueError):
        return None


def _creations(records):
    for record in records:
        if record["Channel"] == SECURITY and record["EventID"] == 4688:
            yield (
                record,
                _number(record.get("NewProcessId"), 16),
                _number(record.get("ProcessId"), 16),
                record.get("NewProcessName"),
                record.get("ParentProcessName"),
            )
        elif record["Channel"] == SYSMON and record["EventID"] == 1:
            yield (
                record,
                _number(record.get("ProcessId"), 10),
                _number(record.get("ParentProcessId"), 10),
                record.get("Image"),
                record.get("ParentImage"),
            )


def _event_pid(record):
    if record["Channel"] == SECURITY:
        key = (
            "NewProcessId" if record["EventID"] == 4688 else "ProcessId" if record["EventID"] in (4689, 4703) else None
        )
        return _number(record.get(key), 16) if key else None
    if record["Channel"] == SYSMON:
        return _number(record.get("SourceProcessId" if record["EventID"] in (8, 10) else "ProcessId"), 10)
    if record["Channel"] == POWERSHELL:
        return record["ExecutionProcessID"]
    return None


def classify(records):
    """Return (owners, processes): each record's owner in record order, and the process tree.

    A test root is the executor child that Invoke-AtomicTest starts from its interactive
    PowerShell session; the session, the guest-agent helper that opens it and their console
    chatter are harness. Security 4688 and Sysmon 1 of one process merge into one node.
    """
    by_pid = {}
    processes = []
    for record, pid, parent_pid, image, parent_image in sorted(
        _creations(records), key=lambda item: item[0]["@timestamp"]
    ):
        if pid is None:
            continue
        known = by_pid.setdefault(pid, [])
        twin = known[-1] if known else None
        if twin and image_name(twin.image) == image_name(image) and record["@timestamp"][:17] == twin.started[:17]:
            twin.command = twin.command or record.get("CommandLine") or ""
            twin.records.append(record)
            continue
        process = Process(
            pid, parent_pid, record["@timestamp"], image or "", record.get("CommandLine") or "", parent_image or ""
        )
        process.records.append(record)
        known.append(process)
        processes.append(process)

    def running(pid, when):
        found = None
        for process in by_pid.get(pid, ()):
            if process.started <= when or found is None:
                found = process
        return found

    for process in processes:
        name, parent_name = image_name(process.image), image_name(process.parent_image)
        parent = running(process.parent_pid, process.started) if process.parent_pid is not None else None
        process.parent = parent if parent is not process else None
        if name == "gspawn-win64-helper.exe" or parent_name == "qemu-ga.exe":
            process.owner, process.role = HARNESS, "helper"
        elif parent_name == "gspawn-win64-helper.exe":
            process.owner, process.role = HARNESS, "session" if name == "powershell.exe" else "chatter"
        elif process.parent is not None and process.parent.role == "session":
            if EXECUTOR.match(process.command):
                process.owner, process.role = TEST, "root"
            elif name in SESSION_CHATTER:
                process.owner, process.role = HARNESS, "chatter"
            else:
                process.owner, process.role = TEST, "descendant"
        elif process.parent is not None:
            process.owner = process.parent.owner
            process.role = "descendant" if process.owner == TEST else "chatter" if process.owner == HARNESS else ""
        elif EXECUTOR.match(process.command) and parent_name == "powershell.exe":
            process.owner, process.role = TEST, "root"
        elif parent_name == "powershell.exe" and name in ("hostname.exe", "whoami.exe"):
            process.owner, process.role = HARNESS, "chatter"

    host_application = {}
    for record in records:
        if record["Channel"] == POWERSHELL and record["EventID"] in (4100, 4103):
            match = HOST_APPLICATION.search(record.get("ContextInfo") or "")
            if match:
                host_application.setdefault(record["ExecutionProcessID"], match.group(1).strip())

    owners = []
    for record in records:
        pid = _event_pid(record)
        process = running(pid, record["@timestamp"]) if pid is not None else None
        if process is not None:
            owners.append(process.owner)
        elif record["Channel"] != POWERSHELL:
            owners.append(BACKGROUND)
        else:
            application = host_application.get(pid, "")
            if application.lower() in ("powershell.exe", "powershell"):
                owners.append(HARNESS)
            elif re.match(r"powershell(\.exe)? & \{", application, re.IGNORECASE):
                owners.append(TEST)
            else:
                owners.append(UNKNOWN)
    return owners, processes


def owned(records, owner):
    """Return (the records of one owner, the process tree) of a capture."""
    owners, processes = classify(records)
    return [record for record, who in zip(records, owners, strict=True) if who == owner], processes
