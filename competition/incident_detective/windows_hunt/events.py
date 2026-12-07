"""Windows events read from EchoLake's event XML and flattened to NXLog-style JSON records."""

import gzip
import html
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Security"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
# Windows event level -> NXLog (SeverityValue, Severity, EventType).
SEVERITY = {
    "0": (2, "INFO", "INFO"),
    "1": (5, "CRITICAL", "CRITICAL"),
    "2": (4, "ERROR", "ERROR"),
    "3": (3, "WARNING", "WARNING"),
    "4": (2, "INFO", "INFO"),
    "5": (1, "DEBUG", "VERBOSE"),
}
AUDIT_FAILURE = 0x0010000000000000
AUDIT_SUCCESS = 0x0020000000000000
WELL_KNOWN_ACCOUNTS = {
    "S-1-5-18": ("SYSTEM", "NT AUTHORITY"),
    "S-1-5-19": ("LOCAL SERVICE", "NT AUTHORITY"),
    "S-1-5-20": ("NETWORK SERVICE", "NT AUTHORITY"),
}
ENTITY = re.compile(r"&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);")
TIMESTAMP = re.compile(r"\b(\d{4}-\d{2}-\d{2})([ T])(\d{2}:\d{2}:\d{2})(\.\d+)?")


class _DoctypeGuard:
    """Raises before the parser sees a document type or entity declaration."""

    def __init__(self, stream):
        self.stream = stream
        self.tail = b""

    def read(self, size=-1):
        chunk = self.stream.read(size)
        if b"<!DOCTYPE" in (self.tail + chunk).upper() or b"<!ENTITY" in (self.tail + chunk).upper():
            raise ValueError("Event XML with a DOCTYPE or ENTITY declaration is refused")
        self.tail = chunk[-16:]
        return chunk


def unescape(value):
    """Undo the second XML escaping that EchoLake's export left in some field values."""
    return html.unescape(value) if ENTITY.search(value) else value


def parse_time(stamp):
    return datetime.fromisoformat(stamp).replace(tzinfo=UTC)


def flatten(element):
    """One <Event> as a flat record with the collector field names of an NXLog export."""
    system = element.find(NAMESPACE + "System")
    fields = {child.tag.removeprefix(NAMESPACE): child for child in system}
    keywords = int(fields["Keywords"].text, 16)
    severity_value, severity, event_type = SEVERITY[fields["Level"].text]
    if keywords & AUDIT_SUCCESS:
        event_type = "AUDIT_SUCCESS"
    elif keywords & AUDIT_FAILURE:
        event_type = "AUDIT_FAILURE"
    time = parse_time(fields["TimeCreated"].get("SystemTime"))
    record = {
        "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.") + f"{time.microsecond // 1000:03d}Z",
        "EventTime": time.strftime("%Y-%m-%d %H:%M:%S"),
        "Hostname": fields["Computer"].text,
        "Channel": fields["Channel"].text,
        "SourceName": fields["Provider"].get("Name"),
        "ProviderGuid": (fields["Provider"].get("Guid") or "").upper(),
        "EventID": int(fields["EventID"].text),
        "Version": int(fields["Version"].text),
        "Task": int(fields["Task"].text),
        "OpcodeValue": int(fields["Opcode"].text),
        "Keywords": keywords - (1 << 64) if keywords >> 63 else keywords,
        "SeverityValue": severity_value,
        "Severity": severity,
        "EventType": event_type,
        "RecordNumber": int(fields["EventRecordID"].text),
        "ExecutionProcessID": int(fields["Execution"].get("ProcessID")),
        "ThreadID": int(fields["Execution"].get("ThreadID")),
    }
    if not record["ProviderGuid"]:
        del record["ProviderGuid"]
    sid = fields["Security"].get("UserID") if "Security" in fields else None
    if sid:
        record["UserID"] = sid
        if sid in WELL_KNOWN_ACCOUNTS:
            record["AccountName"], record["Domain"] = WELL_KNOWN_ACCOUNTS[sid]
            record["AccountType"] = "User"
    message = element.find(f"{NAMESPACE}RenderingInfo/{NAMESPACE}Message")
    if message is not None and message.text:
        # The export indents every continuation line of the rendered message by two spaces.
        record["Message"] = unescape(message.text.replace("\n  ", "\n")).replace("\n", "\r\n")
        if record["Channel"] == SYSMON:
            record["Category"] = record["Message"].split("\r\n", 1)[0].rstrip(":")
    unnamed = 0
    for section in ("EventData", "UserData"):
        node = element.find(NAMESPACE + section)
        if node is None:
            continue
        for child in node.iter():
            if child is node or len(child):
                continue
            name = child.get("Name") if child.tag == NAMESPACE + "Data" else child.tag.rsplit("}", 1)[-1]
            if name is None:
                name = f"Data_{unnamed}"
                unnamed += 1
            if name == "EventType":
                record["EventTypeOrignal"] = record["EventType"]
            elif name in record:
                name = f"EventData_{name}"
            record[name] = unescape(child.text or "")
    record["EventReceivedTime"] = record["EventTime"]
    record["SourceModuleName"] = "eventlog"
    record["SourceModuleType"] = "im_msvistalog"
    return record


def iter_events(path):
    """Yield the flat record of every event in a gzipped <Events> document."""
    with gzip.open(path, "rb") as stream:
        depth = 0
        for action, element in ET.iterparse(_DoctypeGuard(stream), events=("start", "end")):
            if action == "start":
                depth += 1
                continue
            depth -= 1
            if depth == 1:
                if element.tag != NAMESPACE + "Event":
                    raise ValueError(f"{path} holds a {element.tag} element where an Event belongs")
                yield flatten(element)
                element.clear()


def load_run(folder, skip=()):
    """Return the records of every channel file of a capture folder, but for the channels named in ``skip``."""
    records = []
    for path in sorted((folder / "data").glob("*.xml.gz")):
        if path.name.split(".")[0] not in skip:
            records.extend(iter_events(path))
    return records


def shift_time(record, delta):
    """Move every timestamp in the record, its message included, by ``delta`` whole seconds."""
    if delta.microseconds:
        raise ValueError("Timestamps move by whole seconds so that their fractions stay as recorded")

    def moved(match):
        day, separator, clock, fraction = match.groups()
        stamp = datetime.strptime(f"{day} {clock}", "%Y-%m-%d %H:%M:%S") + delta
        return stamp.strftime(f"%Y-%m-%d{separator}%H:%M:%S") + (fraction or "")

    for key, value in record.items():
        if isinstance(value, str):
            record[key] = TIMESTAMP.sub(moved, value)
