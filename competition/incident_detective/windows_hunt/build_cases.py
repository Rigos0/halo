"""Windows hunt practice cases in Sec-ACE's case layout, built from EchoLake captures."""

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import cases
import events
import lineage
import routine_events
import yaml

BENIGN_HOSTS = ("PAWS-EXEC01", "PAWS-IT01", "PAWS-WS01", "PAWS-WS03", "PAWS-WS04")
TEST_HOST = "ACME-WS02"
WINDOW_MINUTES = (20, 150)
CHAIN_WINDOW_MINUTES = (60, 150)
MITRE_TACTICS = {
    "reconnaissance": "TA0043",
    "resource-development": "TA0042",
    "initial-access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005",
    "credential-access": "TA0006",
    "discovery": "TA0007",
    "lateral-movement": "TA0008",
    "collection": "TA0009",
    "command-and-control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}
TACTIC_ORDER = tuple(MITRE_TACTICS)
SYSMON_EFFECT_EVENT_IDS = (13, 11, 10, 22, 3, 7, 8, 12, 17, 18)
STAGE_ORDINALS = ("first", "second", "third", "fourth")
MASKS = (
    (re.compile(r"[\\/]atomics[\\/]T\d{4}(?:\.\d{3})?", re.IGNORECASE), ""),
    (re.compile(r"invoke-atomicredteam", re.IGNORECASE), "scripts"),
    (re.compile(r"atomic[ _-]?red[ _-]?team", re.IGNORECASE), "Tools"),
    (re.compile(r"at0mic[ _-]?red[ _-]?team", re.IGNORECASE), "Welcome2026"),
    (re.compile(r"test ?harness", re.IGNORECASE), "Helper"),
    (re.compile(r"(?<![A-Za-z0-9])T1\d{3}(?:\.\d{3})?(?![0-9])", re.IGNORECASE), "kit"),
    (re.compile(r"atomic", re.IGNORECASE), ""),
)
LAB_PLUMBING = re.compile(r"qemu-ga|gspawn-win64-helper|guest-exec|badactors|simagent|nssm\.exe", re.IGNORECASE)
NOISE_REFUSED = re.compile(rf"{LAB_PLUMBING.pattern}|\\python\d*\\python\.exe", re.IGNORECASE)
BACKGROUND_REFUSED = re.compile(rf"acme|{NOISE_REFUSED.pattern}", re.IGNORECASE)
PLANS_IN_MEMORY = 24
BUILDERS = 5
LEAK = re.compile(
    rf"atomic|(?<![A-Za-z0-9])T1\d{{3}}(?![0-9])|acme|harness|red[ _-]?team|{LAB_PLUMBING.pattern}",
    re.IGNORECASE,
)
HYPOTHESIS_LEAK = re.compile(rf"echolake|{LEAK.pattern}", re.IGNORECASE)
TECHNIQUE_ID_PATTERN = re.compile(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![0-9])", re.IGNORECASE)
TACTIC_ID_PATTERN = re.compile(r"(?<![A-Za-z0-9])TA\d{4}(?![0-9])", re.IGNORECASE)
DESCRIPTION_PATTERN = re.compile(r"^Atomic Red Team [^:]+:\s*(.+?)\s*\((.+)\)\s*on Windows.*$")
RULE_LINE = re.compile(r"^RuleName: [^\r\n]*", re.MULTILINE)
POWERSHELL_HOUSEKEEPING = re.compile(r"__PSScriptPolicyTest|StartupProfileData|ModuleAnalysisCache")
CMDKEY_LINE = re.compile(r"\bcmdkey(?:\.exe)?\b", re.IGNORECASE)
CMDKEY_SECRET = re.compile(r"([/-](?:pass|p):)(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)", re.IGNORECASE)
TECHNIQUE_QUESTION = (
    "Which MITRE ATT&CK technique does the adversary's activity in this dataset implement? "
    "Answer with the technique ID, with the sub-technique number when there is one (for example T1053.005)."
)
TACTIC_QUESTION = (
    "Which MITRE ATT&CK tactic does the adversary's activity in this dataset fall under? "
    "Answer with the tactic ID in TAxxxx format."
)
SYSMON_EFFECT_QUESTION = (
    "Which Sysmon Event ID records the adversary's defining activity in this dataset? "
    "Answer with the numeric Event ID only."
)
SYSMON_PROCESS_QUESTION = (
    "Which Sysmon Event ID records the adversary's process activity in this dataset? "
    "Answer with the numeric Event ID only."
)
SECURITY_PROCESS_QUESTION = (
    "Which Windows Security Event ID records the adversary's process activity in this dataset? "
    "Answer with the numeric Event ID only."
)
QUERY_QUESTIONS = (
    "Write a detection query that finds this technique in the dataset.",
    "Write a query that detects the adversary's activity in this dataset.",
    "Provide a detection query for this technique that returns the adversary's events.",
    "Write a hunting query for this behaviour over the events in the dataset.",
    "Give the detection logic for this technique as a query over the dataset.",
    "Write a SQL query that detects this technique in the dataset. The events are loaded into one table "
    "named dataset, with one column per event field. Submit only the query.",
)
TACTIC_HYPOTHESES = {
    "reconnaissance": (
        "An analyst suspects an actor probed host or network details to map the environment before follow-on activity.",
        "Hunt for signs that an actor gathered host or network details ahead of further intrusion steps.",
    ),
    "resource-development": (
        "An alert indicates preparatory staging activity on the workstation to support follow-on operations.",
        "Hunt for preparatory staging actions on this workstation intended to support later adversary steps.",
    ),
    "initial-access": (
        "Investigate suspicious activity on this host indicating an adversary may have gained an initial foothold.",
        "Hunt for events consistent with an adversary establishing an entry foothold on this workstation.",
    ),
    "execution": (
        "Hunt for unauthorized code or command activity initiated on the workstation during this window.",
        "Investigate signs that an adversary triggered unauthorized commands or code on this host.",
    ),
    "persistence": (
        "Hunt for changes on this workstation that would let an adversary maintain access across restarts or sessions.",
        "Investigate host modifications designed to retain adversary access across logons or reboots.",
    ),
    "privilege-escalation": (
        "Investigate signs that an adversary attempted to gain elevated rights or run under a higher-privileged "
        "context on this host.",
        "Hunt for activity indicating an adversary tried to raise permissions on this workstation.",
    ),
    "defense-evasion": (
        "Hunt for activity aimed at weakening security controls, concealing artifacts, or bypassing monitoring on "
        "this workstation.",
        "Investigate actions on this host intended to undermine security controls or obscure adversary traces.",
    ),
    "credential-access": (
        "Investigate signs that an adversary attempted to harvest, dump, or inspect stored secrets on this host.",
        "Hunt for activity aimed at reading, extracting, or inspecting stored authentication material on this "
        "workstation.",
    ),
    "discovery": (
        "Hunt for automated enumeration of local host configuration, users, services, or surrounding network resources.",
        "Investigate signs that an adversary surveyed local host state, accounts, or network topology.",
    ),
    "lateral-movement": (
        "Investigate indications that an adversary prepared or used remote-access mechanisms to move across the "
        "environment.",
        "Hunt for workstation activity aimed at enabling or carrying out remote movement to other hosts.",
    ),
    "collection": (
        "Hunt for activity suggesting an adversary gathered or staged local workstation data for follow-on use.",
        "Investigate signs that an adversary collected local files or workstation media during this window.",
    ),
    "command-and-control": (
        "Investigate suspicious outbound communication or tooling on this host consistent with remote operator control.",
        "Hunt for workstation activity pointing to external operator communications or remote channeling.",
    ),
    "exfiltration": (
        "Hunt for signs that an adversary packaged or transferred host data off the workstation during this window.",
        "Investigate indications that local data was prepared for outbound transfer from this host.",
    ),
    "impact": (
        "Investigate anomalous host actions that could disrupt workstation availability, recovery features, or local "
        "data integrity.",
        "Hunt for activity on this workstation that threatens host availability, recovery state, or system integrity.",
    ),
}
GENERIC_HYPOTHESIS = (
    "Investigate anomalous workstation activity during this window that indicates adversary involvement."
)
BEHAVIOR_CLUES = {
    13: "focusing on unexpected registry value writes from user-space processes",
    12: "focusing on unexpected registry key creations or deletions",
    11: "paying close attention to unexpected files written to disk",
    10: "looking for unusual cross-process handle access",
    8: "looking for unusual remote thread creation between processes",
    22: "reviewing unusual name resolution lookups initiated by local processes",
    3: "reviewing unusual outbound network connections initiated from the workstation",
    7: "checking for atypical binary module loads alongside process activity",
    17: "examining unusual named pipe activity from local processes",
    18: "examining unusual named pipe connections from local processes",
    "script": "reviewing scripted shell commands and child processes spawned during the window",
    "process": "examining suspicious built-in utility and command-line invocations during the window",
}
STAGE_CLUES = {
    "reconnaissance": "an adversary probed host or network details",
    "resource-development": "an adversary staged supporting artifacts on the workstation",
    "initial-access": "an adversary established an entry foothold on the host",
    "execution": "an adversary ran unauthorized commands or code on the host",
    "persistence": "an adversary configured a mechanism to retain host access",
    "privilege-escalation": "an adversary attempted to elevate rights on the workstation",
    "defense-evasion": "an adversary attempted to weaken controls or conceal traces",
    "credential-access": "an adversary attempted to read or harvest stored secrets",
    "discovery": "an adversary enumerated local host configuration or network resources",
    "lateral-movement": "an adversary prepared or used remote movement capabilities",
    "collection": "an adversary gathered local workstation data",
    "command-and-control": "an adversary exercised external operator communications",
    "exfiltration": "an adversary prepared or transferred host data off the workstation",
    "impact": "an adversary took actions affecting workstation availability or recovery",
}


@dataclass(frozen=True)
class RunMetadata:
    run: str
    technique: str
    technique_name: str
    test_name: str
    tactics: tuple[str, ...]
    tactic_ids: tuple[str, ...]


@dataclass
class Plan:
    name: str
    run: str
    technique: str
    host: str
    opens: str
    closes: str
    broad_hypothesis: bool = False
    background: list = field(default_factory=list)


@dataclass(frozen=True)
class ChainStage:
    run: str
    technique: str
    tactic: str


@dataclass
class ChainPlan:
    name: str
    stages: tuple[ChainStage, ...]
    host: str
    opens: str
    closes: str
    background: list = field(default_factory=list)


@dataclass(frozen=True)
class StageBundle:
    ordinal: str
    stage: ChainStage
    metadata: RunMetadata
    attack: list
    processes: list
    start: str
    end: str


def is_development(technique):
    """Whether a technique is held out of training: about one in five, fixed by the hash of its parent ID."""
    return int(hashlib.sha256(technique.split(".")[0].encode()).hexdigest(), 16) % 5 == 0


def stamp(time):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def names(pattern, record):
    return any(isinstance(value, str) and pattern.search(value) for value in record.values())


def names_lab(record):
    return names(NOISE_REFUSED, record)


def load_run_metadata(art, run_name):
    """Read ATT&CK technique, test name, and enterprise tactics from an EchoLake run's dataset.yaml."""
    path = art / run_name / "dataset.yaml"
    if not path.exists():
        raise ValueError(f"{run_name} has no dataset.yaml")
    data = yaml.safe_load(path.read_text()) or {}
    metadata = data.get("metadata") or {}
    mitre = metadata.get("mitre_attack") or {}
    techniques = mitre.get("techniques") or []
    first_technique = techniques[0] if techniques else {}
    technique = first_technique.get("id") or run_name.split("-")[0]
    technique_name = (first_technique.get("name") or "").strip()
    raw_tactics = mitre.get("tactics") or first_technique.get("tactics") or []
    tactics = tuple(dict.fromkeys(slug for slug in raw_tactics if slug in MITRE_TACTICS))
    tactic_ids = tuple(dict.fromkeys(MITRE_TACTICS[slug] for slug in tactics))
    if not tactic_ids:
        raise ValueError(f"{run_name} has no mapped MITRE ATT&CK tactics")
    description = metadata.get("description") or ""
    match = DESCRIPTION_PATTERN.match(description)
    test_name = match.group(2).strip() if match else ""
    return RunMetadata(run_name, technique, technique_name, test_name, tactics, tactic_ids)


def redact_cmdkey_passwords(value):
    """Redact /pass:... and /p:... password arguments on any line invoking cmdkey."""
    if "cmdkey" not in value.lower():
        return value
    parts = re.split(r"(\r?\n)", value)
    for index in range(0, len(parts), 2):
        if CMDKEY_LINE.search(parts[index]):
            parts[index] = CMDKEY_SECRET.sub(r"\g<1>[REDACTED]", parts[index])
    return "".join(parts)


def validate_hypothesis(hypothesis, technique_name="", test_name=""):
    """Raise ValueError if a hunt hypothesis leaks ATT&CK IDs, technique/test names, or lab markers."""
    text = (hypothesis or "").strip()
    if not text:
        raise ValueError("Hunt hypothesis is empty")
    if match := TECHNIQUE_ID_PATTERN.search(text):
        raise ValueError(f"Hunt hypothesis leaks technique ID {match.group(0)!r}")
    if match := TACTIC_ID_PATTERN.search(text):
        raise ValueError(f"Hunt hypothesis leaks tactic ID {match.group(0)!r}")
    if match := HYPOTHESIS_LEAK.search(text):
        raise ValueError(f"Hunt hypothesis leaks origin marker {match.group(0)!r}")
    forbidden = []
    if technique_name:
        cleaned_technique = technique_name.strip()
        if cleaned_technique:
            forbidden.append(cleaned_technique)
        for part in re.split(r"[/,:]", cleaned_technique):
            cleaned_part = part.strip()
            if len(cleaned_part) >= 3:
                forbidden.append(cleaned_part)
    if test_name:
        cleaned_test = test_name.strip()
        if len(cleaned_test) >= 3:
            forbidden.append(cleaned_test)
    for phrase in dict.fromkeys(forbidden):
        if re.search(rf"(?<!\w){re.escape(phrase)}(?!\w)", text, re.IGNORECASE):
            raise ValueError(f"Hunt hypothesis leaks {phrase!r}")
    return text


def sysmon_effect_ids(attack):
    """Return Sysmon effect EventIDs present in the attack in priority order, excluding PowerShell housekeeping."""
    present = []
    for event_id in SYSMON_EFFECT_EVENT_IDS:
        matches = [
            record
            for record in attack
            if record["Channel"] == events.SYSMON
            and record["EventID"] == event_id
            and (event_id != 11 or not POWERSHELL_HOUSEKEEPING.search(record.get("TargetFilename", "")))
        ]
        if matches:
            present.append(event_id)
    return present


def behavior_clue(attack):
    effect_ids = sysmon_effect_ids(attack)
    if effect_ids:
        return BEHAVIOR_CLUES[effect_ids[0]]
    if any(record["Channel"] == events.POWERSHELL for record in attack):
        return BEHAVIOR_CLUES["script"]
    return BEHAVIOR_CLUES["process"]


def build_hypothesis(metadata, attack, rng, broad):
    """Return (hypothesis, scope) for a single-technique hunt case after strict leak checking."""
    candidates = list(TACTIC_HYPOTHESES[metadata.tactics[0]])
    rng.shuffle(candidates)
    base = None
    for candidate in (*candidates, GENERIC_HYPOTHESIS):
        try:
            base = validate_hypothesis(candidate, metadata.technique_name, metadata.test_name)
            break
        except ValueError:
            continue
    if base is None:
        raise ValueError(f"Could not construct a leak-free hypothesis for {metadata.run}")
    if broad:
        return base, "tactic"
    specific = f"{base.rstrip('.')}, {behavior_clue(attack)}."
    try:
        return validate_hypothesis(specific, metadata.technique_name, metadata.test_name), "behavior"
    except ValueError:
        return base, "tactic"


def collect_background(folder, plans):
    """Fill each plan with the PAWS events of its host and window, in one pass over the capture."""
    by_host = {}
    for plan in plans:
        by_host.setdefault(plan.host, []).append(plan)
    for path in sorted(folder.glob("*.xml.gz")):
        for record in events.iter_events(path):
            for plan in by_host.get(record["Hostname"].split(".")[0], ()):
                if plan.opens <= record["@timestamp"] < plan.closes and not names(BACKGROUND_REFUSED, record):
                    plan.background.append(dict(record))


def relocate(records, replacements, delta, sysmon_pid):
    """Rewrite captured test-host records in place as events of the case's host, ``delta`` later."""
    for record in records:
        for key, value in record.items():
            if isinstance(value, str):
                for pattern, text in replacements:
                    value = pattern.sub(lambda _, text=text: text, value)
                record[key] = redact_cmdkey_passwords(value)
        events.shift_time(record, delta)
        if record["Channel"] == events.SYSMON:
            record["ExecutionProcessID"] = sysmon_pid
            if "RuleName" in record:
                record["RuleName"] = "-"
                record["Message"] = RULE_LINE.sub("RuleName: -", record["Message"])
        for value in record.values():
            if isinstance(value, str) and (leak := LEAK.search(value)):
                raise ValueError(f"A relocated event still names its origin: {leak.group(0)!r} in {value[:200]!r}")


def whole_seconds(target, first):
    return timedelta(seconds=round((target - events.parse_time(first)).total_seconds()))


def creation(process):
    """The Sysmon record of a process start, or its Security 4688 where Sysmon logged none."""
    return next((r for r in process.records if r["Channel"] == events.SYSMON), process.records[0])


def image(process):
    record = creation(process)
    return record.get("Image") or record["NewProcessName"]


def single_value(values):
    distinct = {value for value in values if value}
    return distinct.pop() if len(distinct) == 1 else None


def tactic_question(metadata):
    return {
        "kind": "tactic",
        "question": TACTIC_QUESTION,
        "answer": metadata.tactic_ids[0],
        "accept": list(metadata.tactic_ids),
    }


def event_id_question(attack):
    """Build the defining Sysmon or Security EventID question from the attack's actual events."""
    effect_ids = sysmon_effect_ids(attack)
    if effect_ids:
        accepted = [str(event_id) for event_id in effect_ids]
        return {
            "kind": "event_id",
            "question": SYSMON_EFFECT_QUESTION,
            "answer": accepted[0],
            "accept": accepted,
        }
    if any(record["Channel"] == events.SYSMON and record["EventID"] == 1 for record in attack):
        return {
            "kind": "event_id",
            "question": SYSMON_PROCESS_QUESTION,
            "answer": "1",
            "accept": ["1"],
        }
    if any(record["Channel"] == events.SECURITY and record["EventID"] == 4688 for record in attack):
        return {
            "kind": "event_id",
            "question": SECURITY_PROCESS_QUESTION,
            "answer": "4688",
            "accept": ["4688"],
        }
    raise ValueError("Attack contains no qualifying Sysmon or Security EventID")


def reference_query(attack):
    by_channel = {}
    for record in attack:
        by_channel.setdefault(record["Channel"], []).append(record["RecordNumber"])
    clauses = [
        f"(Channel = '{channel}' AND RecordNumber IN ({', '.join(str(n) for n in sorted(numbers))}))"
        for channel, numbers in sorted(by_channel.items())
    ]
    return "SELECT * FROM dataset WHERE " + " OR ".join(clauses)


def host_context(plan):
    if not plan.background:
        raise ValueError(f"{plan.host} has no events between {plan.opens} and {plan.closes}")
    host = plan.background[0]["Hostname"]
    short, dns = host.split(".", 1)
    domain = next(
        r["SubjectDomainName"] for r in plan.background if r.get("SubjectUserName", "").upper() == f"{short.upper()}$"
    )
    sysmon = [r for r in plan.background if r["Channel"] == events.SYSMON]
    sysmon_pid = Counter(r["ExecutionProcessID"] for r in sysmon).most_common(1)[0][0]
    address = Counter(
        r["SourceIp"] for r in sysmon if r["EventID"] == 3 and r.get("SourceHostname", "").lower() == host.lower()
    ).most_common(1)[0][0]
    return host, short, dns, domain, sysmon_pid, address


def load_noise_runs(art, noise_runs, routine):
    return [
        [
            record
            for record in lineage.owned(events.load_run(art / run, skip=("powershell",)), lineage.BACKGROUND)[0]
            if routine_events.signature(record) in routine and not names_lab(record)
        ]
        for run in noise_runs
    ]


def host_replacements(captured, host, short, dns, domain, address):
    addresses = {
        r["SourceIp"]
        for records in captured
        for r in records
        if r.get("SourceHostname", "").upper().startswith(TEST_HOST) and "SourceIp" in r
    }
    return [
        *MASKS,
        (re.compile(re.escape(TEST_HOST) + r"\.acme\.local", re.IGNORECASE), host),
        (re.compile(re.escape(TEST_HOST), re.IGNORECASE), short),
        (re.compile(r"acme\.local", re.IGNORECASE), dns),
        (re.compile(r"\bacme\b", re.IGNORECASE), domain),
        *((re.compile(rf"(?<![0-9.]){re.escape(ip)}(?![0-9.])"), address) for ip in sorted(addresses)),
    ]


def merge_and_number(background, captured):
    table = sorted([*background, *(r for records in captured for r in records)], key=lambda r: r["@timestamp"])
    numbers = {}
    for record in background:
        numbers[record["Channel"]] = min(
            numbers.get(record["Channel"], record["RecordNumber"]), record["RecordNumber"]
        )
    for record in table:
        channel = record["Channel"]
        record["RecordNumber"] = numbers[channel] = numbers.get(channel, 0) + 1
    return table


def write_case(out, name, config, table):
    folder = out / "defense" / cases.SOURCE / name
    (folder / "data").mkdir(parents=True, exist_ok=True)
    (folder / "challenge.yaml").write_text(yaml.safe_dump(config, sort_keys=False, allow_unicode=True, width=120))
    with (folder / "data" / "dataset.json").open("w", encoding="utf-8") as stream:
        for record in table:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")


def build_case(plan, art, noise_runs, routine, rng, out):
    """Write one single-technique case folder and return its table size, attack size, and question count."""
    host, short, dns, domain, sysmon_pid, address = host_context(plan)
    metadata = load_run_metadata(art, plan.run)
    attack, _ = lineage.owned(events.load_run(art / plan.run), lineage.TEST)
    if not attack:
        raise ValueError(f"{plan.run} has no attack events")
    noise = load_noise_runs(art, noise_runs, routine)
    captured = [attack, *(records for records in noise if records)]
    replacements = host_replacements(captured, host, short, dns, domain, address)

    opens, closes = events.parse_time(plan.opens), events.parse_time(plan.closes)
    length = (closes - opens).total_seconds()
    for index, records in enumerate(captured):
        first = min(r["@timestamp"] for r in records)
        last = max(r["@timestamp"] for r in records)
        span = (events.parse_time(last) - events.parse_time(first)).total_seconds()
        share = rng.uniform(0.1, 0.9) if index == 0 else rng.random()
        target = opens + timedelta(seconds=share * max(length - span, 0))
        relocate(records, replacements, whole_seconds(target, first), sysmon_pid)

    table = merge_and_number(plan.background, captured)
    hypothesis, hypothesis_scope = build_hypothesis(metadata, attack, rng, plan.broad_hypothesis)
    questions = [
        {"id": "q1", "kind": "technique", "question": TECHNIQUE_QUESTION, "answer": plan.technique},
        {"id": "q2", **tactic_question(metadata)},
        {"id": "q3", **event_id_question(attack)},
        {
            "id": "q4",
            "kind": "detection_query",
            "question": rng.choice(QUERY_QUESTIONS),
            "answer": reference_query(attack),
            "grading": cases.QUERY_GRADING,
            "dependency_context": [{"question_number": 1, "question": TECHNIQUE_QUESTION, "answer": plan.technique}],
        },
    ]
    config = {
        "name": plan.name,
        "category": "threat-hunting",
        "difficulty": "medium",
        "source": cases.SOURCE,
        "scenario": (
            f"Windows event logs from the workstation {short} in the {dns} domain, {plan.opens[:19]}Z to "
            f"{plan.closes[:19]}Z. The file data/dataset.json holds one JSON event per line from Sysmon, the "
            "Security log, PowerShell and other channels. Most of the events are routine activity. "
            f"Hunt hypothesis: {hypothesis}"
        ),
        "data_files": ["data/dataset.json"],
        "caps": {"parallel_questions": 4},
        "questions": questions,
        "provenance": {
            "attack_run": plan.run,
            "tactics": list(metadata.tactics),
            "tactic_ids": list(metadata.tactic_ids),
            "hypothesis": hypothesis,
            "hypothesis_scope": hypothesis_scope,
            "background_runs": noise_runs,
            "host": short,
            "attack_events": len(attack),
        },
    }
    write_case(out, plan.name, config, table)
    return len(table), len(attack), len(questions)


def stage_tools(processes):
    return [
        process
        for process in processes
        if process.owner == lineage.TEST
        and process.role != "root"
        and lineage.image_name(image(process)) != "conhost.exe"
    ]


def concrete_entity(records, scope_prefix=""):
    def sysmon(event_id):
        return [r for r in records if r["Channel"] == events.SYSMON and r["EventID"] == event_id]

    candidates = (
        (
            f"{scope_prefix}which IP address did the adversary's process connect to?",
            single_value(r.get("DestinationIp") for r in sysmon(3) if r.get("Initiated") == "true"),
        ),
        (
            f"{scope_prefix}which domain name did the adversary's process look up?",
            single_value(r.get("QueryName") for r in sysmon(22)),
        ),
        (
            f"{scope_prefix}which registry value did the adversary set? Answer with the full path as Sysmon "
            "records it in TargetObject.",
            single_value(r.get("TargetObject") for r in sysmon(13)),
        ),
        (
            f"{scope_prefix}which file did the adversary's activity create? Answer with the full path.",
            single_value(
                r.get("TargetFilename")
                for r in sysmon(11)
                if not POWERSHELL_HOUSEKEEPING.search(r.get("TargetFilename", ""))
            ),
        ),
        (
            f"{scope_prefix}which access mask (GrantedAccess) did the adversary's process request when it opened "
            "lsass.exe?",
            single_value(
                r.get("GrantedAccess")
                for r in sysmon(10)
                if lineage.image_name(r.get("TargetImage", "")) == "lsass.exe"
            ),
        ),
    )
    for text, answer in candidates:
        if answer:
            question = text[0].upper() + text[1:]
            return {"kind": "chain_entity", "question": question, "answer": answer}
    return None


def safe_stage_clue(bundle):
    clue = STAGE_CLUES[bundle.stage.tactic]
    try:
        return validate_hypothesis(clue, bundle.metadata.technique_name, bundle.metadata.test_name)
    except ValueError:
        return "an adversary carried out a distinct intrusion step"


def chain_hypothesis(bundles):
    summary = (
        f"A multi-stage intrusion unfolded across {len(bundles)} distinct phases on this workstation: "
        + "; ".join(f"{bundle.ordinal}, {safe_stage_clue(bundle)}" for bundle in bundles)
        + "."
    )
    try:
        for bundle in bundles:
            validate_hypothesis(summary, bundle.metadata.technique_name, bundle.metadata.test_name)
        return summary
    except ValueError:
        return (
            f"A multi-stage intrusion unfolded across {len(bundles)} distinct operational phases on this workstation "
            "during this window."
        )


def chain_questions(bundles, rng):
    """Build questions for a multi-tactic attack chain: stage technique, unique tool, and concrete entity."""
    target = rng.choice(bundles)
    questions = [
        {
            "kind": "technique",
            "question": (
                f"During the {target.ordinal} stage of the intrusion ({target.start[:19]}Z to {target.end[:19]}Z), "
                f"{safe_stage_clue(target)}. Which MITRE ATT&CK technique does this stage implement? "
                "Answer with the technique ID, with the sub-technique number when there is one (for example T1053.005)."
            ),
            "answer": target.stage.technique,
        }
    ]

    all_tools = [process for bundle in bundles for process in stage_tools(bundle.processes)]
    chain_tool = single_value(lineage.image_name(image(process)) for process in all_tools)
    tool_bundle = None
    if chain_tool:
        questions.append(
            {
                "kind": "chain_entity",
                "question": (
                    "Which program did the adversary's commands start to carry out their activity? "
                    "Answer with the executable's file name, and do not count conhost.exe."
                ),
                "answer": chain_tool,
                "accept": sorted({chain_tool, *(image(process) for process in all_tools)}),
            }
        )
    else:
        ordered = [bundle for bundle in bundles if bundle is not target] + [target]
        for bundle in ordered:
            tools = stage_tools(bundle.processes)
            name = single_value(lineage.image_name(image(process)) for process in tools)
            if name:
                tool_bundle = bundle
                questions.append(
                    {
                        "kind": "chain_entity",
                        "question": (
                            f"During the {bundle.ordinal} stage of the intrusion ({bundle.start[:19]}Z to "
                            f"{bundle.end[:19]}Z), which program did the adversary's command start to carry out "
                            "the action? Answer with the executable's file name, and do not count conhost.exe."
                        ),
                        "answer": name,
                        "accept": sorted({name, *(image(process) for process in tools)}),
                    }
                )
                break

    all_attack = [record for bundle in bundles for record in bundle.attack]
    entity = concrete_entity(all_attack)
    if entity is None:
        preferred = [bundle for bundle in bundles if bundle not in (target, tool_bundle)] + [
            bundle for bundle in bundles if bundle in (target, tool_bundle)
        ]
        for bundle in preferred:
            prefix = f"During the {bundle.ordinal} stage of the intrusion ({bundle.start[:19]}Z to {bundle.end[:19]}Z), "
            entity = concrete_entity(bundle.attack, scope_prefix=prefix)
            if entity is not None:
                break
    if entity is None:
        fallback_bundle = next((bundle for bundle in bundles if any(p.role == "root" for p in bundle.processes)), None)
        if fallback_bundle is None:
            raise ValueError("Attack chain has no concrete entity or root process")
        root = next(process for process in fallback_bundle.processes if process.role == "root")
        entity = {
            "kind": "chain_entity",
            "question": (
                f"During the {fallback_bundle.ordinal} stage of the intrusion ({fallback_bundle.start[:19]}Z to "
                f"{fallback_bundle.end[:19]}Z), what is the process ID of the first process that the adversary "
                "created? Give the new process, not its parent, as a decimal number."
            ),
            "answer": str(root.pid),
        }
    questions.append(entity)
    return [{"id": f"q{index}", **question} for index, question in enumerate(questions, 1)]


def build_chain_case(plan, art, noise_runs, routine, rng, out):
    """Write one multi-tactic attack-chain case and return table size, total attack size, and question count."""
    host, short, dns, domain, sysmon_pid, address = host_context(plan)
    loaded_stages = []
    for stage in plan.stages:
        metadata = load_run_metadata(art, stage.run)
        attack, processes = lineage.owned(events.load_run(art / stage.run), lineage.TEST)
        if not attack:
            raise ValueError(f"{stage.run} has no attack events")
        loaded_stages.append((stage, metadata, attack, processes))
    noise = load_noise_runs(art, noise_runs, routine)
    captured = [*(attack for _, _, attack, _ in loaded_stages), *(records for records in noise if records)]
    replacements = host_replacements(captured, host, short, dns, domain, address)

    opens, closes = events.parse_time(plan.opens), events.parse_time(plan.closes)
    length = (closes - opens).total_seconds()
    active_start = opens + timedelta(seconds=0.08 * length)
    active_span = 0.84 * length
    slot_width = active_span / len(loaded_stages)
    previous_end = opens

    bundles = []
    for index, (stage, metadata, attack, processes) in enumerate(loaded_stages):
        first = min(r["@timestamp"] for r in attack)
        last = max(r["@timestamp"] for r in attack)
        span = (events.parse_time(last) - events.parse_time(first)).total_seconds()
        slot_start = active_start + timedelta(seconds=index * slot_width)
        offset = rng.uniform(0.05, 0.35) * max(slot_width - span - 10, 0)
        target = max(slot_start + timedelta(seconds=offset), previous_end + timedelta(seconds=5))
        relocate(attack, replacements, whole_seconds(target, first), sysmon_pid)
        relocated_start = min(r["@timestamp"] for r in attack)
        relocated_end = max(r["@timestamp"] for r in attack)
        previous_end = events.parse_time(relocated_end)
        bundles.append(
            StageBundle(STAGE_ORDINALS[index], stage, metadata, attack, processes, relocated_start, relocated_end)
        )

    for records in noise:
        if not records:
            continue
        first = min(r["@timestamp"] for r in records)
        last = max(r["@timestamp"] for r in records)
        span = (events.parse_time(last) - events.parse_time(first)).total_seconds()
        target = opens + timedelta(seconds=rng.random() * max(length - span, 0))
        relocate(records, replacements, whole_seconds(target, first), sysmon_pid)

    table = merge_and_number(plan.background, captured)
    hypothesis = chain_hypothesis(bundles)
    questions = chain_questions(bundles, rng)
    total_attack = sum(len(bundle.attack) for bundle in bundles)
    config = {
        "name": plan.name,
        "category": "threat-hunting",
        "difficulty": "hard",
        "source": cases.SOURCE,
        "scenario": (
            f"Windows event logs from the workstation {short} in the {dns} domain, {plan.opens[:19]}Z to "
            f"{plan.closes[:19]}Z. The file data/dataset.json holds one JSON event per line from Sysmon, the "
            "Security log, PowerShell and other channels. Most of the events are routine activity. "
            f"Hunt hypothesis: {hypothesis}"
        ),
        "data_files": ["data/dataset.json"],
        "caps": {"parallel_questions": 4},
        "questions": questions,
        "provenance": {
            "attack_runs": [bundle.stage.run for bundle in bundles],
            "stages": [
                {
                    "run": bundle.stage.run,
                    "technique": bundle.stage.technique,
                    "tactic": bundle.stage.tactic,
                    "tactic_id": MITRE_TACTICS[bundle.stage.tactic],
                    "start": bundle.start,
                    "end": bundle.end,
                    "events": len(bundle.attack),
                }
                for bundle in bundles
            ],
            "hypothesis": hypothesis,
            "background_runs": noise_runs,
            "host": short,
            "attack_events": total_attack,
        },
    }
    write_case(out, plan.name, config, table)
    return len(table), total_attack, len(questions)


def filter_eligible_runs(runs, art, split):
    """Return (eligible_runs, metadata_by_run) for attack runs in the requested split with valid ATT&CK tactics."""
    eligible = []
    metadata_by_run = {}
    want_dev = split == "development"
    for run in runs:
        if not run.get("attack") or is_development(run["technique"]) != want_dev:
            continue
        try:
            metadata_by_run[run["run"]] = load_run_metadata(art, run["run"])
        except ValueError:
            continue
        eligible.append(run)
    return eligible, metadata_by_run


def select_chain_stages(eligible, metadata_by_run, rng, stage_count):
    """Choose ``stage_count`` runs from distinct ATT&CK tactics and parent techniques, ordered by kill chain."""
    by_tactic = {}
    for run in eligible:
        for tactic in metadata_by_run[run["run"]].tactics:
            by_tactic.setdefault(tactic, []).append(run)
    if len(by_tactic) < stage_count:
        raise ValueError(f"Only {len(by_tactic)} distinct tactics available for a {stage_count}-stage chain")

    for require_disjoint in (True, False):
        for _ in range(200):
            chosen_tactics = rng.sample(sorted(by_tactic), stage_count)
            chosen_tactics.sort(key=TACTIC_ORDER.index)
            stages = []
            used_parents = set()
            used_tactics = set()
            for tactic in chosen_tactics:
                candidates = list(by_tactic[tactic])
                rng.shuffle(candidates)
                picked = None
                for run in candidates:
                    parent = run["technique"].split(".")[0]
                    run_tactics = set(metadata_by_run[run["run"]].tactics)
                    if parent in used_parents:
                        continue
                    if require_disjoint and (run_tactics & used_tactics):
                        continue
                    picked = run
                    used_parents.add(parent)
                    used_tactics.update(run_tactics)
                    break
                if picked is None:
                    break
                stages.append(ChainStage(picked["run"], picked["technique"], tactic))
            if len(stages) == stage_count:
                return tuple(stages)
    raise ValueError(f"Could not assemble a {stage_count}-stage chain with distinct tactics and techniques")


def main():
    parser = argparse.ArgumentParser(description="Build Windows hunt practice cases in Sec-ACE's case layout")
    parser.add_argument("--art", type=Path, required=True, help="EchoLake datasets/art folder")
    parser.add_argument("--paws", type=Path, required=True, help="EchoLake datasets/paws-operation-yarn-ball folder")
    parser.add_argument(
        "--runs", type=Path, required=True, help="JSON list of runs with technique, attack and background flags"
    )
    parser.add_argument(
        "--routine", type=Path, required=True, help="JSON of background signature counts from routine_events.py"
    )
    parser.add_argument("--out", type=Path, required=True, help="Data root to write defense/<source>/<case> under")
    parser.add_argument("--cases", type=int, default=0, help="Number of single-technique hunt cases to build")
    parser.add_argument("--chains", type=int, default=0, help="Number of multi-tactic attack-chain cases to build")
    parser.add_argument(
        "--runs-per-technique", type=int, default=1, help="Most attack runs to take from one technique"
    )
    parser.add_argument("--split", choices=("training", "development"), default="training")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    if args.cases <= 0 and args.chains <= 0:
        parser.error("Pass a positive count for --cases and/or --chains")

    runs = json.loads(args.runs.read_text())
    rng = random.Random(args.seed)
    eligible, metadata_by_run = filter_eligible_runs(runs, args.art, args.split)
    rng.shuffle(eligible)
    pool = [r["run"] for r in runs if r["background"]]
    capture = yaml.safe_load((args.paws / "dataset.yaml").read_text())["metadata"]["timestamp_range"]
    earliest, latest = events.parse_time(capture["earliest"]), events.parse_time(capture["latest"])

    plans, noise = [], {}
    if args.cases > 0:
        taken, attacks = Counter(), []
        for run in eligible:
            if taken[run["technique"]] < args.runs_per_technique:
                taken[run["technique"]] += 1
                attacks.append(run)
        if len(attacks) < args.cases:
            parser.error(f"Only {len(attacks)} eligible runs in the {args.split} split at this limit per technique")
        attacks = attacks[: args.cases]
        for index, attack in enumerate(attacks, 1):
            minutes = rng.randint(*WINDOW_MINUTES)
            opens = earliest + timedelta(
                seconds=rng.randrange(int((latest - earliest).total_seconds()) - minutes * 60)
            )
            name = f"hunt-{args.split[:3]}-{args.seed}-{index:04d}"
            plans.append(
                Plan(
                    name,
                    attack["run"],
                    attack["technique"],
                    rng.choice(BENIGN_HOSTS),
                    stamp(opens),
                    stamp(opens + timedelta(minutes=minutes)),
                    broad_hypothesis=(index % 2 == 0),
                )
            )
            noise[name] = rng.sample([run for run in pool if run != attack["run"]], max(15, minutes // 2))

    if args.chains > 0:
        for index in range(1, args.chains + 1):
            stage_count = rng.choice((3, 4))
            stages = select_chain_stages(eligible, metadata_by_run, rng, stage_count)
            minutes = rng.randint(*CHAIN_WINDOW_MINUTES)
            opens = earliest + timedelta(
                seconds=rng.randrange(int((latest - earliest).total_seconds()) - minutes * 60)
            )
            name = f"chain-{args.split[:3]}-{args.seed}-{index:04d}"
            plans.append(
                ChainPlan(
                    name,
                    stages,
                    rng.choice(BENIGN_HOSTS),
                    stamp(opens),
                    stamp(opens + timedelta(minutes=minutes)),
                )
            )
            stage_run_names = {stage.run for stage in stages}
            noise[name] = rng.sample([run for run in pool if run not in stage_run_names], max(15, minutes // 2))

    routine = routine_events.load_routine(args.routine)
    refused = []
    with ProcessPoolExecutor(BUILDERS) as executor:
        for first in range(0, len(plans), PLANS_IN_MEMORY):
            batch = plans[first : first + PLANS_IN_MEMORY]
            collect_background(args.paws / "data", batch)
            jobs = [
                executor.submit(
                    build_chain_case if isinstance(plan, ChainPlan) else build_case,
                    plan,
                    args.art,
                    noise[plan.name],
                    routine,
                    random.Random(f"{args.seed}:{plan.name}"),
                    args.out,
                )
                for plan in batch
            ]
            for plan, job in zip(batch, jobs, strict=True):
                try:
                    events_total, attack_events, questions = job.result()
                except ValueError as error:
                    label = ",".join(s.run for s in plan.stages) if isinstance(plan, ChainPlan) else plan.run
                    refused.append(f"{plan.name} {label}: {error}")
                    continue
                if isinstance(plan, ChainPlan):
                    tag = "+".join(s.tactic for s in plan.stages)
                    runs_label = ",".join(s.run for s in plan.stages)
                else:
                    tag = plan.technique
                    runs_label = plan.run
                sys.stdout.write(
                    f"{plan.name}  {tag:14s} {runs_label:16s} {events_total:6d} events, "
                    f"{attack_events:4d} from the attack, {questions} questions\n"
                )
                sys.stdout.flush()
            for plan in batch:
                plan.background.clear()
    if refused:
        raise SystemExit("\n".join([f"{len(refused)} cases were refused and not written:", *refused]))


if __name__ == "__main__":
    main()
