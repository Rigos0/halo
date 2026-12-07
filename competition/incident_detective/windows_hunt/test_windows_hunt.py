import gzip
import importlib
import io
import json
import random
import re
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path

import build_cases
import cases
import codex_attempts
import events
import lineage
import replay_server
import routine_events
import training_rows
import yaml

EVENT = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}" />
    <EventID>13</EventID><Version>2</Version><Level>4</Level><Task>13</Task><Opcode>0</Opcode>
    <Keywords>0x8000000000000000</Keywords>
    <TimeCreated SystemTime="2026-03-13T20:34:50.543000Z" />
    <EventRecordID>685727</EventRecordID>
    <Execution ProcessID="3628" ThreadID="4356" />
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
    <Computer>ACME-WS02.acme.local</Computer>
    <Security UserID="S-1-5-18" />
  </System>
  <EventData>
    <Data Name="RuleName">technique_id=T1112,technique_name=Modify Registry</Data>
    <Data Name="EventType">SetValue</Data>
    <Data Name="UtcTime">2026-03-13 20:34:50.532</Data>
    <Data Name="ProcessId">24768</Data>
    <Data Name="Image">C:\\Windows\\system32\\reg.exe</Data>
    <Data Name="Details">a &amp;amp; b</Data>
  </EventData>
  <RenderingInfo Culture="en-US">
    <Message>Registry value set:
  RuleName: technique_id=T1112,technique_name=Modify Registry
  UtcTime: 2026-03-13 20:34:50.532</Message>
  </RenderingInfo>
</Event>"""


def creation(pid, parent, image, command, parent_image, second, channel=events.SYSMON):
    record = {"Channel": channel, "@timestamp": f"2026-03-13T20:00:{second:02d}.000Z"}
    if channel == events.SYSMON:
        record |= {"EventID": 1, "ProcessId": str(pid), "ParentProcessId": str(parent), "Image": image}
        record |= {"CommandLine": command, "ParentImage": parent_image}
    else:
        record |= {"EventID": 4688, "NewProcessId": hex(pid), "ProcessId": hex(parent), "NewProcessName": image}
        record |= {"CommandLine": command, "ParentProcessName": parent_image}
    return record


def sample_run():
    """A guest-agent session that starts one executor, which starts reg.exe; svchost runs beside it."""
    system = "C:\\Windows\\System32\\"
    powershell = system + "WindowsPowerShell\\v1.0\\powershell.exe"
    helper = "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe"
    return [
        creation(100, 50, helper, "gspawn powershell.exe", "C:\\Program Files\\Qemu-ga\\qemu-ga.exe", 1),
        creation(200, 100, powershell, "powershell.exe", helper, 2),
        creation(210, 200, system + "whoami.exe", "whoami.exe", powershell, 3),
        creation(300, 200, system + "cmd.exe", '"cmd.exe" /c reg add HKLM\\Run /v x', powershell, 4, events.SECURITY),
        creation(300, 200, system + "cmd.exe", '"cmd.exe" /c reg add HKLM\\Run /v x', powershell, 4),
        creation(310, 300, system + "conhost.exe", "conhost.exe 0xffffffff", system + "cmd.exe", 5),
        creation(320, 300, system + "reg.exe", "reg add HKLM\\Run /v x", system + "cmd.exe", 6),
        {
            "Channel": events.SYSMON,
            "EventID": 13,
            "@timestamp": "2026-03-13T20:00:07.000Z",
            "ProcessId": "320",
            "TargetObject": "HKLM\\Run\\x",
        },
        {"Channel": events.SECURITY, "EventID": 4689, "@timestamp": "2026-03-13T20:00:08.000Z", "ProcessId": "0x12c"},
        creation(900, 4, system + "svchost.exe", "svchost.exe -k netsvcs", system + "services.exe", 9),
        {"Channel": "Application", "EventID": 1, "@timestamp": "2026-03-13T20:00:09.500Z"},
    ]


def write_synthetic_art_run(root, run_name, technique, technique_name, test_name, tactics, xml_events):
    folder = root / run_name
    (folder / "data").mkdir(parents=True, exist_ok=True)
    metadata = {
        "metadata": {
            "name": f"art-{run_name}",
            "description": (
                f"Atomic Red Team {run_name}: {technique_name} ({test_name}) "
                "on Windows 11 Enterprise domain workstation."
            ),
            "mitre_attack": {
                "techniques": [{"id": technique, "name": technique_name, "tactics": list(tactics)}],
                "tactics": list(tactics),
            },
        }
    }
    (folder / "dataset.yaml").write_text(yaml.safe_dump(metadata, sort_keys=False))
    xml_body = '<?xml version="1.0" encoding="utf-8"?><Events>' + "".join(xml_events) + "</Events>"
    with gzip.open(folder / "data" / "sysmon.xml.gz", "wt", encoding="utf-8") as stream:
        stream.write(xml_body)


def sysmon_process_xml(record_id, timestamp, pid, parent_pid, image_path, command_line, parent_image):
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}" />'
        "<EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode>"
        "<Keywords>0x8000000000000000</Keywords>"
        f'<TimeCreated SystemTime="{timestamp}" />'
        f"<EventRecordID>{record_id}</EventRecordID>"
        '<Execution ProcessID="3628" ThreadID="4356" />'
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<Computer>ACME-WS02.acme.local</Computer>"
        '<Security UserID="S-1-5-18" />'
        "</System>"
        "<EventData>"
        '<Data Name="RuleName">-</Data>'
        f'<Data Name="UtcTime">{timestamp.replace("T", " ").rstrip("Z")}</Data>'
        f'<Data Name="ProcessId">{pid}</Data>'
        f'<Data Name="Image">{image_path}</Data>'
        f'<Data Name="CommandLine">{command_line}</Data>'
        f'<Data Name="ParentProcessId">{parent_pid}</Data>'
        f'<Data Name="ParentImage">{parent_image}</Data>'
        "</EventData>"
        '<RenderingInfo Culture="en-US"><Message>Process Create:\n  RuleName: -</Message></RenderingInfo>'
        "</Event>"
    )


def sysmon_effect_xml(record_id, event_id, timestamp, pid, extra_data):
    fields = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in extra_data.items())
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385f-c22a-43e0-bf4c-06f5698ffbd9}" />'
        f"<EventID>{event_id}</EventID><Version>2</Version><Level>4</Level><Task>{event_id}</Task><Opcode>0</Opcode>"
        "<Keywords>0x8000000000000000</Keywords>"
        f'<TimeCreated SystemTime="{timestamp}" />'
        f"<EventRecordID>{record_id}</EventRecordID>"
        '<Execution ProcessID="3628" ThreadID="4356" />'
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        "<Computer>ACME-WS02.acme.local</Computer>"
        '<Security UserID="S-1-5-18" />'
        "</System>"
        "<EventData>"
        '<Data Name="RuleName">-</Data>'
        f'<Data Name="UtcTime">{timestamp.replace("T", " ").rstrip("Z")}</Data>'
        f'<Data Name="ProcessId">{pid}</Data>'
        f"{fields}"
        "</EventData>"
        '<RenderingInfo Culture="en-US"><Message>Sysmon Event:\n  RuleName: -</Message></RenderingInfo>'
        "</Event>"
    )


def synthetic_background(host="PAWS-WS01.pawsitivevibes.local", short="PAWS-WS01", domain="PAWSITIVEVIBES"):
    return [
        {
            "@timestamp": "2026-03-18T10:00:01.000Z",
            "Hostname": host,
            "Channel": events.SECURITY,
            "EventID": 4624,
            "RecordNumber": 100,
            "SubjectUserName": f"{short}$",
            "SubjectDomainName": domain,
        },
        {
            "@timestamp": "2026-03-18T10:00:02.000Z",
            "Hostname": host,
            "Channel": events.SYSMON,
            "EventID": 3,
            "RecordNumber": 500,
            "ExecutionProcessID": 2968,
            "SourceHostname": host,
            "SourceIp": "10.20.30.40",
        },
    ]


class TestEvents(unittest.TestCase):
    def test_flatten_uses_collector_names_and_keeps_both_event_types(self):
        record = events.flatten(ET.fromstring(EVENT))
        self.assertEqual((record["EventID"], record["Hostname"]), (13, "ACME-WS02.acme.local"))
        self.assertEqual((record["RecordNumber"], record["ExecutionProcessID"]), (685727, 3628))
        self.assertEqual(record["Keywords"], -(2**63))
        self.assertEqual((record["EventType"], record["EventTypeOrignal"]), ("SetValue", "INFO"))
        self.assertEqual((record["AccountName"], record["Domain"]), ("SYSTEM", "NT AUTHORITY"))
        self.assertEqual(record["@timestamp"], "2026-03-13T20:34:50.543Z")
        self.assertEqual(record["Details"], "a & b")
        self.assertEqual(record["Category"], "Registry value set")
        self.assertEqual(
            record["Message"].split("\r\n")[1], "RuleName: technique_id=T1112,technique_name=Modify Registry"
        )

    def test_audit_keywords_set_the_event_type(self):
        audit = EVENT.replace("0x8000000000000000", "0x8020000000000000").replace("<Level>4", "<Level>0")
        self.assertEqual(events.flatten(ET.fromstring(audit))["EventTypeOrignal"], "AUDIT_SUCCESS")

    def test_a_document_type_declaration_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.xml.gz"
            with gzip.open(path, "wt") as stream:
                stream.write(f'<?xml version="1.0"?><!DOCTYPE Events [<!ENTITY x "y">]><Events>{EVENT}</Events>')
            with self.assertRaisesRegex(ValueError, "DOCTYPE"):
                list(events.iter_events(path))

    def test_shift_moves_every_timestamp_and_keeps_fractions(self):
        record = {
            "@timestamp": "2026-03-13T23:59:59.543Z",
            "UtcTime": "2026-03-13 23:59:59.532",
            "Message": "UtcTime: 2026-03-13 23:59:59.532\r\nProcessId: 24768",
            "EventID": 13,
        }
        events.shift_time(record, timedelta(days=4, seconds=2))
        self.assertEqual(record["@timestamp"], "2026-03-18T00:00:01.543Z")
        self.assertEqual(record["UtcTime"], "2026-03-18 00:00:01.532")
        self.assertEqual(record["Message"], "UtcTime: 2026-03-18 00:00:01.532\r\nProcessId: 24768")
        with self.assertRaisesRegex(ValueError, "whole seconds"):
            events.shift_time(record, timedelta(seconds=1.5))


class TestLineage(unittest.TestCase):
    def test_owners_follow_the_process_tree(self):
        owners, processes = lineage.classify(sample_run())
        harness, test, background = lineage.HARNESS, lineage.TEST, lineage.BACKGROUND
        self.assertEqual(
            owners, [harness, harness, harness, test, test, test, test, test, test, background, background]
        )
        roles = {process.pid: process.role for process in processes}
        self.assertEqual((roles[200], roles[300], roles[320]), ("session", "root", "descendant"))

    def test_the_two_records_of_one_process_start_merge(self):
        _, processes = lineage.classify(sample_run())
        root = [process for process in processes if process.pid == 300]
        self.assertEqual(len(root), 1)
        self.assertEqual({record["Channel"] for record in root[0].records}, {events.SECURITY, events.SYSMON})

    def test_an_executor_whose_session_started_before_the_capture_is_still_a_root(self):
        owners, processes = lineage.classify(sample_run()[3:])
        self.assertEqual(owners[0], lineage.TEST)
        self.assertEqual(processes[0].role, "root")


class TestCases(unittest.TestCase):
    def replacements(self):
        return [
            *build_cases.MASKS,
            (re.compile(r"ACME-WS02\.acme\.local", re.IGNORECASE), "PAWS-WS01.pawsitivevibes.local"),
            (re.compile(r"\bacme\b", re.IGNORECASE), "PAWSITIVEVIBES"),
        ]

    def test_mitre_tactics_pins_all_fourteen_enterprise_tactics(self):
        expected = {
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
        self.assertEqual(len(build_cases.MITRE_TACTICS), 14)
        self.assertEqual(build_cases.MITRE_TACTICS, expected)

    def test_hypothesis_leak_filter_refuses_ids_and_names(self):
        clean = "Hunt for changes on this workstation that would let an adversary maintain access across restarts."
        self.assertEqual(build_cases.validate_hypothesis(clean, "Scheduled Task", "Scheduled Task Startup"), clean)
        with self.assertRaisesRegex(ValueError, "technique ID"):
            build_cases.validate_hypothesis("Investigate T1053.005 persistence on this host.")
        with self.assertRaisesRegex(ValueError, "tactic ID"):
            build_cases.validate_hypothesis("Investigate TA0003 activity on this host.")
        with self.assertRaisesRegex(ValueError, "Scheduled Task"):
            build_cases.validate_hypothesis("Look for a malicious Scheduled Task on the host.", "Scheduled Task")
        with self.assertRaisesRegex(ValueError, "Reg Key Run"):
            build_cases.validate_hypothesis("Check for Reg Key Run activity.", "Registry Run Keys", "Reg Key Run")
        with self.assertRaisesRegex(ValueError, "origin marker"):
            build_cases.validate_hypothesis("Investigate Atomic Red Team artifacts on the host.")

    def test_relocation_masks_the_harness_the_technique_and_the_host(self):
        record = events.flatten(ET.fromstring(EVENT))
        record["TargetFilename"] = "C:\\AtomicRedTeam\\atomics\\T1546.011\\bin\\AtomicShimx86.sdb"
        record["CommandLine"] = "net user Operator$ At0micRedTeam! /add & . C:\\src\\InstallUtilTestHarness.ps1"
        record["SubjectDomainName"] = "ACME"
        build_cases.relocate([record], self.replacements(), timedelta(days=5), 2968)
        self.assertEqual(record["TargetFilename"], "C:\\Tools\\bin\\Shimx86.sdb")
        self.assertEqual(
            record["CommandLine"], "net user Operator$ Welcome2026! /add & . C:\\src\\InstallUtilHelper.ps1"
        )
        self.assertEqual(
            (record["Hostname"], record["SubjectDomainName"]), ("PAWS-WS01.pawsitivevibes.local", "PAWSITIVEVIBES")
        )
        self.assertEqual((record["RuleName"], record["ExecutionProcessID"]), ("-", 2968))
        self.assertEqual(record["Message"].split("\r\n")[1:], ["RuleName: -", "UtcTime: 2026-03-18 20:34:50.532"])

    def test_relocation_redacts_cmdkey_passwords_only(self):
        record = events.flatten(ET.fromstring(EVENT))
        record["CommandLine"] = 'cmdkey /add:10.0.0.5 /user:admin /pass:"My Secret 123"'
        record["ParentCommandLine"] = "cmdkey.exe /generic:TERMSRV/host /u:bob /p:S3cr3t!"
        record["Details"] = "forfiles /p:C:\\Windows\\Temp /c cmd.exe"
        record["Message"] = (
            "Process Create:\r\n"
            "RuleName: -\r\n"
            "UtcTime: 2026-03-13 20:34:50.532\r\n"
            "CommandLine: cmdkey /add:srv01 /u:svc /pass:TopSecret99"
        )
        build_cases.relocate([record], self.replacements(), timedelta(days=1), 2968)
        self.assertEqual(record["CommandLine"], "cmdkey /add:10.0.0.5 /user:admin /pass:[REDACTED]")
        self.assertEqual(record["ParentCommandLine"], "cmdkey.exe /generic:TERMSRV/host /u:bob /p:[REDACTED]")
        self.assertEqual(record["Details"], "forfiles /p:C:\\Windows\\Temp /c cmd.exe")
        self.assertIn("CommandLine: cmdkey /add:srv01 /u:svc /pass:[REDACTED]", record["Message"])

    def test_relocation_refuses_a_record_that_still_names_its_origin(self):
        record = events.flatten(ET.fromstring(EVENT))
        record["Details"] = "\\\\acmefiles\\share"
        with self.assertRaisesRegex(ValueError, "still names its origin"):
            build_cases.relocate([record], self.replacements(), timedelta(days=5), 2968)

    def test_a_signature_drops_what_differs_between_occurrences(self):
        first = {"Channel": events.SYSMON, "EventID": 13, "Image": "C:\\Windows\\System32\\svchost.exe"}
        second = dict(first)
        first["TargetObject"] = "HKLM\\System\\Services\\W32Time\\Config\\Status\\Sample17"
        second["TargetObject"] = "HKLM\\System\\Services\\W32Time\\Config\\Status\\Sample204"
        self.assertEqual(routine_events.signature(first), routine_events.signature(second))
        second["Image"] = "C:\\Windows\\System32\\reg.exe"
        self.assertNotEqual(routine_events.signature(first), routine_events.signature(second))

    def test_lab_services_are_recognised_in_any_field(self):
        self.assertTrue(build_cases.names_lab({"Message": "Rotated output file for service BadActorsSimAgent"}))
        self.assertTrue(build_cases.names_lab({"ParentProcessName": "C:\\Program Files\\Python312\\python.exe"}))

    def test_guest_agent_records_are_recognised_in_any_field(self):
        self.assertTrue(build_cases.names_lab({"Message": 'guest-exec called: "powershell.exe"', "EventID": 1}))
        self.assertTrue(build_cases.names_lab({"ProcessName": "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe"}))
        self.assertFalse(build_cases.names_lab({"Image": "C:\\Windows\\System32\\cmd.exe", "EventID": 1}))

    def test_event_id_question_handles_rich_sysmon_and_process_only_runs(self):
        rich = [
            {"Channel": events.SYSMON, "EventID": 1},
            {"Channel": events.SYSMON, "EventID": 11, "TargetFilename": "C:\\Temp\\__PSScriptPolicyTest_1.ps1"},
            {"Channel": events.SYSMON, "EventID": 11, "TargetFilename": "C:\\Temp\\payload.bin"},
            {"Channel": events.SYSMON, "EventID": 13, "TargetObject": "HKLM\\Run\\x"},
            {"Channel": events.SYSMON, "EventID": 3, "DestinationIp": "198.51.100.7"},
        ]
        asked_rich = build_cases.event_id_question(rich)
        self.assertEqual(asked_rich["kind"], "event_id")
        self.assertIn("Sysmon", asked_rich["question"])
        self.assertEqual(asked_rich["answer"], "13")
        self.assertEqual(asked_rich["accept"], ["13", "11", "3"])

        housekeeping_only = [
            {"Channel": events.SYSMON, "EventID": 1},
            {"Channel": events.SYSMON, "EventID": 11, "TargetFilename": "C:\\Temp\\StartupProfileData-Interactive"},
        ]
        asked_sysmon_process = build_cases.event_id_question(housekeeping_only)
        self.assertIn("Sysmon", asked_sysmon_process["question"])
        self.assertEqual(asked_sysmon_process["answer"], "1")
        self.assertEqual(asked_sysmon_process["accept"], ["1"])

        security_only = [
            {"Channel": events.SECURITY, "EventID": 4688},
            {"Channel": events.SECURITY, "EventID": 4689},
        ]
        asked_security_process = build_cases.event_id_question(security_only)
        self.assertIn("Security", asked_security_process["question"])
        self.assertEqual(asked_security_process["answer"], "4688")
        self.assertEqual(asked_security_process["accept"], ["4688"])

    def test_tactic_question_and_reference_query(self):
        records = sample_run()
        attack, _ = lineage.owned(records, lineage.TEST)
        metadata = build_cases.RunMetadata(
            "T1053.005-1",
            "T1053.005",
            "Scheduled Task",
            "Scheduled Task Startup Script",
            ("execution", "persistence", "privilege-escalation"),
            ("TA0002", "TA0003", "TA0004"),
        )
        tactic = build_cases.tactic_question(metadata)
        self.assertEqual((tactic["kind"], tactic["answer"]), ("tactic", "TA0002"))
        self.assertEqual(tactic["accept"], ["TA0002", "TA0003", "TA0004"])
        for number, record in enumerate(attack, start=40):
            record["RecordNumber"] = number
        self.assertEqual(
            build_cases.reference_query(attack),
            "SELECT * FROM dataset WHERE (Channel = 'Microsoft-Windows-Sysmon/Operational' AND RecordNumber IN "
            "(41, 42, 43, 44)) OR (Channel = 'Security' AND RecordNumber IN (40, 45))",
        )

    def test_attack_chain_case_builds_three_distinct_tactics_in_order(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            art = root / "art"
            out = root / "out"
            powershell = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
            cmd = "C:\\Windows\\System32\\cmd.exe"
            write_synthetic_art_run(
                art,
                "T1059.003-1",
                "T1059.003",
                "Windows Command Shell",
                "Command Execution Test",
                ("execution",),
                [
                    sysmon_process_xml(1, "2026-03-13T10:00:01.000Z", 300, 200, cmd, '"cmd.exe" /c whoami', powershell),
                    sysmon_process_xml(
                        2, "2026-03-13T10:00:02.000Z", 310, 300, "C:\\Windows\\System32\\whoami.exe", "whoami", cmd
                    ),
                ],
            )
            write_synthetic_art_run(
                art,
                "T1547.001-1",
                "T1547.001",
                "Registry Run Keys",
                "Reg Key Run",
                ("persistence",),
                [
                    sysmon_process_xml(1, "2026-03-13T10:00:01.000Z", 400, 200, cmd, '"cmd.exe" /c reg add', powershell),
                    sysmon_process_xml(
                        2, "2026-03-13T10:00:02.000Z", 410, 400, "C:\\Windows\\System32\\reg.exe", "reg add", cmd
                    ),
                    sysmon_effect_xml(3, 13, "2026-03-13T10:00:03.000Z", 410, {"TargetObject": "HKLM\\Run\\Updater"}),
                ],
            )
            write_synthetic_art_run(
                art,
                "T1003.005-1",
                "T1003.005",
                "Cached Domain Credentials",
                "Cached Credential Dump",
                ("credential-access",),
                [
                    sysmon_process_xml(1, "2026-03-13T10:00:01.000Z", 500, 200, cmd, '"cmd.exe" /c cmdkey', powershell),
                    sysmon_process_xml(
                        2,
                        "2026-03-13T10:00:02.000Z",
                        510,
                        500,
                        "C:\\Windows\\System32\\cmdkey.exe",
                        "cmdkey /add:srv /u:admin /pass:Secret123",
                        cmd,
                    ),
                ],
            )
            runs = [
                {"run": "T1059.003-1", "technique": "T1059.003", "attack": True, "background": False},
                {"run": "T1547.001-1", "technique": "T1547.001", "attack": True, "background": False},
                {"run": "T1003.005-1", "technique": "T1003.005", "attack": True, "background": False},
            ]
            metadata_by_run = {r["run"]: build_cases.load_run_metadata(art, r["run"]) for r in runs}
            stages = build_cases.select_chain_stages(runs, metadata_by_run, random.Random(7), 3)
            self.assertEqual([s.tactic for s in stages], ["execution", "persistence", "credential-access"])
            plan = build_cases.ChainPlan(
                "chain-tra-7-0001",
                stages,
                "PAWS-WS01",
                "2026-03-18T10:00:00.000Z",
                "2026-03-18T11:30:00.000Z",
                background=synthetic_background(),
            )
            table_size, attack_total, question_count = build_cases.build_chain_case(
                plan, art, [], set(), random.Random(7), out
            )
            self.assertEqual((table_size, attack_total, question_count), (9, 7, 3))
            case_dir = out / "defense" / cases.SOURCE / "chain-tra-7-0001"
            config = yaml.safe_load((case_dir / "challenge.yaml").read_text())
            self.assertEqual(config["provenance"]["attack_events"], 7)
            stage_starts = [stage["start"] for stage in config["provenance"]["stages"]]
            self.assertEqual(stage_starts, sorted(stage_starts))
            kinds = [question["kind"] for question in config["questions"]]
            self.assertEqual(kinds, ["technique", "chain_entity", "chain_entity"])
            self.assertEqual(config["questions"][2]["answer"], "HKLM\\Run\\Updater")
            dataset_text = (case_dir / "data" / "dataset.json").read_text()
            self.assertNotIn("Secret123", dataset_text)
            self.assertIn("/pass:[REDACTED]", dataset_text)

    def test_sub_techniques_stay_on_one_side_of_the_split(self):
        self.assertEqual(build_cases.is_development("T1003.001"), build_cases.is_development("T1003"))
        sides = {build_cases.is_development(f"T{number}") for number in range(1001, 1101)}
        self.assertEqual(sides, {True, False})


class TestGradesReport(unittest.TestCase):
    def test_report_breaks_out_totals_by_exact_question_kind(self):
        class FakeMultiQuestion:
            def grade(self, config, submitted):
                per_item = {}
                for question in config["questions"]:
                    given = submitted.get(question["id"], "")
                    per_item[question["id"]] = {
                        "submitted": given,
                        "correct": given == question["answer"],
                        "details": "(10/10 result rows hit)" if question.get("grading") == cases.QUERY_GRADING else "ok",
                    }
                return types.SimpleNamespace(per_item=per_item)

        infra_mod = types.ModuleType("infra")
        scoring_mod = types.ModuleType("infra.scoring")
        mq_mod = types.ModuleType("infra.scoring.multi_question")
        mq_mod.MultiQuestion = FakeMultiQuestion
        previous = {
            name: sys.modules.get(name)
            for name in ("infra", "infra.scoring", "infra.scoring.multi_question", "grades")
        }
        try:
            sys.modules["infra"] = infra_mod
            sys.modules["infra.scoring"] = scoring_mod
            sys.modules["infra.scoring.multi_question"] = mq_mod
            sys.modules.pop("grades", None)
            grades = importlib.import_module("grades")
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                case_dir = root / "defense" / cases.SOURCE / "hunt-1"
                case_dir.mkdir(parents=True)
                config = {
                    "name": "hunt-1",
                    "questions": [
                        {"id": "q1", "kind": "technique", "answer": "T1112"},
                        {"id": "q2", "kind": "tactic", "answer": "TA0005"},
                        {"id": "q3", "kind": "event_id", "answer": "13"},
                        {"id": "q4", "kind": "detection_query", "answer": "SELECT 1", "grading": cases.QUERY_GRADING},
                        {"id": "q5", "kind": "chain_entity", "answer": "reg.exe"},
                    ],
                }
                (case_dir / "challenge.yaml").write_text(yaml.safe_dump(config))
                answers = {
                    f"defense/{cases.SOURCE}/hunt-1": {
                        "q1": "T1112",
                        "q2": "TA0005",
                        "q3": "13",
                        "q4": "SELECT 1",
                        "q5": "reg.exe",
                    }
                }
                buffer = io.StringIO()
                with redirect_stdout(buffer):
                    grades.report(root, answers)
                output = buffer.getvalue()
                summary_lines = [line for line in output.splitlines() if not line.startswith("{")]
                for kind in ("technique", "tactic", "event_id", "detection_query", "chain_entity"):
                    self.assertIn(f"{kind}: 1/1 correct", output)
                self.assertFalse(any(line.startswith("entity: ") for line in summary_lines))
        finally:
            for name, module in previous.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module


class TestAttempts(unittest.TestCase):
    def test_steps_pair_each_command_with_what_was_written_before_it(self):
        stream = [
            {"type": "item.completed", "item": {"type": "agent_message", "text": "**Thought**: count the events."}},
            {"type": "item.started", "item": {"type": "command_execution", "command": "ignored"}},
            {
                "type": "item.completed",
                "item": {
                    "type": "command_execution",
                    "command": "/bin/zsh -lc \"wc -l data/dataset.json | awk '{print $1}'\"",
                    "aggregated_output": "8672\n",
                    "exit_code": 0,
                },
            },
            {"type": "item.completed", "item": {"type": "agent_message", "text": '{"answer": "8672"}'}},
            {"type": "turn.completed", "usage": {"output_tokens": 12}},
        ]
        steps, usage = codex_attempts.read_steps("banner\n" + "\n".join(json.dumps(event) for event in stream))
        self.assertEqual(
            steps,
            [
                {
                    "thought": "**Thought**: count the events.",
                    "command": "wc -l data/dataset.json | awk '{print $1}'",
                    "output": "8672\n",
                    "exit_code": 0,
                }
            ],
        )
        self.assertEqual(usage, {"output_tokens": 12})

    def test_an_attempt_has_a_defect_when_the_harness_would_show_less_or_a_command_fails(self):
        step = {"thought": "**Thought**: count.", "command": "wc -l data/dataset.json", "output": "8672\n"}
        step["exit_code"] = 0
        self.assertIsNone(codex_attempts.find_defect([step]))
        self.assertEqual(
            codex_attempts.find_defect([step | {"thought": ""}]), "it ran command 1 without a note before it."
        )
        self.assertEqual(codex_attempts.find_defect([]), "it answered without running a command.")
        self.assertEqual(
            codex_attempts.find_defect([step, step | {"exit_code": 2}]), "its command 2 exited with status 2."
        )
        long = step | {"output": "x" * codex_attempts.VISIBLE_CHARACTERS}
        self.assertRegex(codex_attempts.find_defect([long]), r"^its command 1 and the output were 5,523 characters")

    def replay(self, folder):
        case = folder / "defense" / cases.SOURCE / "hunt-1"
        case.mkdir(parents=True)
        config = {"scenario": "Logs of PAWS-WS01, one night.", "questions": [{"id": "q1"}, {"id": "q2"}]}
        (case / "challenge.yaml").write_text(yaml.safe_dump(config))
        attempt = {
            "steps": [{"thought": "**Thought**: count.", "command": "wc -l data/dataset.json ./data/dataset.json"}],
            "closing": "**Reflection**: one event.",
            "answer": "1",
        }
        (folder / "attempts" / "hunt-1" / "q2").mkdir(parents=True)
        (folder / "attempts" / "hunt-1" / "q2" / "attempt.json").write_text(json.dumps(attempt))
        return replay_server.Replay(folder, folder / "attempts", folder / "log.jsonl")

    def request(self, question, turns):
        messages = [
            {"role": "system", "content": "You are a SOC analyst."},
            {"role": "user", "content": f"## Background scenario\nLogs of PAWS-WS01, one night.\n(id={question})"},
        ]
        for _ in range(turns):
            messages += [{"role": "assistant", "content": ""}, {"role": "tool", "content": "1"}]
        tools = [{"function": {"name": name}} for name in ("bash_exec", "file_read", "submit_answer")]
        return {"messages": messages, "tools": tools}

    def test_replay_gives_the_next_command_and_then_the_answer(self):
        with tempfile.TemporaryDirectory() as folder:
            replay = self.replay(Path(folder))
            first = replay.respond(self.request("q2", 0))
            call = first["tool_calls"][0]["function"]
            self.assertEqual((first["reasoning_content"], call["name"]), ("**Thought**: count.", "bash_exec"))
            self.assertIsNone(first["content"])
            self.assertEqual(
                json.loads(call["arguments"]), {"command": "wc -l /workspace/data/dataset.json ./data/dataset.json"}
            )
            last = replay.respond(self.request("q2", 1))
            call = last["tool_calls"][0]["function"]
            self.assertEqual(
                (last["reasoning_content"], call["name"]), ("**Reflection**: one event.", "submit_answer")
            )
            self.assertEqual(json.loads(call["arguments"]), {"answer": "1"})
            logged = [json.loads(line) for line in (Path(folder) / "log.jsonl").read_text().splitlines()]
            self.assertEqual([(entry["step"], entry["final"]) for entry in logged], [(0, False), (1, True)])
            with self.assertRaisesRegex(LookupError, "No recorded attempt for hunt-1 q1"):
                replay.respond(self.request("q1", 0))


class TestTrainingRows(unittest.TestCase):
    def replayed(self, printed, exit_code=0, local="8672 data/dataset.json\n"):
        command = "wc -l /workspace/data/dataset.json"
        call = {"function": {"name": "bash_exec", "arguments": json.dumps({"command": command})}}
        messages = [
            {"role": "system", "content": "You are a SOC analyst."},
            {"role": "user", "content": "How many events?"},
            {"role": "assistant", "content": "**Thought**: count.", "tool_calls": [call]},
            {"role": "tool", "content": f"$ {command}\n{printed}"},
        ]
        step = {"thought": "", "command": "wc -l data/dataset.json", "output": local, "exit_code": exit_code}
        return {"messages": messages}, {"steps": [step]}

    def test_a_row_needs_the_sandbox_to_print_what_the_writer_saw(self):
        passed = {"correct": True, "precise": True}
        find = training_rows.find_defect
        self.assertIsNone(find(*self.replayed("   8672 /workspace/data/dataset.json\n"), passed))
        self.assertEqual(
            find(*self.replayed("8673 /workspace/data/dataset.json\n"), passed), "the sandbox printed something else"
        )
        self.assertEqual(
            find(*self.replayed("8672 /works\n... [5120 bytes truncated]"), passed), "the harness cut an output"
        )
        self.assertEqual(
            find(*self.replayed("8672 /workspace/data/dataset.json\n", exit_code=1), passed), "a command failed"
        )
        entry, attempt = self.replayed("8672 /workspace/data/dataset.json\n")
        self.assertEqual(find(entry, attempt, {"correct": True, "precise": False}), "the answer failed the grader")
        self.assertEqual(find(entry, {"steps": []}, passed), "the writer ran no command")

    def test_each_step_of_a_passing_attempt_is_a_row_ending_in_its_notes_and_call(self):
        entry, attempt = self.replayed("8672 /workspace/data/dataset.json\n")
        first = {"case": "hunt-1", "question": "q1", "step": 0, "final": False, "tools": [{"type": "function"}]}
        first |= {"messages": entry["messages"][:2], "response": entry["messages"][2] | {"content": None}}
        answer = {"role": "assistant", "content": None, "reasoning_content": "**Reflection**: 8,672 events."}
        last = first | {"step": 1, "final": True, "messages": entry["messages"], "response": answer}
        grade = {"case": "defense/EchoLakeHunt/hunt-1", "question": "q1", "kind": "process_count"}
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "replay.jsonl").write_text("".join(json.dumps(e) + "\n" for e in (last, first)))
            (folder / "hunt-1" / "q1").mkdir(parents=True)
            (folder / "hunt-1" / "q1" / "attempt.json").write_text(json.dumps(attempt))
            (folder / "grades.jsonl").write_text(
                json.dumps(grade | {"correct": True, "precise": True}) + "\nall: 1/1\n"
            )
            rows, refused = training_rows.build_rows(folder / "replay.jsonl", folder / "grades.jsonl", folder)
            self.assertEqual((len(rows), dict(refused)), (2, {}))
            self.assertEqual([len(row["messages"]) for row in rows], [3, 5])
            self.assertEqual(rows[1]["messages"][-1], answer | {"content": ""})
            self.assertEqual(json.loads(rows[0]["tools_json"]), [{"type": "function"}])
            (folder / "grades.jsonl").write_text(json.dumps(grade | {"correct": False, "precise": False}) + "\n")
            rows, refused = training_rows.build_rows(folder / "replay.jsonl", folder / "grades.jsonl", folder)
            self.assertEqual((rows, dict(refused)), ([], {"the answer failed the grader": 1}))


if __name__ == "__main__":
    unittest.main()
