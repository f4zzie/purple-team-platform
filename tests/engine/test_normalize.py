from __future__ import annotations

import json
import time
from datetime import UTC, datetime

import pytest

from engine import sigma
from engine.events import parse_time
from engine.normalize import ParseError, detect, parse
from engine.normalize.wazuh import unescape

SYSMON_XML = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>
<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/><EventID>1</EventID>
<TimeCreated SystemTime='2026-03-01T12:00:00.1234567Z'/><EventRecordID>77</EventRecordID>
<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WIN-01.lab.example</Computer></System>
<EventData><Data Name='ProcessGuid'>{A}</Data><Data Name='ProcessId'>4242</Data>
<Data Name='Image'>C:\\Windows\\System32\\whoami.exe</Data><Data Name='CommandLine'>whoami &amp; echo "x"</Data>
<Data Name='User'>LAB\\jdoe</Data><Data Name='ParentProcessGuid'>{B}</Data></EventData></Event>"""

WINLOGBEAT = {
    "@timestamp": "2026-03-01T12:00:00.123Z",
    "host": {"name": "win-01"},
    "winlog": {
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "provider_name": "Microsoft-Windows-Sysmon",
        "event_id": "1",
        "record_id": 77,
        "computer_name": "WIN-01.lab.example",
        "event_data": {
            "ProcessGuid": "{A}",
            "ProcessId": "4242",
            "Image": "C:\\Windows\\System32\\whoami.exe",
            "CommandLine": "whoami",
        },
    },
}

# Shape and escaping as Wazuh 4 writes them to alerts.json.
WAZUH = {
    "timestamp": "2026-03-01T12:00:03.500+0000",
    "rule": {
        "level": 12,
        "description": "Whoami executed",
        "id": "92031",
        "mitre": {"id": ["T1033", "T1562.001"]},
        "groups": ["sysmon"],
    },
    "agent": {"id": "004", "name": "WIN-01", "ip": "10.10.20.11"},
    "manager": {"name": "wazuh"},
    "id": "1772366403.12345",
    "decoder": {"name": "windows_eventchannel"},
    "data": {
        "win": {
            "system": {
                "providerName": "Microsoft-Windows-Sysmon",
                "eventID": "1",
                "channel": "Microsoft-Windows-Sysmon/Operational",
                "computer": "WIN-01.lab.example",
                "systemTime": "2026-03-01T12:00:00.1234567Z",
                "eventRecordID": "77",
            },
            "eventdata": {
                "image": "C:\\\\Windows\\\\System32\\\\whoami.exe",
                "commandLine": '\\"C:\\\\Windows\\\\System32\\\\whoami.exe\\" /all',
                "processGuid": "{A}",
                "processId": "4242",
                "parentProcessGuid": "{B}",
                "user": "LAB\\\\jdoe",
            },
        }
    },
    "location": "EventChannel",
}


def test_event_xml() -> None:
    result = parse(SYSMON_XML)
    [event] = result.events
    assert result.error_count == 0
    assert event.categories == ("process_creation",)
    assert (event.product, event.service, event.source) == ("windows", "sysmon", "sysmon")
    assert event.timestamp == datetime(2026, 3, 1, 12, 0, 0, 123456, tzinfo=UTC)
    assert event.fields["CommandLine"] == 'whoami & echo "x"'
    assert event.ecs["process.pid"] == 4242
    assert event.ecs["process.name"] == "whoami.exe"
    assert (event.process_guid, event.parent_guid, event.user) == ("{A}", "{B}", "LAB\\jdoe")
    assert "<Event" in event.raw["xml"]


def test_the_same_windows_event_has_one_id_on_every_transport() -> None:
    from_xml = parse(SYSMON_XML).events[0]
    from_beat = parse(json.dumps(WINLOGBEAT)).events[0]
    from_wazuh = parse(json.dumps(WAZUH)).events[0]
    assert from_xml.id == from_beat.id == from_wazuh.id


def test_sysmon_for_linux() -> None:
    text = SYSMON_XML.replace("Microsoft-Windows-Sysmon/Operational", "Linux-Sysmon/Operational").replace(
        "Name='Microsoft-Windows-Sysmon'", "Name='Linux-Sysmon'"
    )
    [event] = parse(text).events
    assert (event.product, event.source, event.categories) == ("linux", "linux-sysmon", ("process_creation",))


def test_wazuh_alert_and_its_event() -> None:
    result = parse(json.dumps(WAZUH))
    [event], [alert] = result.events, result.alerts
    assert event.fields["Image"] == "C:\\Windows\\System32\\whoami.exe"
    assert event.fields["CommandLine"] == '"C:\\Windows\\System32\\whoami.exe" /all'
    assert event.source == "wazuh"
    assert event.timestamp < alert.timestamp
    assert alert.rule_ref == "wazuh:92031"
    assert alert.severity == "high"
    assert alert.techniques == ("T1033", "T1685")  # T1562.001 was replaced in ATT&CK 19
    assert alert.event_ids == (event.id,)
    assert (alert.process_guid, alert.pid, alert.user) == ("{A}", 4242, "LAB\\jdoe")


@pytest.mark.parametrize(
    ("level", "severity"),
    [(3, "informational"), (4, "low"), (6, "low"), (7, "medium"), (11, "medium"), (12, "high"), (15, "critical")],
)
def test_wazuh_levels(level: int, severity: str) -> None:
    record = WAZUH | {"rule": WAZUH["rule"] | {"level": level}}  # type: ignore[operator]
    assert parse(json.dumps(record)).alerts[0].severity == severity


def test_wazuh_archive_entries_and_level_zero_raise_no_alert() -> None:
    archive = {k: v for k, v in WAZUH.items() if k != "rule"}
    silent = WAZUH | {"rule": WAZUH["rule"] | {"level": 0}}  # type: ignore[operator]
    result = parse("\n".join(json.dumps(r) for r in (archive, silent)))
    assert len(result.events) == 2
    assert result.alerts == []


def test_wazuh_sshd_and_audit_records() -> None:
    sshd = {
        "timestamp": "2026-03-01T12:00:03.500+0000",
        "rule": {
            "level": 5,
            "id": "5760",
            "description": "sshd: authentication failed",
            "mitre": {"id": ["T1110.001"]},
        },
        "agent": {"id": "7", "name": "lnx"},
        "decoder": {"name": "sshd"},
        "location": "/var/log/auth.log",
        "full_log": "Failed password for root from 10.0.0.9 port 1 ssh2",
        "data": {"srcip": "10.0.0.9", "dstuser": "root"},
        "id": "1",
    }
    audit = {
        "timestamp": "2026-03-01T12:00:03.500+0000",
        "agent": {"id": "7", "name": "lnx"},
        "decoder": {"name": "auditd"},
        "full_log": "...",
        "data": {
            "audit": {
                "type": "SYSCALL",
                "exe": "/usr/bin/id",
                "pid": "9",
                "ppid": "8",
                "execve": {"a0": "id", "a1": "-u"},
            }
        },
        "id": "2",
    }
    result = parse(json.dumps([sshd, audit]))
    first, second = result.events
    assert (first.product, first.service, first.ecs["source.ip"]) == ("linux", "sshd", "10.0.0.9")
    assert result.alerts[0].user == "root"
    assert second.categories == ("process_creation",)
    assert second.ecs["process.command_line"] == "id -u"
    linux = sigma.parse_rule(
        "title: x\nid: 11111111-1111-4111-8111-111111111111\nlogsource: {product: linux, category: process_creation}\n"
        "detection: {s: {'Image|endswith': /id, 'CommandLine|contains': ' -u'}, condition: s}"
    )
    assert sigma.matches(linux, second)


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("C:\\\\Windows\\\\x.exe", "C:\\Windows\\x.exe"),
        ("C:\\Windows\\x.exe", "C:\\Windows\\x.exe"),  # already clean: a single backslash is no escape
        ("\\\\\\\\srv\\\\share", "\\\\srv\\share"),
        ("\\\\srv\\share", "\\\\srv\\share"),
        ('\\"a b\\" c', '"a b" c'),
        ("no backslash", "no backslash"),
        (5, 5),
    ],
)
def test_wazuh_unescaping(raw: object, clean: object) -> None:
    assert unescape(raw) == clean


def test_auditd_records_share_the_syscall_context() -> None:
    text = (
        'type=SYSCALL msg=audit(1772366400.100:42): arch=c000003e syscall=59 success=yes ppid=10 pid=11 auid=1000 uid=0 comm="id" exe="/usr/bin/id" key="exec"\n'
        'type=EXECVE msg=audit(1772366400.100:42): argc=3 a0="id" a1="-u" a2=666F6F20626172\n'
        'type=CWD msg=audit(1772366400.100:42): cwd="/root"\n'
        "garbage line\n"
    )
    result = parse(text, host="lnx")
    assert result.records == 4
    assert result.error_count == 1
    execve = result.events[1]
    assert execve.categories == ("process_creation",)
    assert execve.fields["a2"] == "foo bar"
    assert execve.ecs["process.command_line"] == "id -u foo bar"
    assert execve.ecs["process.executable"] == "/usr/bin/id"
    assert (execve.pid, execve.ecs["process.working_directory"]) == (11, "/root")
    # A numeric argument looks like hex but is quoted, so it stays text.
    quoted = parse('type=EXECVE msg=audit(1.5:1): argc=1 a0="4142"', host="h").events[0]
    assert quoted.fields["a0"] == "4142"
    with pytest.raises(ParseError, match="host name"):
        parse("type=CWD msg=audit(1.5:1): cwd=/")


def test_generic_mapping() -> None:
    mapping = {
        "timestamp": "meta.time",
        "host": "meta.device",
        "product": "Linux",
        "category": "process_creation",
        "fields": {"CommandLine": "proc.args", "Image": "proc.path"},
        "ecs": {"process.command_line": "proc.args"},
        "alert": {"rule_id": "det.id", "severity": "det.sev", "techniques": "det.mitre"},
    }
    record = {
        "meta": {"time": 1772366400000, "device": "lnx"},
        "proc": {"path": "/usr/bin/id", "args": "id -u"},
        "det": {"id": 7, "sev": "high", "mitre": "T1033"},
    }
    result = parse(json.dumps(record), "generic", mapping=mapping)
    [event], [alert] = result.events, result.alerts
    assert event.product == "linux"
    assert event.fields["CommandLine"] == "id -u"
    assert event.timestamp == datetime(2026, 3, 1, 12, tzinfo=UTC)
    assert (alert.rule_ref, alert.severity, alert.techniques) == ("generic:7", "high", ("T1033",))


@pytest.mark.parametrize(
    "mapping",
    [{"nope": "x"}, {"timestamp": 5}, {"fields": {"A": 1}}, {"alert": {"severity": "x"}}, {"alert": {"zzz": "x"}}, []],
)
def test_bad_mappings(mapping: object) -> None:
    with pytest.raises(ParseError):
        parse("{}", "generic", mapping=mapping or ["x"])


def test_damaged_records_are_reported_and_the_rest_is_kept() -> None:
    lines = [json.dumps(WINLOGBEAT), "{broken", json.dumps({"winlog": {"event_id": 1}}), json.dumps(5)]
    result = parse("\n".join(lines))
    assert len(result.events) == 1
    assert result.error_count == 3
    assert [e.record for e in result.errors] == [2, 3, 4]
    xml = SYSMON_XML + "<Event><System><EventID>x</EventID></System></Event>" + SYSMON_XML.replace(">77<", ">78<")
    result = parse(xml)
    assert (len(result.events), result.error_count) == (2, 1)


def test_pretty_printed_objects_in_a_row() -> None:
    text = json.dumps(WINLOGBEAT, indent=2) + "\n" + json.dumps(WINLOGBEAT, indent=2)
    assert len(parse(text).events) == 2


@pytest.mark.parametrize("text", ["", "  \n", "plain text", "[1, 2", "{}", "<html></html>", '{"a": 1}'])
def test_unusable_input(text: str) -> None:
    with pytest.raises(ParseError):
        parse(text)


def test_xml_attacks_are_refused() -> None:
    bomb = '<!DOCTYPE x [<!ENTITY a "aaaa">]>' + SYSMON_XML
    with pytest.raises(ParseError, match="DTD"):
        parse(bomb)
    started = time.perf_counter()
    with pytest.raises(ParseError):
        parse("<Event " * 200_000)
    assert time.perf_counter() - started < 2


def test_deep_json_is_refused() -> None:
    deep: object = "x"
    for _ in range(200):
        deep = {"a": deep}
    result = parse(json.dumps({"winlog": {"event_id": 1, "event_data": deep}, "host": {"name": "h"}}), "windows")
    assert result.error_count == 1
    with pytest.raises(ParseError):
        parse("[" * 100_000)


def test_detect() -> None:
    assert detect(SYSMON_XML) == "windows"
    assert detect(json.dumps(WAZUH)) == "wazuh"
    assert detect("type=EXECVE msg=audit(1.0:1): argc=0") == "auditd"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-03-01T12:00:00Z", datetime(2026, 3, 1, 12, tzinfo=UTC)),
        ("2026-03-01T13:00:00+01:00", datetime(2026, 3, 1, 12, tzinfo=UTC)),
        ("2026-03-01T12:00:00.000+0000", datetime(2026, 3, 1, 12, tzinfo=UTC)),
        ("2026-03-01 12:00:00.123", datetime(2026, 3, 1, 12, 0, 0, 123000, tzinfo=UTC)),
        (1772366400, datetime(2026, 3, 1, 12, tzinfo=UTC)),
        ("1772366400000", datetime(2026, 3, 1, 12, tzinfo=UTC)),
    ],
)
def test_timestamps(value: object, expected: datetime) -> None:
    assert parse_time(value) == expected


@pytest.mark.parametrize("value", [None, True, "", "yesterday", 1e30, "99999-01-01"])
def test_bad_timestamps(value: object) -> None:
    with pytest.raises(ValueError, match="timestamp"):
        parse_time(value)
