"""Which records count as a block by a security control, taken from the products' documented formats."""

from __future__ import annotations

from typing import Any

import pytest

from engine.correlation import correlate
from engine.events import Event
from engine.normalize import auditd
from engine.prevention import Block, find_blocks
from tests.support.factories import MARKER, at, event, facts


def blocks(record: Event) -> list[Block]:
    window = facts().window
    return find_blocks(window, [record], correlate(window, [record]))


def windows(service: str, code: int, **fields: Any) -> Event:
    return event({"EventID": code, "CommandLine": MARKER, **fields}, timestamp=at(3), categories=(), service=service)


@pytest.mark.parametrize(
    ("service", "code", "fields", "expected"),
    [
        ("windefend", 1117, {"ActionName": "Quarantine", "ThreatName": "X"}, True),
        ("windefend", 1117, {"ActionName": "Allow"}, None),
        ("windefend", 1116, {"ActionName": "Not Applicable"}, None),  # detected, no action yet
        ("windefend", 1121, {"ProcessName": "C:\\a.exe"}, True),
        ("windefend", 1122, {"ProcessName": "C:\\a.exe"}, None),  # audit mode
        ("windefend", 1123, {"ProcessName": "C:\\a.exe"}, False),  # one write, not the program
        ("applocker", 8004, {}, True),
        ("applocker", 8003, {}, None),
        ("codeintegrity-operational", 3077, {}, True),
        ("codeintegrity-operational", 3076, {}, None),
        ("sysmon", 27, {"TargetFilename": "C:\\a.exe"}, True),
        ("sysmon", 1, {}, None),
        ("security", 8004, {}, None),
    ],
)
def test_windows_controls(service: str, code: int, fields: dict[str, Any], expected: bool | None) -> None:
    found = blocks(windows(service, code, **fields))
    assert [b.stops_program for b in found] == ([] if expected is None else [expected])
    assert all(b.confirmed is b.stops_program for b in found)  # the marker links it to the run


STAMP = f"msg=audit({at(3).timestamp():.3f}:7):"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('apparmor="DENIED" operation="exec" class="file" profile="lab" name="/usr/bin/id" pid=44 comm="x"', True),
        ('apparmor="DENIED" operation="open" profile="lab" name="/etc/shadow" pid=44 comm="x"', False),
        ('apparmor="ALLOWED" operation="exec" profile="lab" name="/usr/bin/id" pid=44 comm="x"', None),
        ('avc:  denied  { execute } for  pid=44 comm="x" name="id" permissive=0', True),
        ('avc:  denied  { read open } for  pid=44 comm="x" name="shadow" permissive=0', False),
        ('avc:  denied  { execute } for  pid=44 comm="x" name="id" permissive=1', None),
        ('avc:  granted  { execute } for  pid=44 comm="x" name="id"', None),
    ],
)
def test_linux_access_control(line: str, expected: bool | None) -> None:
    [record] = auditd.parse(f"type=AVC {STAMP} {line}", host="WIN-01").events
    assert record.pid == 44
    window = facts(agent_pid=44).window
    found = find_blocks(window, [record], correlate(window, [record]))
    assert [b.stops_program for b in found] == ([] if expected is None else [expected])


def test_fapolicyd_and_an_ordinary_failure() -> None:
    call = f'type=SYSCALL {STAMP} arch=c000003e syscall=59 success=no exit=-13 ppid=9 pid=44 comm="x" exe="/x"'
    [plain] = auditd.parse(call, host="WIN-01").events
    window = facts(agent_pid=44).window
    assert find_blocks(window, [plain], correlate(window, [plain])) == [], "EACCES is a permission, not a control"
    records = auditd.parse(f"{call}\ntype=FANOTIFY {STAMP} resp=2 fan_type=1", host="WIN-01").events
    [block] = find_blocks(window, records, correlate(window, records))
    assert (block.control, block.confirmed) == ("fanotify policy (fapolicyd)", True)


@pytest.mark.parametrize(("category", "stops"), [("process", True), (["malware"], True), ("network", False)])
def test_other_products_through_ecs(category: Any, stops: bool) -> None:
    record = event(
        {"m": MARKER}, id="edr", timestamp=at(3), service="edr", product=None, categories=(),
        ecs={"event.type": ["denied"], "event.category": category, "event.provider": "Some EDR"},
    )  # fmt: skip
    [block] = blocks(record)
    assert (block.control, block.stops_program) == ("Some EDR", stops)
