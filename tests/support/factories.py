"""Small builders so that tests state only what matters."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from engine.correlation import RunWindow
from engine.events import Alert, Event
from engine.sigma import SigmaRule, parse_rule
from engine.simulations.model import SimulationDefinition, validate_definition
from engine.verdicts import Execution, RuleEntry, RunFacts

T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
MARKER = "ptp-aaaaaaaaaaaa"
OTHER_MARKER = "ptp-bbbbbbbbbbbb"
HOST = "WIN-01"


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def event(fields: dict[str, Any], **kw: Any) -> Event:
    """A bare event for matching tests."""
    defaults: dict[str, Any] = {
        "id": "e1",
        "timestamp": T0,
        "host": HOST,
        "source": "test",
        "product": "windows",
        "categories": ("process_creation",),
        "service": "sysmon",
    }
    return Event(fields=fields, **{**defaults, **kw})


def process(
    event_id: str,
    seconds: float,
    image: str,
    command_line: str,
    *,
    guid: str | None = None,
    parent: str | None = None,
    pid: int | None = None,
    host: str = HOST,
    **fields: Any,
) -> Event:
    guid = f"{{{event_id}}}" if guid is None else guid
    body = {"Image": image, "CommandLine": command_line, "ProcessGuid": guid, "ParentProcessGuid": parent, **fields}
    ecs = {
        "process.entity_id": guid or None,
        "process.parent.entity_id": parent,
        "process.pid": pid,
        "process.executable": image,
        "process.command_line": command_line,
        "user.name": "LAB\\jdoe",
    }
    return event(
        {k: v for k, v in body.items() if v is not None},
        id=event_id,
        timestamp=at(seconds),
        host=host,
        ecs={k: v for k, v in ecs.items() if v is not None},
    )


def alert(alert_id: str, seconds: float, **kw: Any) -> Alert:
    defaults: dict[str, Any] = {
        "host": HOST,
        "source": "test",
        "rule_ref": "wazuh:100",
        "rule_name": "Test alert",
        "severity": "medium",
        "techniques": ("T1059.001",),
    }
    return Alert(id=alert_id, timestamp=at(seconds), **{**defaults, **kw})


RULE_ID = "11111111-1111-4111-8111-111111111111"


def rule(
    detection: str,
    *,
    rule_id: str = RULE_ID,
    tags: tuple[str, ...] = ("attack.t1059.001",),
    logsource: str = "{product: windows, category: process_creation}",
    title: str = "Test rule",
) -> SigmaRule:
    body = "\n".join("  " + line for line in detection.strip("\n").splitlines())
    tag_text = f"tags: [{', '.join(tags)}]\n" if tags else ""
    return parse_rule(
        f"title: {title}\nid: {rule_id}\nlevel: medium\n{tag_text}logsource: {logsource}\ndetection:\n{body}\n"
    )


def entry(r: SigmaRule, enabled: bool = True) -> RuleEntry:
    return RuleEntry(r, enabled)


def definition(**changes: Any) -> SimulationDefinition:
    base: dict[str, Any] = {
        "id": "sim-test",
        "name": "Test simulation",
        "description": "For tests",
        "technique": "T1059.001",
        "platform": "windows",
        "expected_telemetry": [
            {
                "id": "proc",
                "description": "PowerShell starts",
                "category": "process_creation",
                "match": {"sel": {"CommandLine|contains": "-enc"}},
            }
        ],
        "expected_detections": [
            {"id": "det", "description": "Encoded command", "techniques": ["T1059.001"], "max_latency_seconds": 60}
        ],
    }
    return validate_definition({**base, **changes})


def facts(**kw: Any) -> RunFacts:
    window = {"host": HOST, "started_at": T0, "ended_at": at(30), "marker": MARKER}
    for key in list(kw):
        if key in ("host", "started_at", "ended_at", "marker", "agent_pid", "launcher_pid", "clock_skew_seconds"):
            window[key] = kw.pop(key)
    return RunFacts(window=RunWindow(**window), **{"execution": Execution.EXECUTED, "status": "completed", **kw})  # type: ignore[arg-type]


def healthy_events() -> list[Event]:
    """Runner with the marker, and the encoded PowerShell below it."""
    return [
        process("runner", 1, "C:\\ptp\\ptp-agent.exe", f"ptp-agent --marker {MARKER}"),
        process(
            "ps",
            2,
            "C:\\Windows\\powershell.exe",
            "powershell -enc AAAA",
            parent="{runner}",
            OriginalFileName="PowerShell.EXE",
        ),
    ]
