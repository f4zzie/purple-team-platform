"""The parser on what a real Wazuh 5.0 indexer wrote: events and findings in the Wazuh Common Schema."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from backend.app.config import ROOT
from engine.normalize import detect, parse

FIXTURES = ROOT / "tests/fixtures/wazuh5"
EVENTS = (FIXTURES / "events.jsonl").read_text()
FINDINGS = (FIXTURES / "findings.jsonl").read_text()


def test_both_indices_are_recognised_as_wazuh() -> None:
    assert detect(EVENTS) == detect(FINDINGS) == "wazuh"
    assert parse(EVENTS, "wazuh").error_count == parse(FINDINGS, "wazuh").error_count == 0


def test_a_finding_and_its_event_are_one_event() -> None:
    events, findings = parse(EVENTS, "wazuh"), parse(FINDINGS, "wazuh")
    assert events.alerts == []  # an event of the events index raised nothing by itself
    [alert] = findings.alerts
    assert {e.id for e in findings.events} < {e.id for e in events.events}
    assert alert.event_ids == (findings.events[0].id,)


def test_the_finding_carries_the_rule_and_its_technique() -> None:
    [alert] = parse(FINDINGS, "wazuh").alerts
    rule = json.loads(FINDINGS.split("\n")[0])["wazuh"]["rule"]
    assert alert.rule_ref == f"wazuh:{rule['id']}"
    assert alert.rule_name == "Lab: account discovery with id"
    assert (alert.severity, alert.techniques) == ("low", ("T1033",))
    assert alert.image == "/usr/bin/id"


def test_program_starts_have_the_time_of_the_kernel() -> None:
    starts = [e for e in parse(EVENTS, "wazuh").events if e.categories == ("process_creation",)]
    assert [e.ecs["process.executable"] for e in starts] == ["/usr/bin/id", "/usr/bin/uname", "/usr/bin/false"]
    record = json.loads(EVENTS.split("\n")[0])
    kernel = float(record["event"]["original"].split("audit(")[1].split(":")[0])
    assert starts[0].timestamp == datetime.fromtimestamp(kernel, UTC)
    assert starts[0].timestamp < datetime.fromisoformat(record["@timestamp"])
    assert (starts[1].ecs["process.command_line"], starts[1].ecs["user.id"]) == ("/usr/bin/uname -a", "999")


def test_an_apparmor_refusal_keeps_what_was_refused() -> None:
    [event] = [e for e in parse(EVENTS, "wazuh").events if e.fields.get("type") == "AVC"]
    assert (event.fields["apparmor"], event.fields["operation"]) == ("DENIED", "exec")
    assert event.fields["name"] == "/usr/bin/lsblk"
    assert event.product == "linux"


def test_a_document_of_another_source_keeps_the_schema_fields() -> None:
    doc = {
        "@timestamp": "2026-12-25T08:00:00Z",
        "wazuh": {
            "agent": {"name": "web-1", "host": {"os": {"type": "linux"}}},
            "integration": {"name": "sshd"},
            "event": {"id": "e-1"},
        },
        "event": {"original": "Failed password for root from 10.0.0.9", "action": "authentication-failure"},
        "source": {"ip": "10.0.0.9"},
    }
    [event] = parse(json.dumps(doc), "wazuh").events
    assert (event.host, event.product, event.service) == ("web-1", "linux", "sshd")
    assert event.ecs["source.ip"] == "10.0.0.9"
    assert event.ecs["event.action"] == "authentication-failure"
    assert event.fields["message"] == "Failed password for root from 10.0.0.9"
