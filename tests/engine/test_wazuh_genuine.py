"""The parser on records of a real Wazuh and a real auditd. Written after the first lab run merged most of them."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from backend.app.config import ROOT
from engine.normalize import parse

FIXTURES = ROOT / "tests/fixtures/wazuh"
ARCHIVES = (FIXTURES / "archives.jsonl").read_text()
ALERTS = (FIXTURES / "alerts.jsonl").read_text()


def test_records_with_the_same_wazuh_id_stay_apart() -> None:
    ids = [json.loads(line)["id"] for line in ARCHIVES.split("\n") if line]
    assert len(set(ids)) < len(ids)
    result = parse(ARCHIVES, "wazuh")
    assert result.error_count == 0
    assert len({e.id for e in result.events}) == len(ids)


def test_alert_and_archive_record_of_one_event_are_one() -> None:
    archives, alerts = parse(ARCHIVES, "wazuh"), parse(ALERTS, "wazuh")
    assert len(alerts.events) == 3
    assert {e.id for e in alerts.events} < {e.id for e in archives.events}
    assert {a.id for a in alerts.alerts} == {a.id for a in archives.alerts}


def test_rules_below_the_alert_level_raised_nothing() -> None:
    assert '"level": 2' in ARCHIVES
    assert sorted(a.rule_ref for a in parse(ARCHIVES, "wazuh").alerts) == ["wazuh:100100", "wazuh:80730", "wazuh:80792"]


def test_program_start_has_the_time_of_the_kernel_and_the_account_of_the_service() -> None:
    [event] = [e for e in parse(ALERTS, "wazuh").events if e.ecs.get("process.executable") == "/usr/bin/id"]
    record = json.loads(ALERTS.split("\n")[0])
    kernel = float(record["full_log"].split("audit(")[1].split(":")[0])
    assert event.timestamp == datetime.fromtimestamp(kernel, UTC)
    assert event.timestamp < datetime.fromisoformat(record["timestamp"])
    assert event.ecs["process.command_line"] == "/usr/bin/id"
    assert event.ecs["user.id"] == "999"  # "auid" is 4294967295: a service has no login user


def test_refusal_keeps_what_was_refused() -> None:
    [event] = [e for e in parse(ALERTS, "wazuh").events if e.fields.get("type") == "AVC"]
    assert (event.fields["apparmor"], event.fields["operation"]) == ("DENIED", "exec")
    assert event.fields["name"] == "/usr/bin/lsblk"


def test_enriched_auditd_lines_are_not_torn_apart() -> None:
    log = json.loads(ALERTS.split("\n")[0])["full_log"]
    result = parse(log.replace(" type=", "\ntype="), "auditd", host="ptp-lab-host")
    assert "\x1d" in log
    assert result.error_count == 0
