"""Real log formats in, verdicts out."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from backend.app.models import EventRow, Run
from tests.conftest import finished, judged, ok, refused

HOST = "WIN-LAB-07"


def sysmon(
    when: datetime, command: str, pid: int, record: int, image: str = "C:\\Windows\\System32\\whoami.exe"
) -> dict[str, Any]:
    """A Sysmon event 1 as Winlogbeat writes it."""
    return {
        "@timestamp": when.isoformat().replace("+00:00", "Z"),
        "host": {"name": HOST},
        "winlog": {
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "provider_name": "Microsoft-Windows-Sysmon",
            "event_id": "1",
            "record_id": record,
            "computer_name": f"{HOST}.lab.example",
            "event_data": {
                "UtcTime": when.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "ProcessGuid": f"{{00000000-0000-0000-0000-{pid:012d}}}",
                "ProcessId": str(pid),
                "Image": image,
                "OriginalFileName": image.rsplit("\\", 1)[-1],
                "CommandLine": command,
                "User": "LAB\\tester",
            },
        },
    }


def wazuh_alert(when: datetime, event: dict[str, Any]) -> dict[str, Any]:
    data = event["winlog"]["event_data"]
    return {
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
        "id": f"{when.timestamp():.0f}.1",
        "rule": {"id": "92032", "level": 10, "description": "whoami executed", "mitre": {"id": ["T1033"]}},
        "agent": {"id": "001", "name": HOST},
        "decoder": {"name": "windows_eventchannel"},
        "data": {
            "win": {
                "system": {
                    "providerName": "Microsoft-Windows-Sysmon",
                    "eventID": "1",
                    "eventRecordID": str(event["winlog"]["record_id"]),
                    "channel": event["winlog"]["channel"],
                    "computer": f"{HOST}.lab.example",
                    "systemTime": event["@timestamp"],
                },
                "eventdata": {k[0].lower() + k[1:]: v for k, v in data.items()},
            }
        },
    }


@pytest.fixture
def target(admin: TestClient) -> str:
    body = {"hostname": HOST, "platform": "windows", "lab_confirmed": True}
    return str(ok(admin.post("/api/v1/targets", json=body), 201)["id"])


def manual_run(client: TestClient, target: str, minutes_ago: int = 60) -> dict[str, Any]:
    start = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    body = {
        "simulation_id": "win-user-discovery",
        "target_id": target,
        "started_at": start.isoformat(),
        "ended_at": (start + timedelta(minutes=2)).isoformat(),
    }
    return judged(client, client.post("/api/v1/runs/external", json=body))


def upload(client: TestClient, records: Any, state: str = "done", **extra: Any) -> dict[str, Any]:
    content = records if isinstance(records, str) else "\n".join(json.dumps(r) for r in records)
    answer = ok(client.post("/api/v1/telemetry/upload", json={"content": content, **extra}))
    if answer["job"]:
        answer["job"] = finished(client, answer["job"], state)
    return answer


def test_a_manual_run_from_silence_to_detection(analyst: TestClient, target: str) -> None:
    """The chain is repaired link by link, and the verdict follows."""
    run = manual_run(analyst, target)
    assert run["data_origin"] == "lab"
    assert run["verdict"] == "TELEMETRY_MISSING"
    start = datetime.fromisoformat(run["started_at"])

    # The source works, but the expected event is not there: not a collection gap any more.
    other = sysmon(start + timedelta(seconds=5), "notepad.exe", 50, 1, "C:\\Windows\\System32\\notepad.exe")
    result = upload(analyst, [other])
    assert result["job"]["result"]["evaluated"] == [
        {"run_id": run["id"], "before": "TELEMETRY_MISSING", "after": "TELEMETRY_PARTIAL", "error": None}
    ]
    detail = ok(analyst.get(f"/api/v1/runs/{run['id']}"))
    assert detail["verdicts"][0]["reason"] == "SOURCE_ACTIVE_EVENT_ABSENT"

    event = sysmon(start + timedelta(seconds=10), "whoami /all", 51, 2)
    assert upload(analyst, [event])["job"]["result"]["evaluated"][0]["after"] == "MISSED_NO_RULE"

    # The alert arrives through Wazuh and names the same Windows event.
    result = upload(analyst, [wazuh_alert(start + timedelta(seconds=25), event)])
    assert result["parser"] == "wazuh"
    assert (result["events"], result["alerts"], result["duplicates"]) == (0, 1, 1)
    # Nobody put the marker into the command line, so another start of whoami could be meant.
    assert result["job"]["result"]["evaluated"][0]["after"] == "POSSIBLY_DETECTED"
    detail = ok(analyst.get(f"/api/v1/runs/{run['id']}"))
    assert detail["verdicts"][0]["latency_seconds"] == pytest.approx(15, abs=1.1)
    assert "WEAK_CORRELATION" in detail["verdicts"][0]["flags"]
    assert "Lab data" in analyst.get(f"/api/v1/reports/run/{run['id']}").text


def test_uploading_twice_changes_nothing(analyst: TestClient, target: str, db: Any) -> None:
    run = manual_run(analyst, target)
    event = sysmon(datetime.fromisoformat(run["started_at"]) + timedelta(seconds=3), "whoami", 60, 3)
    assert upload(analyst, [event, event])["duplicates"] == 1
    assert upload(analyst, [event])["events"] == 0
    assert db.scalar(select(func.count()).select_from(EventRow).where(EventRow.data_origin == "lab")) == 1


def test_synthetic_and_lab_data_never_mix(analyst: TestClient, target: str) -> None:
    """A synthetic run on a host of the same name must not serve as evidence for a lab run."""
    body = {"simulation_id": "win-user-discovery", "host": HOST}
    synthetic = judged(analyst, analyst.post("/api/v1/runs/synthetic", json=body))
    run = manual_run(analyst, target, minutes_ago=11)
    assert synthetic["verdict"] != "TELEMETRY_MISSING"
    assert run["verdict"] == "TELEMETRY_MISSING"


def test_running_and_finishing_by_hand(analyst: TestClient, target: str) -> None:
    body = {"simulation_id": "win-user-discovery", "target_id": target}
    run = ok(analyst.post("/api/v1/runs/external", json=body), 201)
    assert (run["status"], run["verdict"]) == ("running", None)
    refused(analyst.post(f"/api/v1/runs/{run['id']}/evaluate"), 409, "conflict")
    detail = judged(analyst, analyst.post(f"/api/v1/runs/{run['id']}/finish"), 200)
    assert detail["verdict"] == "TELEMETRY_MISSING"
    assert "PROVISIONAL" in detail["verdicts"][0]["flags"]
    refused(analyst.post(f"/api/v1/runs/{run['id']}/finish"), 409, "conflict")
    other = ok(analyst.post("/api/v1/runs/external", json=body), 201)
    cancelled = ok(analyst.post(f"/api/v1/runs/{other['id']}/cancel"))
    assert (cancelled["status"], cancelled["verdict"]) == ("cancelled", "NOT_EXECUTED")


def test_impossible_windows_are_refused(analyst: TestClient, target: str) -> None:
    now = datetime.now(UTC)
    for start, end in (
        (now + timedelta(hours=1), None),
        (now - timedelta(hours=1), now - timedelta(hours=2)),
        (now - timedelta(days=3), now),
    ):
        body = {"simulation_id": "win-user-discovery", "target_id": target, "started_at": start.isoformat()}
        body |= {"ended_at": end.isoformat()} if end else {}
        refused(analyst.post("/api/v1/runs/external", json=body), 422, "invalid")
    body = {"simulation_id": "linux-user-discovery", "target_id": target}
    refused(analyst.post("/api/v1/runs/external", json=body), 422, "invalid")


def test_push_with_a_token(admin: TestClient, anonymous: TestClient, target: str) -> None:
    created = ok(admin.post("/api/v1/ingest-tokens", json={"name": "forwarder"}), 201)
    assert "token" not in ok(admin.get("/api/v1/ingest-tokens"))[0]
    headers = {"Authorization": f"Bearer {created['token']}"}
    event = sysmon(datetime.now(UTC) - timedelta(minutes=1), "whoami", 70, 4)
    result = ok(anonymous.post("/api/v1/telemetry/ingest", content=json.dumps(event), headers=headers))
    assert (result["events"], result["channel"]) == (1, "api")
    bad = anonymous.post("/api/v1/telemetry/ingest", content=b"\xff\xfe", headers=headers)
    refused(bad, 422, "telemetry_invalid")
    generic = {"when": "2026-03-01T12:00:00Z", "computer": "x", "cmd": "id"}
    mapping = {
        "timestamp": "when",
        "host": "computer",
        "fields": {"CommandLine": "cmd"},
        "category": "process_creation",
    }
    params = {"parser": "generic", "mapping": json.dumps(mapping)}
    assert (
        ok(anonymous.post("/api/v1/telemetry/ingest", content=json.dumps(generic), headers=headers, params=params))[
            "events"
        ]
        == 1
    )
    ok(admin.post(f"/api/v1/ingest-tokens/{created['id']}/revoke"))
    refused(anonymous.post("/api/v1/telemetry/ingest", content="{}", headers=headers), 401, "unauthenticated")


def test_damaged_records_are_reported_not_swallowed(analyst: TestClient) -> None:
    good = sysmon(datetime.now(UTC), "whoami", 80, 5)
    result = upload(
        analyst, json.dumps(good) + "\n{broken\n" + json.dumps({"winlog": {"event_id": 1}}), parser="windows"
    )
    assert (result["events"], result["error_count"]) == (1, 2)
    assert [e["record"] for e in result["errors"]] == [2, 3]
    refused(analyst.post("/api/v1/telemetry/upload", json={"content": "hello"}), 422, "telemetry_invalid")
    refused(
        analyst.post("/api/v1/telemetry/upload", json={"content": "x", "parser": "generic"}), 422, "telemetry_invalid"
    )


def test_hostile_strings_survive_storage(analyst: TestClient) -> None:
    """NUL bytes, lone surrogates, NaN and markup are data, whichever database is used."""
    event = sysmon(datetime.now(UTC), "<script>alert(1)</script>\u0000", 81, 6)
    text = json.dumps(event)[:-1] + ', "odd": "\\ud800", "nan": NaN}'
    assert upload(analyst, text)["events"] == 1
    row = ok(analyst.get("/api/v1/events", params={"origin": "lab"}))["items"][0]
    detail = ok(analyst.get(f"/api/v1/events/{row['id']}"))
    assert detail["fields"]["CommandLine"] == "<script>alert(1)</script>\ufffd"


def test_xml_entities_are_refused(analyst: TestClient) -> None:
    bomb = '<!DOCTYPE x [<!ENTITY a "aaaa">]><Events><Event><System><EventID>&a;</EventID></System></Event></Events>'
    answer = analyst.post("/api/v1/telemetry/upload", json={"content": bomb})
    assert answer.status_code in (200, 422)
    if answer.status_code == 200:
        assert (answer.json()["events"], answer.json()["error_count"]) == (0, 1)


def test_an_overfull_window_is_an_error_not_a_false_gap(
    app: FastAPI, analyst: TestClient, target: str, db: Any
) -> None:
    run = manual_run(analyst, target)
    start = datetime.fromisoformat(run["started_at"])
    app.state.settings.event_load_limit = 100
    records = [sysmon(start + timedelta(milliseconds=i), f"x{i}", 1000 + i, 1000 + i) for i in range(101)]
    result = upload(analyst, records, "failed")
    assert "more than 100 events" in result["job"]["error"]
    again = ok(analyst.post(f"/api/v1/runs/{run['id']}/evaluate"), 202)
    assert "more than 100 events" in finished(analyst, again["job"], "failed")["error"]
    assert db.get(Run, run["id"]).verdict == "TELEMETRY_MISSING"


def test_filters_treat_wildcards_as_text(analyst: TestClient) -> None:
    upload(analyst, [sysmon(datetime.now(UTC), "whoami", 90, 7)])
    assert ok(analyst.get("/api/v1/events", params={"host": "%"}))["total"] == 0
    assert ok(analyst.get("/api/v1/events", params={"host": "lab-07", "feed": "process_creation"}))["total"] == 1
    assert ok(analyst.get("/api/v1/events", params={"feed": "process%"}))["total"] == 0
    sources = ok(analyst.get("/api/v1/telemetry/sources"))
    assert sources[0]["events"] == 1


def test_wazuh_without_configuration(analyst: TestClient, target: str) -> None:
    assert ok(analyst.get("/api/v1/wazuh/status"))["configured"] is False
    run = manual_run(analyst, target)
    refused(analyst.post(f"/api/v1/runs/{run['id']}/wazuh"), 400, "not_configured")
