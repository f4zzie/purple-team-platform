"""How sure a verdict is must survive on its way to lists, coverage, reports and exports."""

from __future__ import annotations

import csv
import io
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.api.test_loop import enable_shipped_rules
from tests.conftest import ok, refused

SIMULATION = "win-powershell-encoded"
TECHNIQUE = "T1059.001"


def synthetic(client: TestClient, **options: Any) -> dict[str, Any]:
    enable_shipped_rules(client)
    run = ok(client.post("/api/v1/runs/synthetic", json={"simulation_id": SIMULATION, "options": options}), 201)
    return ok(client.get(f"/api/v1/runs/{run['id']}"))


def state(client: TestClient) -> tuple[str, dict[str, int], dict[str, Any]]:
    matrix = ok(client.get("/api/v1/attack/matrix"))
    cells = [s for c in matrix["tactics"] for t in c["techniques"] for s in [t, *t["children"]]]
    cell = next(s for s in cells if s["id"] == TECHNIQUE)
    layer = ok(client.get("/api/v1/attack/navigator"))
    entry = next(t for t in layer["techniques"] if t["techniqueID"] == TECHNIQUE)
    return cell["coverage"]["state"], matrix["summary"], entry


def test_a_possible_detection_is_visible_everywhere_and_covered_nowhere(analyst: TestClient) -> None:
    run = synthetic(analyst, bare_alerts=True)
    [verdict] = run["verdicts"]
    assert (run["verdict"], run["execution"]) == ("POSSIBLY_DETECTED", "EXECUTED")
    assert (verdict["conclusion"], verdict["reason"]) == ("POSSIBLY_DETECTED", "WEAK_CORRELATION")
    assert verdict["alert_ids"], "the weak alert is shown as evidence"

    cell, summary, entry = state(analyst)
    assert cell == "possibly_detected"
    assert (summary["validated_detected"], summary["possibly_detected"]) == (0, 1)
    assert entry["score"] < 50
    assert "Tested, unconfirmed" in entry["comment"]

    metrics = ok(analyst.get("/api/v1/overview"))["metrics"]
    assert (metrics["detected"], metrics["possibly_detected"], metrics["judged"]) == (0, 1, 1)
    assert metrics["detection_rate"] == 0
    assert metrics["median_latency_seconds"] is None, "the time to an unproven alert is no measurement"

    url = f"/api/v1/reports/run/{run['id']}"
    assert "Possibly detected (not confirmed)" in analyst.get(url).text
    [row] = csv.DictReader(io.StringIO(analyst.get(url, params={"format": "csv"}).text))
    assert (row["verdict"], row["conclusion"], row["execution"]) == ("POSSIBLY_DETECTED",) * 2 + ("EXECUTED",)
    exported = ok(analyst.get(url, params={"format": "json"}))
    assert exported["verdicts"][0]["conclusion"] == "POSSIBLY_DETECTED"
    assert ok(analyst.get("/api/v1/runs", params={"verdict": "POSSIBLY_DETECTED"}))["total"] == 1

    snapshot = ok(analyst.post("/api/v1/attack/snapshots", json={"name": "weak"}), 201)
    assert snapshot["summary"]["validated_detected"] == 0

    # The same behaviour with a usable alert is what turns the cell green.
    assert synthetic(analyst)["verdict"] == "DETECTED"
    assert state(analyst)[0] == "validated_detected"


def test_an_error_and_a_block_are_told_apart(analyst: TestClient) -> None:
    failed = synthetic(analyst, program_error=True)
    assert (failed["status"], failed["execution"], failed["verdict"]) == ("failed", *["EXECUTION_FAILED"] * 2)
    assert "blocks" not in failed["findings"]
    assert ok(analyst.get("/api/v1/overview"))["metrics"]["expectations"] == 0, "a failure says nothing about detection"

    blocked = synthetic(analyst, blocked=True)
    assert (blocked["status"], blocked["execution"], blocked["verdict"]) == ("failed", "PREVENTED", "PREVENTED")
    assert blocked["status_reason"] == failed["status_reason"], (
        "the exit code is the same; the control's record differs"
    )
    [block] = blocked["findings"]["blocks"]
    assert (block["control"], block["confirmed"]) == ("Defender attack surface reduction", True)
    assert state(analyst)[0] == "validated_prevented"
    html = analyst.get(f"/api/v1/reports/run/{blocked['id']}").text
    assert "prevented by a security control" in html
    assert "Defender attack surface reduction" in html
    again = ok(analyst.post(f"/api/v1/runs/{blocked['id']}/evaluate"))
    assert (again["execution"], again["verdict"]) == ("PREVENTED", "PREVENTED")


def test_only_windows_runs_can_be_generated_as_blocked(analyst: TestClient) -> None:
    body = {"simulation_id": "linux-history-clear", "options": {"blocked": True}}
    refused(analyst.post("/api/v1/runs/synthetic", json=body), 422, "invalid")


@pytest.mark.parametrize("name", ["PREVENTED", "INSUFFICIENT_EVIDENCE", "EXECUTION_FAILED"])
def test_new_verdicts_can_be_filtered(viewer: TestClient, name: str) -> None:
    assert ok(viewer.get("/api/v1/verdicts", params={"verdict": name}))["total"] == 0
