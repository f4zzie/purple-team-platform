"""Rules, simulations and Atomic Red Team descriptions through the API."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app.models import AtomicTestRow, RuleVersion
from engine import rules as builtin
from engine.simulations import library
from scripts import build_api_doc
from tests.conftest import judged, ok, refused

RULE = """title: Marker rule
id: 7d3e0f3a-5b1c-4f0e-9d55-0a4c5a1f2b10
status: test
level: high
tags: [attack.t1033]
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\\whoami.exe'
  condition: selection
"""
FIXTURES = Path(__file__).parent.parent / "fixtures"


def test_shipped_rules_start_disabled_and_unmodified(viewer: TestClient) -> None:
    rows = ok(viewer.get("/api/v1/rules"))
    assert len(rows) == len(builtin.sources())
    assert not any(r["enabled"] for r in rows)
    one = ok(viewer.get(f"/api/v1/rules/{rows[0]['id']}"))
    assert one["versions"][0]["source"] in builtin.sources().values()


def test_versions_are_immutable_and_activated_by_hand(analyst: TestClient, db: Any) -> None:
    created = ok(analyst.post("/api/v1/rules", json={"source": RULE, "note": "first"}), 201)
    path = f"/api/v1/rules/{created['id']}"
    assert (created["enabled"], created["active_version"], created["version"]) == (False, 1, 1)
    refused(analyst.post("/api/v1/rules", json={"source": RULE}), 409, "conflict")
    changed = RULE.replace("level: high", "level: low").replace("Marker rule", "Marker rule 2")
    second = ok(analyst.post("/api/v1/rules", json={"source": changed}), 201)
    assert (second["title"], second["active_version"], second["latest_version"]) == ("Marker rule", 1, 2)
    active = ok(analyst.patch(path, json={"active_version": 2, "enabled": True}))
    assert (active["title"], active["level"], active["enabled"]) == ("Marker rule 2", "low", True)
    diff = ok(analyst.get(f"{path}/diff", params={"a": 1, "b": 2}))["diff"]
    assert "-level: high" in diff
    assert "+level: low" in diff
    refused(analyst.patch(path, json={"active_version": 9}), 404, "not_found")
    stored = db.scalars(select(RuleVersion).where(RuleVersion.rule_id == created["id"]).order_by(RuleVersion.number))
    assert [v.source for v in stored] == [RULE, changed]


@pytest.mark.parametrize(
    ("source", "code"),
    [
        ("not yaml: [", "sigma_invalid"),
        (RULE.replace("condition: selection", "condition: selection | count() > 5"), "sigma_unsupported"),
        (RULE.replace("|endswith", "|expand"), "sigma_unsupported"),
        (RULE.replace("condition: selection", "condition: nothing"), "sigma_invalid"),
        (RULE.replace("|endswith", "|nonsense"), "sigma_unsupported"),
        ("a: &x [1]\nb: *x", "sigma_invalid"),
        (RULE.replace("7d3e0f3a-5b1c-4f0e-9d55-0a4c5a1f2b10", "1"), "sigma_invalid"),
    ],
)
def test_bad_rules_are_refused_with_a_reason(analyst: TestClient, source: str, code: str) -> None:
    for path in ("/api/v1/rules", "/api/v1/rules/validate"):
        answer = analyst.post(path, json={"source": source})
        assert answer.status_code == 422, answer.text
        assert answer.json()["error"]["code"] in ({code, "sigma_invalid"} if "nonsense" in source else {code})
        assert answer.json()["error"]["message"]


def test_bench(analyst: TestClient) -> None:
    baseline = ok(analyst.post("/api/v1/rules/test", json={"source": RULE, "against": "baseline"}))
    assert baseline["applicable"] > 10
    run = judged(analyst, analyst.post("/api/v1/runs/synthetic", json={"simulation_id": "win-user-discovery"}))
    body = {"source": RULE, "against": "run", "run_id": run["id"]}
    result = ok(analyst.post("/api/v1/rules/test", json=body))
    assert result["matched"] >= 1
    assert result["results"][0]["matched"] is True
    assert result["results"][0]["explanation"]["matched"] is True
    refused(analyst.post("/api/v1/rules/test", json={"source": RULE, "against": "run"}), 422, "invalid")
    pasted = {"source": RULE, "against": "text", "text": "garbage"}
    refused(analyst.post("/api/v1/rules/test", json=pasted), 422, "telemetry_invalid")


CUSTOM = library.sources()["win-user-discovery"].replace("id: win-user-discovery", "id: my-discovery")


def test_custom_simulations(analyst: TestClient) -> None:
    refused(
        analyst.post("/api/v1/simulations", json={"source": library.sources()["win-user-discovery"]}), 409, "conflict"
    )
    first = ok(analyst.post("/api/v1/simulations", json={"source": CUSTOM}), 201)
    assert (first["origin"], first["current_version"]) == ("custom", 1)
    run = judged(analyst, analyst.post("/api/v1/runs/synthetic", json={"simulation_id": "my-discovery"}))
    second = ok(analyst.post("/api/v1/simulations", json={"source": CUSTOM + "\n# changed\n"}), 201)
    assert second["current_version"] == 2
    judged(analyst, analyst.post(f"/api/v1/runs/{run['id']}/evaluate"), 202)  # still judged by version 1
    ok(analyst.post("/api/v1/simulations/my-discovery/archive"))
    refused(analyst.post("/api/v1/runs/synthetic", json={"simulation_id": "my-discovery"}), 409, "conflict")
    assert "my-discovery" not in {s["id"] for s in ok(analyst.get("/api/v1/simulations"))}
    refused(analyst.post("/api/v1/simulations/win-user-discovery/archive"), 409, "conflict")


def test_a_definition_cannot_carry_a_command(analyst: TestClient) -> None:
    for extra in ("command: [/bin/sh]", "lab_agent: {test_id: x-test, sha256: " + "a" * 64 + ", command: id}"):
        answer = analyst.post("/api/v1/simulations", json={"source": f"{CUSTOM.split('lab_agent:')[0]}\n{extra}\n"})
        error = refused(answer, 422, "definition_invalid")
        assert "command" in error["message"]


def test_atomics_hold_no_commands(admin: TestClient, db: Any) -> None:
    page = ok(admin.get("/api/v1/atomics", params={"technique": "T1033", "platform": "linux"}))
    assert page["total"] >= 1
    assert "command" not in AtomicTestRow.__table__.columns
    source = (FIXTURES / "atomics" / "T1033.yaml").read_text()
    result = ok(admin.post("/api/v1/atomics/import", json={"source": source}))
    assert result["added"] == 0
    assert result["updated"] > 0
    for row in db.scalars(select(AtomicTestRow).where(AtomicTestRow.technique == "T1033")):
        assert len(row.command_sha256) == 64
        assert "whoami.exe /all" not in str(vars(row))
    refused(admin.post("/api/v1/atomics/import", json={}), 422, "invalid")
    refused(admin.post("/api/v1/atomics/import", json={"source": "x: 1"}), 422, "atomic_invalid")
    refused(admin.post("/api/v1/atomics/import", json={"technique": "../../etc"}), 422, "invalid")


def test_atomic_template_is_a_valid_starting_point(analyst: TestClient) -> None:
    items = ok(analyst.get("/api/v1/atomics", params={"q": "system owner", "limit": 200}))["items"]
    assert items
    for item in items[:10]:
        source = ok(analyst.get(f"/api/v1/atomics/{item['guid']}/template"))["source"]
        assert (
            ok(analyst.post("/api/v1/simulations/validate", json={"source": source}))["technique"] == item["technique"]
        )


def test_openapi_describes_the_api(viewer: TestClient) -> None:
    assert ok(viewer.get("/api/v1/openapi.json"))["info"]["title"].startswith("Purple Team")


def test_the_api_document_is_up_to_date(app: FastAPI) -> None:
    assert build_api_doc.render(app) == build_api_doc.DOC.read_text(encoding="utf-8"), "run scripts/build_api_doc.py"
