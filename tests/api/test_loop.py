"""The product's promise, over the API only: miss, suggestion, draft, activation, re-run, improvement."""

from __future__ import annotations

import csv
import io
import re
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend.app.services import demo, reports
from engine.simulations import library
from engine.verdicts import Verdict
from tests.conftest import finished, judged, ok, refused


def enable_shipped_rules(client: TestClient) -> None:
    ids = [r["id"] for r in ok(client.get("/api/v1/rules", params={"origin": "sigmahq"}))]
    assert ok(client.post("/api/v1/rules/bulk", json={"ids": ids, "enabled": True})) == {"changed": len(ids)}


@pytest.fixture
def campaign(analyst: TestClient) -> dict[str, Any]:
    enable_shipped_rules(analyst)
    body = {"name": "Baseline", "seed": demo.SEED, "items": [i.model_dump() for i in demo.items()]}
    created = ok(analyst.post("/api/v1/campaigns", json=body), 201)
    assert finished(analyst, created["job"])["result"]["runs"] == len(body["items"])
    return ok(analyst.get(f"/api/v1/campaigns/{created['id']}"))


def rerun(client: TestClient, campaign_id: str, name: str = "") -> dict[str, Any]:
    created = ok(client.post(f"/api/v1/campaigns/{campaign_id}/rerun", json={"name": name}), 201)
    finished(client, created["job"])
    return created


def test_the_demo_campaign_yields_every_verdict(campaign: dict[str, Any]) -> None:
    by_simulation = {v["simulation_id"]: v for v in campaign["verdicts"]}
    expected = {
        "win-service-install": "MISSED_RULE_FAILED",
        "win-scheduled-task": "MISSED_ALERT_NOT_RAISED",
        "win-clear-event-log": "DETECTED_LATE",
        "win-local-account": "TELEMETRY_PARTIAL",
        "win-lsass-memory": "TELEMETRY_MISSING",
        "win-wmi-process-create": "NOT_EXECUTED",
        "win-rundll32-proxy": "MISSED_NO_RULE",
        "win-powershell-encoded": "DETECTED",
        "win-uac-bypass-fodhelper": "POSSIBLY_DETECTED",
        "win-office-macro": "PREVENTED",
        "win-admin-share": "EXECUTION_FAILED",
    }
    assert {k: by_simulation[k]["verdict"] for k in expected} == expected
    # The remaining one means that a lab agent never reported back, which no synthetic run can imitate.
    assert set(expected.values()) == {v.value for v in Verdict} - {"INSUFFICIENT_EVIDENCE"}
    assert "DUPLICATES" in by_simulation["win-powershell-encoded"]["flags"]
    assert "CLOCK_SKEW_RECORDED" in by_simulation["win-shadow-copy-delete"]["flags"]
    for verdict in campaign["verdicts"]:
        assert verdict["summary"]
        assert verdict["reason"]


def test_figures_have_honest_denominators(campaign: dict[str, Any]) -> None:
    figures = campaign["metrics"]
    counts = figures["verdicts"]
    found = counts["DETECTED"] + counts["DETECTED_LATE"]
    missed = sum(n for name, n in counts.items() if name.startswith("MISSED"))
    assert figures["detected"] == found
    possible = counts["POSSIBLY_DETECTED"]
    assert possible == figures["possibly_detected"] == 1
    assert figures["judged"] == found + missed + possible
    assert figures["detection_rate"] == pytest.approx(found / (found + missed + possible), abs=1e-4)
    assert figures["executed"] == figures["expectations"] - counts["NOT_EXECUTED"] - counts["PREVENTED"]
    assert figures["observed"] == figures["executed"] - counts["EXECUTION_FAILED"]


def suggestion(client: TestClient, run_id: str, kind: str) -> dict[str, Any]:
    run = ok(client.get(f"/api/v1/runs/{run_id}"))
    return next(s for s in run["suggestions"] if s["kind"] == kind)


def test_the_loop_closes(analyst: TestClient, campaign: dict[str, Any]) -> None:
    runs = {v["simulation_id"]: v["run_id"] for v in campaign["verdicts"]}

    # 1. No rule covers the behaviour: accept a rule that was built from the observed events.
    new = suggestion(analyst, runs["win-rundll32-proxy"], "new_rule")
    assert new["validation"]["status"] == "validated_offline"
    assert new["event_ids"]
    accepted = ok(analyst.post(f"/api/v1/suggestions/{new['id']}/accept", json={}))
    rule = accepted["rule"]
    assert (accepted["status"], rule["enabled"]) == ("accepted", False), "accepting must not enable anything"

    # 2. A renamed binary escapes the rule: accept a revision. The old version stays active.
    revision = suggestion(analyst, runs["win-service-install"], "revise_rule")
    revised = ok(analyst.post(f"/api/v1/suggestions/{revision['id']}/accept", json={}))["rule"]
    assert (revised["active_version"], revised["latest_version"], revised["enabled"]) == (1, 2, True)

    # A re-run before anybody activated the drafts must not look better.
    idle = rerun(analyst, campaign["id"], "Nothing changed")
    same = ok(analyst.get("/api/v1/campaigns/compare", params={"before": campaign["id"], "after": idle["id"]}))
    assert same["changes"]["improved"] == same["changes"]["regressed"] == 0
    assert same["same_setup"] is True

    # 3. The user decides.
    ok(analyst.patch(f"/api/v1/rules/{rule['id']}", json={"enabled": True}))
    ok(analyst.patch(f"/api/v1/rules/{revised['id']}", json={"active_version": 2}))

    # 4. Same simulations, faults and seed; only the rules differ.
    after = rerun(analyst, campaign["id"])
    result = ok(analyst.get("/api/v1/campaigns/compare", params={"before": campaign["id"], "after": after["id"]}))
    improved = {
        i["simulation_id"]: (i["before"]["verdict"], i["after"]["verdict"])
        for i in result["items"]
        if i["change"] == "improved"
    }
    assert improved["win-rundll32-proxy"] == ("MISSED_NO_RULE", "DETECTED")
    assert improved["win-service-install"] == ("MISSED_RULE_FAILED", "DETECTED")
    assert result["changes"]["regressed"] == 0
    assert result["after"]["detection_rate"] > result["before"]["detection_rate"]

    # 5. The comparison report shows it.
    params = {"before": campaign["id"], "after": after["id"]}
    html = analyst.get("/api/v1/reports/compare", params=params).text
    assert "Synthetic data" in html
    assert "improved" in html
    rows = list(
        csv.DictReader(io.StringIO(analyst.get("/api/v1/reports/compare", params=params | {"format": "csv"}).text))
    )
    line = next(r for r in rows if r["simulation"] == "win-rundll32-proxy")
    assert (line["change"], line["before_verdict"], line["after_verdict"]) == ("improved", "MISSED_NO_RULE", "DETECTED")


def test_old_runs_keep_the_rules_of_their_time(analyst: TestClient, campaign: dict[str, Any]) -> None:
    """Enabling a rule later must not turn an old MISSED_NO_RULE into 'the SIEM raised no alert'."""
    run_id = next(v["run_id"] for v in campaign["verdicts"] if v["simulation_id"] == "win-rundll32-proxy")
    new = suggestion(analyst, run_id, "new_rule")
    rule = ok(analyst.post(f"/api/v1/suggestions/{new['id']}/accept", json={}))["rule"]
    ok(analyst.patch(f"/api/v1/rules/{rule['id']}", json={"enabled": True}))
    again = judged(analyst, analyst.post(f"/api/v1/runs/{run_id}/evaluate"), 202)
    assert again["verdict"] == "MISSED_NO_RULE"
    detail = ok(analyst.get(f"/api/v1/runs/{run_id}"))
    assert any("disabled rule" in n for n in detail["verdicts"][0]["notes"])
    kept = next(s for s in detail["suggestions"] if s["id"] == new["id"])
    assert kept["status"] == "accepted", "a decision survives a new evaluation"
    ids = [s["id"] for s in detail["suggestions"]]
    judged(analyst, analyst.post(f"/api/v1/runs/{run_id}/evaluate"), 202)
    assert [s["id"] for s in ok(analyst.get(f"/api/v1/runs/{run_id}"))["suggestions"]] == ids


def test_deciding_twice_and_editing(analyst: TestClient, campaign: dict[str, Any]) -> None:
    runs = {v["simulation_id"]: v["run_id"] for v in campaign["verdicts"]}
    new = suggestion(analyst, runs["win-dns-beacon"], "new_rule")
    path = f"/api/v1/suggestions/{new['id']}"
    refused(analyst.post(f"{path}/accept", json={"content": "title: broken"}), 422, "sigma_invalid")
    edited = new["content"].replace("title: ", "title: Edited ", 1)
    ok(analyst.post(f"{path}/accept", json={"content": edited}))
    refused(analyst.post(f"{path}/accept", json={}), 409, "conflict")
    refused(analyst.post(f"{path}/dismiss", json={}), 409, "conflict")
    revision = suggestion(analyst, runs["win-service-install"], "revise_rule")
    foreign = re.sub(r"(?m)^id: .*$", "id: 12345678-1234-4234-8234-123456789012", revision["content"])
    refused(analyst.post(f"/api/v1/suggestions/{revision['id']}/accept", json={"content": foreign}), 422, "invalid")
    gone = ok(analyst.post(f"/api/v1/suggestions/{revision['id']}/dismiss", json={"note": "Accepted risk"}))
    assert (gone["status"], gone["decision_note"]) == ("dismissed", "Accepted risk")


def test_run_detail_and_reports(analyst: TestClient, viewer: TestClient, campaign: dict[str, Any]) -> None:
    for verdict in campaign["verdicts"]:
        run = ok(viewer.get(f"/api/v1/runs/{verdict['run_id']}"))
        assert run["data_origin"] == "synthetic"
        known = {e["id"] for e in run["events"]}
        assert set(run["verdicts"][0]["event_ids"]) <= known
        assert all(e["data_origin"] == "synthetic" for e in run["events"])
        html = viewer.get(f"/api/v1/reports/run/{run['id']}")
        assert html.status_code == 200, verdict["simulation_id"]
        assert "Synthetic data." in html.text
        assert "script-src" not in html.headers["content-security-policy"]
        data = ok(viewer.get(f"/api/v1/reports/run/{run['id']}", params={"format": "json"}))
        assert data["verdicts"][0]["verdict"] == verdict["verdict"]
    report = viewer.get(f"/api/v1/reports/campaign/{campaign['id']}")
    assert report.status_code == 200
    assert f"{campaign['metrics']['detected']} of {campaign['metrics']['judged']} judged" in report.text
    table = viewer.get(f"/api/v1/reports/campaign/{campaign['id']}", params={"format": "csv"}).text
    assert len(list(csv.DictReader(io.StringIO(table)))) == campaign["metrics"]["expectations"]


def test_overview_coverage_and_snapshots(analyst: TestClient, campaign: dict[str, Any]) -> None:
    overview = ok(analyst.get("/api/v1/overview"))
    assert overview["metrics"]["detected"] == campaign["metrics"]["detected"]
    assert overview["trend"][0]["metrics"] == campaign["metrics"]
    # NOT_EXECUTED says nothing about detection, so it is not the "latest result" of its simulation.
    assert overview["metrics"]["verdicts"]["NOT_EXECUTED"] == 0
    lab = ok(analyst.get("/api/v1/overview", params={"origin": "lab"}))
    assert lab["metrics"]["expectations"] == lab["events"] == 0
    assert lab["metrics"]["detection_rate"] is None

    before = ok(analyst.post("/api/v1/attack/snapshots", json={"name": "Before"}), 201)
    matrix = ok(analyst.get("/api/v1/attack/matrix"))
    states = {t["id"]: t["coverage"]["state"] for c in matrix["tactics"] for t in c["techniques"] if t["coverage"]}
    children = {
        s["id"]: s["coverage"]["state"]
        for c in matrix["tactics"]
        for t in c["techniques"]
        for s in t["children"]
        if s["coverage"]
    }
    assert children["T1218.011"] == "validated_failing"
    assert children["T1003.001"] == "telemetry_gap"
    assert children["T1059.001"] == "validated_detected"
    assert states | children
    assert sum(matrix["summary"].values()) == 706

    run_id = next(v["run_id"] for v in campaign["verdicts"] if v["simulation_id"] == "win-rundll32-proxy")
    new = suggestion(analyst, run_id, "new_rule")
    rule = ok(analyst.post(f"/api/v1/suggestions/{new['id']}/accept", json={}))["rule"]
    ok(analyst.patch(f"/api/v1/rules/{rule['id']}", json={"enabled": True}))
    judged(analyst, analyst.post("/api/v1/runs/synthetic", json={"simulation_id": "win-rundll32-proxy"}))
    after = ok(analyst.post("/api/v1/attack/snapshots", json={"name": "After"}), 201)
    diff = ok(analyst.get("/api/v1/attack/snapshots/compare", params={"before": before["id"], "after": after["id"]}))
    assert {
        "technique": "T1218.011",
        "name": "Rundll32",
        "before": "validated_failing",
        "after": "validated_detected",
    } in diff["changes"]

    layer = ok(analyst.get("/api/v1/attack/navigator"))
    assert layer["domain"] == "enterprise-attack"
    assert any(t["techniqueID"] == "T1218.011" and t["score"] == 100 for t in layer["techniques"])


def test_same_seed_same_verdicts(analyst: TestClient) -> None:
    body = {"simulation_id": "win-user-discovery", "seed": 5, "options": {"noise": 0}}
    a, b = (judged(analyst, analyst.post("/api/v1/runs/synthetic", json=body)) for _ in range(2))
    assert a["verdict"] == b["verdict"]
    assert a["marker"] != b["marker"]
    first, second = (ok(analyst.get(f"/api/v1/runs/{r['id']}")) for r in (a, b))
    assert not {e["id"] for e in first["events"] if e["method"] != "host_window"} & {
        e["id"] for e in second["events"] if e["method"] != "host_window"
    }


def test_a_broken_feed_is_not_hidden_by_an_earlier_run_with_the_same_seed(analyst: TestClient) -> None:
    body = {"simulation_id": "win-user-discovery", "seed": 5, "options": {"noise": 0}}
    judged(analyst, analyst.post("/api/v1/runs/synthetic", json=body))
    body["options"] = {"noise": 0, "drop_feeds": ["*"]}
    broken = judged(analyst, analyst.post("/api/v1/runs/synthetic", json=body))
    # The first run's events lie in the same window of the same host, so the feed itself is not silent.
    assert broken["verdict"] in ("TELEMETRY_MISSING", "TELEMETRY_PARTIAL")
    detail = ok(analyst.get(f"/api/v1/runs/{broken['id']}"))
    assert detail["verdicts"][0]["event_ids"] == []


@pytest.mark.parametrize(
    "options",
    [
        {"noise": 501},
        {"alert_delay_seconds": -1},
        {"duplicate_alerts": 21},
        {"clock_skew_seconds": 1e9},
        {"unknown": 1},
    ],
)
def test_unreasonable_faults_are_refused(analyst: TestClient, options: dict[str, Any]) -> None:
    body = {"simulation_id": "win-user-discovery", "options": options}
    refused(analyst.post("/api/v1/runs/synthetic", json=body), 422, "invalid")


def test_unknown_objects(analyst: TestClient) -> None:
    zero = "00000000-0000-4000-8000-000000000000"
    refused(analyst.post("/api/v1/runs/synthetic", json={"simulation_id": "no-such-thing"}), 404, "not_found")
    for path in (
        f"runs/{zero}",
        f"campaigns/{zero}",
        f"rules/{zero}",
        f"reports/run/{zero}",
        "events/none",
        "nothing/here",
    ):
        refused(analyst.get(f"/api/v1/{path}"), 404, "not_found")
    refused(analyst.get("/api/v1/runs/not-a-uuid"), 422, "invalid")


@pytest.mark.parametrize("text", ["=1+1", "+1", "-2+3", "@SUM(A1)", "\t=1", "  =cmd", "\r=1", "\n=1"])
def test_csv_cells_cannot_become_formulas(text: str) -> None:
    assert reports.csv_cell(text) == "'" + text


def test_csv_cells_keep_ordinary_values() -> None:
    assert [reports.csv_cell(v) for v in ("a=b", -1.5, 0, None, "")] == ["a=b", -1.5, 0, "", ""]


def test_hostile_names_stay_text_in_reports(analyst: TestClient) -> None:
    name = '<script>alert(1)</script>"><img src=x>'
    definition = library.sources()["win-user-discovery"].replace("id: win-user-discovery", "id: hostile-name", 1)
    lines = [
        "description: '=HYPERLINK(\"http://example.test\")'" if x.startswith("description:") else x
        for x in definition.splitlines()
    ]
    assert ok(analyst.post("/api/v1/simulations", json={"source": "\n".join(lines)}), 201)["id"] == "hostile-name"
    items = [{"simulation_id": "hostile-name", "host": "WIN-X"}]
    created = ok(analyst.post("/api/v1/campaigns", json={"name": name, "items": items}), 201)
    finished(analyst, created["job"])
    answer = analyst.get(f"/api/v1/reports/campaign/{created['id']}")
    assert "<script" not in answer.text
    assert "<img" not in answer.text
    assert "&lt;script&gt;alert(1)" in answer.text
    assert "script-src" not in answer.headers["content-security-policy"]
    assert "default-src 'none'" in answer.headers["content-security-policy"]
