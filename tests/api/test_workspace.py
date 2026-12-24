"""An installation owns one tenant/project database, including all derived evidence."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app.main import create_app
from backend.app.models import AuditEntry
from tests.api.test_certainty import synthetic
from tests.conftest import BASE, PASSWORD, _fill, make_settings, ok, refused


def sign_in(client: TestClient, name: str) -> None:
    body = {"username": name, "password": PASSWORD}
    client.headers["X-CSRF-Token"] = ok(client.post("/api/v1/auth/login", json=body))["csrf_token"]


@pytest.mark.parametrize(("tenant", "project"), [("blue", "two"), ("green", "one")])
def test_project_boundary(tmp_path: Path, tenant: str, project: str) -> None:
    first = f"sqlite:///{tmp_path / 'first.db'}"
    second = f"sqlite:///{tmp_path / 'second.db'}"
    for url in (first, second):
        _fill(url)
    a = create_app(make_settings(database_url=first, tenant_id="blue", project_id="one"))
    b = create_app(make_settings(database_url=second, tenant_id=tenant, project_id=project))
    with TestClient(a, base_url=BASE) as owner, TestClient(b, base_url=BASE) as other:
        sign_in(owner, "analyst1")
        run = synthetic(owner)
        events = ok(owner.get("/api/v1/events?limit=1"))
        event_id = events["items"][0]["id"]
        raw = f"/api/v1/events/{event_id}"
        assert "raw" in ok(owner.get(raw))
        export = f"/api/v1/reports/run/{run['id']}?format=json&download=true"
        assert owner.get(export).status_code == 200
        other.cookies.update(owner.cookies)
        for path in (raw, export, "/api/v1/events", "/api/v1/alerts"):
            refused(other.get(path), 401, "unauthenticated")
        sign_in(other, "analyst1")
        for path in (raw, export, f"/api/v1/runs/{run['id']}"):
            assert other.get(path).status_code == 404
        for path in ("events?host=x", "alerts?q=x", "events?origin=synthetic", "alerts?origin=synthetic"):
            assert ok(other.get(f"/api/v1/{path}&limit=1&offset=0")) == {"items": [], "total": 0}
        refused(other.get(raw, headers={"X-Tenant-Id": "blue", "X-Project-Id": "one"}), 403, "wrong_workspace")
        refused(other.get("/api/v1/events?tenant_id=blue&project_id=one"), 403, "wrong_workspace")
        with a.state.db.sessions() as db:
            logs = list(db.scalars(select(AuditEntry).where(AuditEntry.action == "evidence.read")))
            assert {row.object_id for row in logs} >= {"/api/v1/events/{event_id}", "/api/v1/reports/run/{run_id}"}
            assert all(row.details == {"tenant": "blue", "project": "one"} for row in logs)
        sign_in(owner, "viewer1")
        refused(owner.get(raw), 403, "forbidden")
        assert ok(owner.get("/api/v1/events"))["items"][0]["summary"] == "Restricted"
        a.state.settings.project_members = "analyst1"
        for path in (raw, export, "/api/v1/events?offset=0", "/api/v1/alerts?q=test"):
            refused(owner.get(path), 403, "not_member")
    wrong = create_app(make_settings(database_url=first, tenant_id=tenant, project_id=project))
    with pytest.raises(RuntimeError, match="another tenant or project"), TestClient(wrong, base_url=BASE):
        pytest.fail("A different scope must never open this database")


def test_lab_detail_and_every_report_format_require_analyst(
    admin: TestClient,
    analyst: TestClient,
    viewer: TestClient,
) -> None:
    from tests.api.test_telemetry import HOST, manual_run

    body = {"hostname": HOST, "platform": "windows", "lab_confirmed": True}
    target = ok(admin.post("/api/v1/targets", json=body), 201)["id"]
    run_id = manual_run(analyst, target)["id"]
    assert ok(viewer.get("/api/v1/runs?origin=lab&limit=1&offset=0"))["total"] == 0
    assert viewer.get(f"/api/v1/runs/{run_id}").status_code == 404
    for fmt in ("html", "json", "csv"):
        path = f"/api/v1/reports/run/{run_id}?format={fmt}&download=true"
        assert viewer.get(path).status_code == 404
        assert analyst.get(path).status_code == 200
