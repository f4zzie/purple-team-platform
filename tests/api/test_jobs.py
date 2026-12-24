"""Background jobs: requests answer at once, work is never lost or done twice, and nobody waits for a lock."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select, update

from backend.app.models import Job, Run, UserSession, now
from backend.app.services import auth, jobs, runs
from backend.app.services.jobs import Worker
from tests.api.test_telemetry import sysmon, target
from tests.conftest import Login, finished, judged, ok, refused

__all__ = ["target"]
SYNTHETIC = {"simulation_id": "win-user-discovery"}


@pytest.fixture
def worker(app: FastAPI, anonymous: TestClient) -> Worker:
    """The worker without its thread, so that a test decides when it works."""
    found: Worker = app.state.jobs
    found.stop()
    found.stopping.clear()
    return found


def start(client: TestClient, path: str = "/api/v1/runs/synthetic", body: Any = None, status: int = 201) -> Any:
    return ok(client.post(path, json=SYNTHETIC if body is None else body), status)


def test_a_request_does_not_wait_for_the_judgement(analyst: TestClient, viewer: TestClient, worker: Worker) -> None:
    run = start(analyst)
    assert (run["status"], run["verdict"]) == ("completed", None)
    assert (run["job"]["state"], run["job"]["subject"]) == ("queued", run["id"])
    seen = ok(viewer.get(f"/api/v1/runs/{run['id']}"))
    assert (seen["verdicts"], seen["job"]["id"]) == ([], run["job"]["id"])

    assert worker.run_one() is True
    job = ok(viewer.get(f"/api/v1/jobs/{run['job']['id']}"))
    assert (job["state"], job["done"], job["attempts"], job["error"]) == ("done", 1, 1, "")
    done = ok(viewer.get(f"/api/v1/runs/{run['id']}"))
    assert job["result"]["evaluated"][0]["after"] == done["verdict"]
    assert worker.run_one() is False
    assert ok(viewer.get("/api/v1/jobs", params={"state": "done"}))["total"] == 1
    refused(viewer.get("/api/v1/jobs/00000000-0000-4000-8000-000000000000"), 404, "not_found")


def test_the_same_request_twice_is_one_job(analyst: TestClient, worker: Worker, db: Any) -> None:
    run = start(analyst)
    worker.run_one()
    path = f"/api/v1/runs/{run['id']}/evaluate"
    first, second = (start(analyst, path, {}, 202)["job"] for _ in range(2))
    assert first["id"] == second["id"]
    assert db.get(Job, first["id"]).joined == 1
    worker.run_one()
    assert worker.run_one() is False
    third = start(analyst, path, {}, 202)["job"]
    assert third["id"] != first["id"], "a finished job is not reused"


def test_evidence_that_arrives_during_the_judgement_is_not_missed(
    analyst: TestClient, target: str, worker: Worker, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A job that is running has read the old evidence, so later evidence needs a job of its own."""
    run = manual_run_unjudged(analyst, target)
    worker.run_one()
    event = sysmon(runs_start(run) + timedelta(seconds=10), "whoami /all", 51, 2)
    real, jobs_seen = runs.evaluate, []

    def evaluate(*args: Any) -> Any:
        if not jobs_seen:
            jobs_seen.append(None)
            body = {"content": json.dumps(event)}
            jobs_seen.append(ok(analyst.post("/api/v1/telemetry/upload", json=body))["job"])
        return real(*args)

    monkeypatch.setattr(runs, "evaluate", evaluate)
    first = start(analyst, f"/api/v1/runs/{run['id']}/evaluate", {}, 202)["job"]
    worker.run_one()
    assert jobs_seen[1]["id"] != first["id"]
    assert ok(analyst.get(f"/api/v1/runs/{run['id']}"))["verdict"] == "TELEMETRY_MISSING"
    worker.run_one()
    assert ok(analyst.get(f"/api/v1/runs/{run['id']}"))["verdict"] == "MISSED_NO_RULE"


def manual_run_unjudged(client: TestClient, target: str) -> dict[str, Any]:
    begin = now() - timedelta(hours=1)
    body = SYNTHETIC | {"target_id": target, "started_at": begin.isoformat()}
    body |= {"ended_at": (begin + timedelta(minutes=2)).isoformat()}
    return start(client, "/api/v1/runs/external", body)  # type: ignore[no-any-return]


def runs_start(run: dict[str, Any]) -> Any:
    return datetime.fromisoformat(run["started_at"])


def test_a_campaign_continues_after_a_stop(analyst: TestClient, worker: Worker, db: Any) -> None:
    items = [SYNTHETIC | {"host": f"WIN-{n}"} for n in range(3)]
    created = start(analyst, "/api/v1/campaigns", {"name": "Stopped", "items": items, "seed": 1})
    assert created["job"]["total"] == 3
    worker.stopping.set()  # the server is told to stop while the first run is generated
    worker.run_one()
    job = ok(analyst.get(f"/api/v1/jobs/{created['job']['id']}"))
    assert (job["state"], job["done"], job["attempts"]) == ("queued", 1, 0)
    other = start(analyst, "/api/v1/campaigns", {"name": "Other", "items": items, "seed": 1})
    pair = {"before": created["id"], "after": other["id"]}
    refused(analyst.get("/api/v1/campaigns/compare", params=pair), 409, "unfinished")
    assert "Only 1 of 3 runs were judged" in analyst.get(f"/api/v1/reports/campaign/{created['id']}").text

    first = db.scalar(select(Run.id).where(Run.campaign_id == created["id"]))
    worker.stopping.clear()
    worker.run_one()
    ids = db.scalars(select(Run.id).where(Run.campaign_id == created["id"])).all()
    assert len(ids) == 3
    assert first in ids, "the finished run was kept and not generated again"
    worker.run_one()
    assert ok(analyst.get("/api/v1/campaigns/compare", params=pair))["changes"]["unchanged"] == 3


def test_a_campaign_uses_the_rules_of_its_start(analyst: TestClient, worker: Worker, db: Any) -> None:
    created = start(analyst, "/api/v1/campaigns", {"name": "Rules", "items": [SYNTHETIC]})
    rule = next(r for r in ok(analyst.get("/api/v1/rules")) if not r["enabled"])
    ok(analyst.patch(f"/api/v1/rules/{rule['id']}", json={"enabled": True}))
    worker.run_one()
    run = db.scalar(select(Run).where(Run.campaign_id == created["id"]))
    assert rule["id"] not in run.enabled_rules


def test_a_campaign_is_checked_before_anything_is_stored(analyst: TestClient, worker: Worker, db: Any) -> None:
    bad = {"simulation_id": "linux-history-clear", "options": {"blocked": True}}
    refused(analyst.post("/api/v1/campaigns", json={"name": "x", "items": [SYNTHETIC, bad]}), 422, "invalid")
    missing = {"simulation_id": "no-such-thing"}
    refused(analyst.post("/api/v1/campaigns", json={"name": "x", "items": [SYNTHETIC, missing]}), 404, "not_found")
    assert db.scalar(select(func.count()).select_from(Run)) == 0


def test_jobs_of_a_crashed_server_run_again_but_not_forever(analyst: TestClient, worker: Worker, db: Any) -> None:
    run = start(analyst)
    job_id = run["job"]["id"]
    for attempts, state in ((1, "queued"), (2, "queued"), (3, "failed")):
        db.execute(update(Job).values(state="running", attempts=attempts))
        db.commit()
        worker.recover()
        assert ok(analyst.get(f"/api/v1/jobs/{job_id}"))["state"] == state
    assert "Interrupted 3 times" in ok(analyst.get(f"/api/v1/runs/{run['id']}"))["job"]["error"]


def test_a_full_queue_refuses_people_but_no_telemetry(
    analyst: TestClient, target: str, worker: Worker, monkeypatch: pytest.MonkeyPatch, db: Any
) -> None:
    run = manual_run_unjudged(analyst, target)
    monkeypatch.setattr(jobs, "MAX_WAITING", 1)
    answer = analyst.post("/api/v1/runs/synthetic", json=SYNTHETIC)
    refused(answer, 429, "busy")
    assert answer.headers["retry-after"] == "60"
    assert db.scalar(select(func.count()).select_from(Run)) == 1, "nothing of the refused request is stored"
    event = sysmon(runs_start(run), "whoami", 52, 3)
    pushed = ok(analyst.post("/api/v1/telemetry/upload", json={"content": json.dumps(event)}))
    assert (pushed["events"], pushed["job"]["state"]) == (1, "queued")


def test_a_run_that_is_deleted_while_it_is_judged(
    app: FastAPI, analyst: TestClient, worker: Worker, monkeypatch: pytest.MonkeyPatch, db: Any
) -> None:
    run = start(analyst)
    real = runs.evaluate

    def evaluate(*args: Any) -> Any:
        with app.state.db.sessions.begin() as other:
            other.execute(delete(Run).where(Run.id == run["id"]))
        return real(*args)

    monkeypatch.setattr(runs, "evaluate", evaluate)
    worker.run_one()
    job = ok(analyst.get(f"/api/v1/jobs/{run['job']['id']}"))
    assert job["state"] == "failed"
    assert "deleted" in job["error"]
    refused(analyst.get(f"/api/v1/runs/{run['id']}"), 404, "not_found")
    refused(analyst.post(f"/api/v1/runs/{run['id']}/evaluate"), 404, "not_found")


def test_unexpected_errors_are_not_shown(analyst: TestClient, worker: Worker, monkeypatch: pytest.MonkeyPatch) -> None:
    run = start(analyst)
    monkeypatch.setattr(runs, "evaluate", lambda *_: 1 / 0)
    worker.run_one()
    job = ok(analyst.get(f"/api/v1/jobs/{run['job']['id']}"))
    assert (job["state"], job["error"]) == ("failed", "Something went wrong. See the server log.")


def test_nobody_waits_while_a_run_is_judged(analyst: TestClient, login: Login, monkeypatch: pytest.MonkeyPatch) -> None:
    """SQLite has one writer. The computation must not hold the lock, or signing in would wait for its end."""
    run = judged(analyst, analyst.post("/api/v1/runs/synthetic", json=SYNTHETIC))
    computing, release = threading.Event(), threading.Event()
    real = runs.evaluate

    def slow(*args: Any) -> Any:
        computing.set()
        assert release.wait(30)
        return real(*args)

    monkeypatch.setattr(runs, "evaluate", slow)
    job = start(analyst, f"/api/v1/runs/{run['id']}/evaluate", {}, 202)["job"]
    assert computing.wait(10)
    try:
        began = time.monotonic()
        login("viewer")  # writes a session and an audit entry
        note = {"name": "during", "origin": "synthetic"}
        ok(analyst.post("/api/v1/attack/snapshots", json=note), 201)
        assert time.monotonic() - began < 10, "SQLite would give up after 15 seconds"
        assert ok(analyst.get(f"/api/v1/jobs/{job['id']}"))["state"] == "running"
    finally:
        release.set()
    finished(analyst, job)


def test_signing_out_during_another_request_is_no_server_error(
    app: FastAPI, analyst: TestClient, monkeypatch: pytest.MonkeyPatch, db: Any
) -> None:
    db.execute(update(UserSession).values(last_seen_at=now() - timedelta(minutes=5)))
    db.commit()

    def signed_out_now() -> Any:
        """Called by find_session after it has read the session and before it writes to it."""
        with app.state.db.sessions.begin() as other:
            other.execute(delete(UserSession))
        return now()

    monkeypatch.setattr(auth, "now", signed_out_now)
    refused(analyst.get("/api/v1/auth/me"), 401, "unauthenticated")
