"""The server's half of the safety model, spoken to directly over the agent protocol."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app.config import ROOT
from backend.app.models import AgentJob, Authorization
from backend.app.security import Signer
from tests.conftest import finished, make_settings, ok, refused

HOST = "lnx-lab-09"


ACCEPTED = {"accepted": True, "duplicate": False}


def when(**delta: float) -> str:
    return (datetime.now(UTC) + timedelta(**delta)).isoformat()


class FakeAgent:
    def __init__(self, admin: TestClient, wire: TestClient):
        target = {"hostname": HOST, "platform": "linux", "lab_confirmed": True}
        self.target_id = ok(admin.post("/api/v1/targets", json=target), 201)["id"]
        created = ok(admin.post("/api/v1/agents", json={"name": "a1", "target_id": self.target_id}), 201)
        self.id, self.token, self.key = created["id"], created["token"], created["server_public_key"]
        self.wire = wire

    def _post(self, path: str, body: dict[str, Any]) -> Any:
        return self.wire.post(f"/api/v1/agent/{path}", json=body, headers={"Authorization": f"Bearer {self.token}"})

    def poll(self, hostname: str = HOST, skew: float = 0, **extra: Any) -> Any:
        body = extra | {
            "version": "1",
            "hostname": hostname,
            "platform": "linux",
            "execute_enabled": True,
            "agent_time": when(seconds=skew),
        }
        return self._post("poll", body)

    def job(self, **extra: Any) -> dict[str, Any]:
        envelope = ok(self.poll(**extra))
        payload = base64.b64decode(envelope["payload"])
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(self.key))
        key.verify(base64.b64decode(envelope["signature"]), payload)
        return json.loads(payload)  # type: ignore[no-any-return]

    def ack(self, job_id: str, instance: str = "instance-a") -> Any:
        return self._post(f"jobs/{job_id}/ack", {"instance": instance})

    def report(self, job_id: str, status: str, **extra: Any) -> Any:
        body = {"status": status, "hostname": HOST, "started_at": when(), "ended_at": when(), "agent_time": when()}
        return self._post(f"jobs/{job_id}/result", body | extra)


@pytest.fixture
def agent(admin: TestClient, anonymous: TestClient) -> FakeAgent:
    return FakeAgent(admin, anonymous)


def authorize(admin: TestClient, agent: FakeAgent, **changes: Any) -> dict[str, Any]:
    body = {
        "statement": "Approved for the detection lab, ticket 42",
        "target_ids": [agent.target_id],
        "techniques": ["T1033"],
        "not_before": when(minutes=-1),
        "expires_at": when(hours=1),
    }
    return ok(admin.post("/api/v1/authorizations", json=body | changes), 201)


def run_of(client: TestClient, run_id: str) -> dict[str, Any]:
    """The run, once a job that concerns it is over."""
    run = ok(client.get(f"/api/v1/runs/{run_id}"))
    if run["job"]:
        finished(client, run["job"])
        run = ok(client.get(f"/api/v1/runs/{run_id}"))
    return run


def queue(client: TestClient, agent: FakeAgent, mode: str = "dry_run", auth: str | None = None) -> Any:
    body = {"simulation_id": "linux-user-discovery", "agent_id": agent.id, "mode": mode, "authorization_id": auth}
    return client.post("/api/v1/runs/agent", json=body)


def test_a_job_names_a_test_and_never_a_command(analyst: TestClient, agent: FakeAgent) -> None:
    run = ok(queue(analyst, agent), 201)
    job = agent.job()
    assert set(job) == {
        "v", "job_id", "agent_id", "run_id", "test_id", "definition_sha256", "marker", "mode", "issued_at", "expires_at",
        "authorization",
    }  # fmt: skip
    assert (job["test_id"], job["mode"], job["authorization"]) == ("linux-id", "dry_run", None)
    assert job["marker"] == run["marker"]
    assert agent.poll().status_code == 204, "a job is handed out once"


@pytest.mark.parametrize("field", ["command", "args", "test_id", "sha256", "definition"])
def test_the_api_takes_no_command(analyst: TestClient, agent: FakeAgent, field: str) -> None:
    body = {"simulation_id": "linux-user-discovery", "agent_id": agent.id, field: "id; uname"}
    refused(analyst.post("/api/v1/runs/agent", json=body), 422, "invalid")


def test_dry_run_is_reported_as_not_executed(analyst: TestClient, agent: FakeAgent) -> None:
    run = ok(queue(analyst, agent), 201)
    job = agent.job()
    refused(agent.report(job["job_id"], "completed"), 422, "invalid")
    assert ok(agent.report(job["job_id"], "dry_run", detail="Would run: /usr/bin/id")) == ACCEPTED
    done = run_of(analyst, run["id"])
    assert (done["status"], done["verdict"]) == ("dry_run", "NOT_EXECUTED")
    assert "nothing was executed" in done["verdicts"][0]["summary"]
    refused(agent.report(job["job_id"], "dry_run"), 409, "other_result")


def test_execution_needs_a_fitting_authorisation(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    refused(queue(analyst, agent, "execute"), 403, "not_authorized")
    wrong_technique = authorize(admin, agent, techniques=["T1082"])
    refused(queue(analyst, agent, "execute", wrong_technique["id"]), 403, "not_authorized")
    later = authorize(admin, agent, not_before=when(hours=1), expires_at=when(hours=2))
    refused(queue(analyst, agent, "execute", later["id"]), 403, "not_authorized")
    other = ok(
        admin.post("/api/v1/targets", json={"hostname": "other", "platform": "linux", "lab_confirmed": True}), 201
    )
    elsewhere = authorize(admin, agent, target_ids=[other["id"]])
    refused(queue(analyst, agent, "execute", elsewhere["id"]), 403, "not_authorized")
    good = authorize(admin, agent)
    run = ok(queue(analyst, agent, "execute", good["id"]), 201)
    job = agent.job()
    assert job["authorization"]["id"] == good["id"]
    assert job["authorization"]["targets"] == [HOST]
    assert ok(agent.report(job["job_id"], "completed", exit_code=0, pid=4711, output="uid=1000")) == ACCEPTED
    done = run_of(analyst, run["id"])
    assert (done["status"], done["agent_pid"], done["verdict"]) == ("completed", 4711, "TELEMETRY_MISSING")


def test_revoking_stops_a_waiting_job(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    good = authorize(admin, agent)
    run = ok(queue(analyst, agent, "execute", good["id"]), 201)
    ok(admin.post(f"/api/v1/authorizations/{good['id']}/revoke"))
    assert agent.poll().status_code == 204
    done = run_of(analyst, run["id"])
    assert (done["status"], done["verdict"]) == ("refused", "NOT_EXECUTED")
    assert "revoked" in done["status_reason"]


def test_deactivating_the_target_stops_a_waiting_job(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    good = authorize(admin, agent)
    ok(queue(analyst, agent, "execute", good["id"]), 201)
    ok(admin.patch(f"/api/v1/targets/{agent.target_id}", json={"active": False}))
    assert agent.poll().status_code == 204


def test_editing_the_table_does_not_widen_an_authorisation(
    admin: TestClient, analyst: TestClient, agent: FakeAgent, db: Any
) -> None:
    narrow = authorize(admin, agent, techniques=["T1082"])
    row = db.get(Authorization, narrow["id"])
    row.techniques = ["T1033"]
    db.commit()
    refused(queue(analyst, agent, "execute", narrow["id"]), 403, "not_authorized")
    row.payload = row.payload.replace("T1082", "T1033")
    db.commit()
    assert "signature" in refused(queue(analyst, agent, "execute", narrow["id"]), 403, "not_authorized")["message"]


def test_authorisation_limits(admin: TestClient, agent: FakeAgent) -> None:
    base = {
        "statement": "Approved for the detection lab",
        "target_ids": [agent.target_id],
        "techniques": ["T1033"],
        "not_before": when(),
        "expires_at": when(days=2),
    }
    for change in (
        {"expires_at": when(days=60)},
        {"expires_at": when(hours=-1)},
        {"techniques": ["T9999"]},
        {"techniques": ["*"]},
        {"statement": "ok"},
        {"target_ids": ["00000000-0000-4000-8000-000000000000"]},
    ):
        refused(admin.post("/api/v1/authorizations", json=base | change), 422, "invalid")


@pytest.mark.parametrize("name", ["*", "10.0.0.5", "lab-*", "a b", "-x", "x" * 254, "../etc"])
def test_targets_are_single_host_names(admin: TestClient, name: str) -> None:
    body = {"hostname": name, "platform": "linux", "lab_confirmed": True}
    refused(admin.post("/api/v1/targets", json=body), 422, "invalid")


def test_targets_need_the_lab_confirmation(admin: TestClient) -> None:
    refused(admin.post("/api/v1/targets", json={"hostname": "srv", "platform": "linux"}), 422, "invalid")


def test_a_token_works_on_its_own_host_only(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    ok(queue(analyst, agent), 201)
    refused(agent.poll("prod-db-01"), 403, "wrong_host")
    page = ok(admin.get("/api/v1/audit", params={"action": "agent.wrong_host"}))
    assert page["items"][0]["details"]["reported"] == "prod-db-01"
    ok(admin.post(f"/api/v1/agents/{agent.id}/revoke"))
    refused(agent.poll(), 401, "unauthenticated")


def test_agents_cannot_answer_for_each_other(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    ok(queue(analyst, agent), 201)
    job = agent.job()
    second = ok(admin.post("/api/v1/agents", json={"name": "a2", "target_id": agent.target_id}), 201)
    agent.token = second["token"]
    refused(agent.report(job["job_id"], "dry_run"), 404, "not_found")


def test_unanswered_jobs_expire(analyst: TestClient, agent: FakeAgent, db: Any) -> None:
    run = ok(queue(analyst, agent), 201)
    job = db.scalars(select(AgentJob)).one()
    job.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    assert agent.poll().status_code == 204
    done = run_of(analyst, run["id"])
    assert (done["status"], done["verdict"]) == ("expired", "NOT_EXECUTED")


def test_a_lost_result_is_not_called_not_executed(
    admin: TestClient, analyst: TestClient, agent: FakeAgent, db: Any
) -> None:
    """The job was handed over, so the test may well have run."""
    run = ok(queue(analyst, agent, "execute", authorize(admin, agent)["id"]), 201)
    agent.job()
    job = db.scalars(select(AgentJob)).one()
    job.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    done = run_of(analyst, run["id"])
    assert (done["status"], done["execution"], done["verdict"]) == ("no_result", "UNKNOWN", "INSUFFICIENT_EVIDENCE")


@pytest.mark.parametrize(
    ("result", "execution", "verdict"),
    [
        ({"status": "failed", "exit_code": 1, "pid": 4711}, "EXECUTION_FAILED", "EXECUTION_FAILED"),
        ({"status": "timeout", "pid": 4711}, "EXECUTION_FAILED", "EXECUTION_FAILED"),
        ({"status": "failed", "detail": "permission denied"}, "NOT_EXECUTED", "NOT_EXECUTED"),
        ({"status": "refused", "reason": "out_of_scope"}, "NOT_EXECUTED", "NOT_EXECUTED"),
    ],
)
def test_the_outcome_of_the_program_decides_what_can_be_said(
    admin: TestClient, analyst: TestClient, agent: FakeAgent, result: dict[str, Any], execution: str, verdict: str
) -> None:
    run = ok(queue(analyst, agent, "execute", authorize(admin, agent)["id"]), 201)
    assert ok(agent.report(agent.job()["job_id"], **result)) == ACCEPTED
    done = run_of(analyst, run["id"])
    assert (done["execution"], done["verdict"]) == (execution, verdict)


def test_a_wrong_agent_clock_is_measured(analyst: TestClient, agent: FakeAgent) -> None:
    run = ok(queue(analyst, agent), 201)
    job = agent.job()
    late = {k: when(seconds=90) for k in ("started_at", "ended_at", "agent_time")}
    assert ok(agent.report(job["job_id"], "dry_run", **late)) == ACCEPTED
    done = run_of(analyst, run["id"])
    assert done["clock_skew_seconds"] == pytest.approx(90, abs=2)
    assert datetime.fromisoformat(done["started_at"]) <= datetime.now(UTC)


def test_impossible_result_times_are_refused(analyst: TestClient, agent: FakeAgent) -> None:
    ok(queue(analyst, agent), 201)
    job = agent.job()
    refused(agent.report(job["job_id"], "dry_run", started_at=when(days=-2)), 422, "invalid")


def test_simulations_without_an_agent_test(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    body = {"simulation_id": "linux-cron-persistence", "agent_id": agent.id}
    refused(analyst.post("/api/v1/runs/agent", json=body), 422, "invalid")
    body["simulation_id"] = "win-user-discovery"
    refused(analyst.post("/api/v1/runs/agent", json=body), 422, "invalid")


# --- delivery -----------------------------------------------------------------------------------

NEW = {"protocol": 2, "instance": "instance-a"}


def steps(client: TestClient, run_id: str) -> list[str]:
    return [s["name"] for s in ok(client.get(f"/api/v1/runs/{run_id}"))["steps"]]


def expire(db: Any) -> None:
    db.scalars(select(AgentJob)).one().expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()


def test_a_job_whose_delivery_was_lost_is_sent_again(analyst: TestClient, agent: FakeAgent) -> None:
    run = ok(queue(analyst, agent), 201)
    first = agent.job(**NEW)
    second = agent.job(**NEW)
    assert first["job_id"] == second["job_id"]
    assert agent.ack(first["job_id"]).status_code == 204
    assert agent.poll(**NEW).status_code == 204, "an acknowledged job is not sent again"
    assert ok(analyst.get(f"/api/v1/runs/{run['id']}"))["status"] == "running"
    assert steps(analyst, run["id"]) == ["queue", "send", "send", "acknowledge"]


def test_an_old_agent_gets_a_job_once(analyst: TestClient, agent: FakeAgent) -> None:
    """It executes without asking, so a second delivery could execute the test twice."""
    ok(queue(analyst, agent), 201)
    agent.job()
    assert agent.poll().status_code == 204
    assert agent.poll(**NEW).status_code == 204


def test_only_one_copy_of_an_agent_gets_the_job(analyst: TestClient, agent: FakeAgent) -> None:
    ok(queue(analyst, agent), 201)
    job_id = agent.job(**NEW)["job_id"]
    assert agent.job(**NEW | {"instance": "instance-b"})["job_id"] == job_id
    assert agent.ack(job_id, "instance-b").status_code == 204
    refused(agent.ack(job_id, "instance-a"), 409, "taken")
    assert agent.ack(job_id, "instance-b").status_code == 204, "asking again is harmless"


def test_a_job_that_is_over_is_not_acknowledged(analyst: TestClient, agent: FakeAgent, db: Any) -> None:
    run = ok(queue(analyst, agent), 201)
    job_id = agent.job(**NEW)["job_id"]
    expire(db)
    refused(agent.ack(job_id), 409, "job_over")
    done = ok(analyst.get(f"/api/v1/runs/{run['id']}"))
    assert (done["status"], done["execution"], done["verdict"]) == ("expired", "NOT_EXECUTED", "NOT_EXECUTED")
    assert "never confirmed" in done["status_reason"]
    refused(agent.ack("00000000-0000-4000-8000-000000000000"), 404, "not_found")


def test_a_revoked_permit_stops_a_job_that_was_already_fetched(
    admin: TestClient, analyst: TestClient, agent: FakeAgent
) -> None:
    permit = authorize(admin, agent)["id"]
    run = ok(queue(analyst, agent, "execute", permit), 201)
    job_id = agent.job(**NEW)["job_id"]
    ok(admin.post(f"/api/v1/authorizations/{permit}/revoke"))
    refused(agent.ack(job_id), 409, "not_authorized")
    done = ok(analyst.get(f"/api/v1/runs/{run['id']}"))
    assert (done["status"], done["verdict"]) == ("refused", "NOT_EXECUTED")
    assert "revoked" in done["status_reason"]


def test_a_repeated_result_is_stored_once(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    run = ok(queue(analyst, agent, "execute", authorize(admin, agent)["id"]), 201)
    job_id = agent.job(**NEW)["job_id"]
    agent.ack(job_id)
    fixed = {"exit_code": 0, "pid": 4711, "output": "uid=1000", "started_at": when(), "ended_at": when()}
    assert ok(agent.report(job_id, "completed", **fixed)) == ACCEPTED
    run_of(analyst, run["id"])
    before = steps(analyst, run["id"])
    for _ in range(2):  # the answer was lost, so the agent sends it again
        assert ok(agent.report(job_id, "completed", **fixed)) == {"accepted": True, "duplicate": True}
    assert steps(analyst, run["id"]) == before
    refused(agent.report(job_id, "failed", **fixed), 409, "other_result")
    assert run_of(analyst, run["id"])["status"] == "completed"


def test_a_late_result_replaces_the_missing_one(
    admin: TestClient, analyst: TestClient, agent: FakeAgent, db: Any
) -> None:
    run = ok(queue(analyst, agent, "execute", authorize(admin, agent)["id"]), 201)
    job_id = agent.job(**NEW)["job_id"]
    agent.ack(job_id)
    fixed = {"exit_code": 0, "pid": 4711, "started_at": when(), "ended_at": when()}
    expire(db)
    lost = ok(analyst.get(f"/api/v1/runs/{run['id']}"))
    assert (lost["status"], lost["execution"], lost["verdict"]) == ("no_result", "UNKNOWN", "INSUFFICIENT_EVIDENCE")
    assert ok(agent.report(job_id, "completed", **fixed)) == ACCEPTED
    found = run_of(analyst, run["id"])
    assert (found["status"], found["execution"], found["verdict"]) == ("completed", "EXECUTED", "TELEMETRY_MISSING")
    assert "late_result" in steps(analyst, run["id"])


def test_a_result_is_not_accepted_forever(admin: TestClient, analyst: TestClient, agent: FakeAgent, db: Any) -> None:
    ok(queue(analyst, agent, "execute", authorize(admin, agent)["id"]), 201)
    job_id = agent.job(**NEW)["job_id"]
    agent.ack(job_id)
    job = db.scalars(select(AgentJob)).one()
    job.created_at, job.expires_at = (datetime.now(UTC) - timedelta(days=d) for d in (9, 8))
    db.commit()
    ok(analyst.get("/api/v1/runs"))
    old = {"started_at": when(days=-9), "ended_at": when(days=-9)}
    refused(agent.report(job_id, "completed", **old), 409, "conflict")


def test_a_test_that_started_after_the_expiry_is_refused(
    admin: TestClient, analyst: TestClient, agent: FakeAgent, db: Any
) -> None:
    ok(queue(analyst, agent, "execute", authorize(admin, agent)["id"]), 201)
    job_id = agent.job(**NEW)["job_id"]
    agent.ack(job_id)
    job = db.scalars(select(AgentJob)).one()
    job.created_at, job.expires_at = (datetime.now(UTC) - timedelta(minutes=m) for m in (30, 15))
    db.commit()
    refused(agent.report(job_id, "completed", pid=1, exit_code=0), 422, "invalid")


def test_an_interrupted_test_has_an_unknown_outcome(admin: TestClient, analyst: TestClient, agent: FakeAgent) -> None:
    run = ok(queue(analyst, agent, "execute", authorize(admin, agent)["id"]), 201)
    job_id = agent.job(**NEW)["job_id"]
    agent.ack(job_id)
    assert ok(agent.report(job_id, "unknown", reason="interrupted", detail="the agent was stopped")) == ACCEPTED
    done = run_of(analyst, run["id"])
    assert (done["status"], done["execution"], done["verdict"]) == ("no_result", "UNKNOWN", "INSUFFICIENT_EVIDENCE")
    assert "the agent was stopped" in done["status_reason"]


@pytest.mark.parametrize("secret", ["", "development-only-secret-do-not-use-elsewhere", "short", "a" * 64])
def test_a_guessable_secret_admits_no_agent(app: FastAPI, admin: TestClient, agent: FakeAgent, secret: str) -> None:
    """Finding S5: whoever knows the secret can sign jobs that agents would execute."""
    app.state.settings.secret_key = make_settings(secret_key=secret).secret_key
    body = {"name": "a2", "target_id": agent.target_id}
    error = refused(admin.post("/api/v1/agents", json=body), 403, "development_secret")
    assert "ptp init" in error["message"]
    assert len(ok(admin.get("/api/v1/agents"))) == 1
    refused(queue(admin, agent), 403, "development_secret")
    refused(agent.poll(), 403, "development_secret")


def test_the_agent_knows_the_development_key() -> None:
    known = Signer(make_settings(secret_key="").secret_key.get_secret_value()).public_key
    assert f'developmentKey = "{known}"' in (ROOT / "integrations/agent/config.go").read_text()


def test_issuer_cannot_initiate_even_with_a_changed_display_name(
    admin: TestClient,
    agent: FakeAgent,
    db: Any,
) -> None:
    permit = authorize(admin, agent)["id"]
    refused(queue(admin, agent, "execute", permit), 403, "not_authorized")
    row = db.get(Authorization, permit)
    row.issued_by = "another"
    db.commit()
    refused(queue(admin, agent, "execute", permit), 403, "not_authorized")
    assert agent.poll().status_code == 204


def test_unstarted_legacy_self_approval_is_withheld(
    analyst: TestClient,
    admin: TestClient,
    agent: FakeAgent,
    db: Any,
) -> None:
    from backend.app.models import Run

    permit = authorize(admin, agent)["id"]
    run = ok(queue(analyst, agent, "execute", permit), 201)
    db.get(Run, run["id"]).created_by = "admin1"
    db.commit()
    assert agent.poll().status_code == 204
    assert run_of(analyst, run["id"])["status"] == "refused"


def test_approval_rechecked_before_ack(
    analyst: TestClient,
    admin: TestClient,
    agent: FakeAgent,
    db: Any,
) -> None:
    from backend.app.models import User

    permit = authorize(admin, agent)["id"]
    ok(queue(analyst, agent, "execute", permit), 201)
    job = agent.job(**NEW)
    officer = db.scalar(select(User).where(User.username == "admin1"))
    officer.active = False
    db.commit()
    refused(agent.ack(job["job_id"]), 409, "not_authorized")


def test_simulation_author_cannot_approve(
    analyst: TestClient,
    admin: TestClient,
    agent: FakeAgent,
    db: Any,
) -> None:
    from backend.app.models import SimulationVersion

    version = db.scalar(select(SimulationVersion).where(SimulationVersion.simulation_id == "linux-user-discovery"))
    version.created_by = "admin1"
    db.commit()
    permit = authorize(admin, agent)["id"]
    refused(queue(analyst, agent, "execute", permit), 403, "not_authorized")
