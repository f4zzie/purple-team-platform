"""Lab administration and the agent protocol."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Response
from pydantic import Field
from sqlalchemy import select

from backend.app.api.common import AwareDatetime, Body, Name, Note, Uuid, pick
from backend.app.deps import Admin, Analyst, Config, CurrentAgent, Db, Sign, Viewer
from backend.app.models import Agent, Authorization, IngestToken, LabTarget
from backend.app.services import lab

router = APIRouter()

_TARGET = ("id", "hostname", "platform", "description", "lab_confirmed", "active", "created_at", "created_by")
_AUTH = (
    "id", "statement", "issued_by", "targets", "techniques", "not_before", "expires_at", "created_at", "revoked_at",
    "revoked_by",
)  # fmt: skip
_AGENT = (
    "id", "name", "created_at", "created_by", "revoked_at", "last_seen_at", "version", "reported_hostname",
    "execute_enabled", "clock_skew_seconds",
)  # fmt: skip
_TOKEN = ("id", "name", "created_at", "created_by", "last_used_at", "revoked_at")


class NewTarget(Body):
    hostname: str = Field(min_length=1, max_length=253)
    platform: Literal["windows", "linux", "macos"]
    description: Note = ""
    lab_confirmed: bool = False


class Active(Body):
    active: bool


class NewAuthorization(Body):
    statement: Note = Field(min_length=10)
    target_ids: list[Uuid] = Field(min_length=1, max_length=50)
    techniques: list[str] = Field(min_length=1, max_length=100)
    not_before: AwareDatetime
    expires_at: AwareDatetime


class NewAgent(Body):
    name: Name
    target_id: Uuid


class NewToken(Body):
    name: Name


@router.get("/targets")
def targets(_: Viewer, db: Db) -> list[dict[str, Any]]:
    return [pick(t, *_TARGET) for t in db.scalars(select(LabTarget).order_by(LabTarget.hostname))]


@router.post("/targets", status_code=201)
def add_target(body: NewTarget, actor: Admin, db: Db) -> dict[str, Any]:
    row = lab.add_target(db, actor, body.hostname, body.platform, body.description, body.lab_confirmed)
    return pick(row, *_TARGET)


@router.patch("/targets/{target_id}")
def change_target(target_id: Uuid, body: Active, actor: Admin, db: Db) -> dict[str, Any]:
    return pick(lab.set_target_active(db, actor, target_id, body.active), *_TARGET)


@router.get("/authorizations")
def authorizations(_: Viewer, db: Db) -> list[dict[str, Any]]:
    return [pick(a, *_AUTH) for a in db.scalars(select(Authorization).order_by(Authorization.created_at.desc()))]


@router.post("/authorizations", status_code=201)
def authorize(body: NewAuthorization, actor: Admin, db: Db, signer: Sign) -> dict[str, Any]:
    row = lab.authorize(
        db, signer, actor, body.statement, body.target_ids, body.techniques, body.not_before, body.expires_at
    )
    return pick(row, *_AUTH)


@router.post("/authorizations/{auth_id}/revoke")
def revoke_authorization(auth_id: Uuid, actor: Admin, db: Db) -> dict[str, Any]:
    return pick(lab.revoke_authorization(db, actor, auth_id), *_AUTH)


def _agent(row: Agent) -> dict[str, Any]:
    return pick(row, *_AGENT) | {"target": pick(row.target, "id", "hostname", "platform", "active")}


@router.get("/agents")
def agents(_: Viewer, db: Db) -> list[dict[str, Any]]:
    return [_agent(a) for a in db.scalars(select(Agent).order_by(Agent.name))]


@router.post("/agents", status_code=201)
def add_agent(body: NewAgent, actor: Admin, db: Db, settings: Config, signer: Sign) -> dict[str, Any]:
    """The token is shown once; only its hash is stored."""
    row, token = lab.add_agent(db, settings, actor, body.name, body.target_id)
    return _agent(row) | {"token": token, "server_public_key": signer.public_key}


@router.post("/agents/{agent_id}/revoke")
def revoke_agent(agent_id: Uuid, actor: Admin, db: Db) -> dict[str, Any]:
    return _agent(lab.revoke_agent(db, actor, agent_id))


@router.get("/lab/public-key")
def public_key(_: Analyst, signer: Sign) -> dict[str, str]:
    return {"server_public_key": signer.public_key}


@router.get("/ingest-tokens")
def tokens(_: Admin, db: Db) -> list[dict[str, Any]]:
    return [pick(t, *_TOKEN) for t in db.scalars(select(IngestToken).order_by(IngestToken.name))]


@router.post("/ingest-tokens", status_code=201)
def add_token(body: NewToken, actor: Admin, db: Db) -> dict[str, Any]:
    row, token = lab.add_ingest_token(db, actor, body.name)
    return pick(row, *_TOKEN) | {"token": token}


@router.post("/ingest-tokens/{token_id}/revoke")
def revoke_token(token_id: Uuid, actor: Admin, db: Db) -> dict[str, Any]:
    return pick(lab.revoke_ingest_token(db, actor, token_id), *_TOKEN)


# --- called by agents ---------------------------------------------------------------------------


class Hello(Body):
    version: str = Field(max_length=32)
    hostname: str = Field(max_length=253)
    platform: str = Field(max_length=16)
    execute_enabled: bool
    agent_time: AwareDatetime
    protocol: int = Field(default=1, ge=1, le=100)
    instance: str = Field(default="", max_length=64)


class Acknowledgement(Body):
    instance: str = Field(min_length=8, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class Result(Body):
    status: Literal["completed", "failed", "timeout", "dry_run", "refused", "unknown"]
    reason: str = Field(default="", max_length=100)
    detail: str = Field(default="", max_length=4000)
    exit_code: int | None = Field(default=None, ge=-(2**31), le=2**32)
    output: str = Field(default="", max_length=1_100_000)
    truncated: bool = False
    pid: int = Field(default=0, ge=0, le=2**31 - 1)
    launcher_pid: int = Field(default=0, ge=0, le=2**31 - 1)
    hostname: str = Field(max_length=253)
    started_at: AwareDatetime
    ended_at: AwareDatetime
    agent_time: AwareDatetime


@router.post("/agent/poll", response_model=None)
def poll(body: Hello, agent: CurrentAgent, db: Db, settings: Config, signer: Sign) -> dict[str, str] | Response:
    envelope = lab.poll(db, settings, signer, agent, body.model_dump())
    return envelope if envelope else Response(status_code=204)


@router.post("/agent/jobs/{job_id}/ack", status_code=204)
def acknowledge(
    job_id: Uuid, body: Acknowledgement, agent: CurrentAgent, db: Db, settings: Config, signer: Sign
) -> None:
    """Asked right before the execution. Any answer but a success means: do not execute."""
    lab.acknowledge(db, settings, signer, agent, job_id, body.instance)


@router.post("/agent/jobs/{job_id}/result")
def result(job_id: Uuid, body: Result, agent: CurrentAgent, db: Db, settings: Config) -> dict[str, bool]:
    """Can be repeated until it succeeds. `duplicate`: this result was stored before."""
    return {"accepted": True, "duplicate": lab.report(db, settings, agent, job_id, body.model_dump())}
