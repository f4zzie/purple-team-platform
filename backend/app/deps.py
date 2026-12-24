"""Who may call what. Every route names its minimum role through one of the annotated types below."""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator
from typing import Annotated, cast

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.config import Settings
from backend.app.db import Database
from backend.app.errors import Forbidden, Unauthenticated
from backend.app.models import Agent, IngestToken, UserSession, now
from backend.app.security import Signer, hash_token
from backend.app.services import audit, auth
from backend.app.services.audit import Actor

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def get_config(request: Request) -> Settings:
    return cast(Settings, request.app.state.settings)


def get_db(request: Request) -> Iterator[Session]:
    settings = get_config(request)
    for key, expected in (("tenant", settings.tenant_id), ("project", settings.project_id)):
        supplied = request.headers.getlist(f"x-{key}-id") + request.query_params.getlist(f"{key}_id")
        if any(value != expected for value in supplied):
            raise Forbidden("Outside this workspace", code="wrong_workspace")
    yield from cast(Database, request.app.state.db).session()


def get_signer(request: Request) -> Signer:
    return cast(Signer, request.app.state.signer)


# Function scope: the transaction commits before the answer is sent. With the default scope FastAPI sends the
# answer first, so a client could use a session that is not stored yet, or be told that a lost write succeeded.
Db = Annotated[Session, Depends(get_db, scope="function")]
Config = Annotated[Settings, Depends(get_config)]
Sign = Annotated[Signer, Depends(get_signer)]


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def cookie_name(settings: Settings) -> str:
    # The __Host- prefix makes browsers insist on Secure, Path=/ and no Domain.
    return "__Host-ptp_session" if settings.secure_cookies else "ptp_session"


def device_cookie_name(settings: Settings) -> str:
    return "__Host-ptp_device" if settings.secure_cookies else "ptp_device"


def current_session(request: Request, db: Db, settings: Config) -> UserSession:
    session = auth.find_session(db, settings, request.cookies.get(cookie_name(settings)))
    if session is None:
        raise Unauthenticated("Please sign in")
    if not settings.admits(session.user.username):
        raise Forbidden("No project membership", code="not_member")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not secrets.compare_digest(sent.encode(), session.csrf_token.encode()):
            raise Forbidden("The CSRF token is missing or wrong", code="csrf_failed")
    return session


CurrentSession = Annotated[UserSession, Depends(current_session)]


def _require(role: str) -> Callable[[Request, UserSession, Session, Settings], Actor]:
    def check(request: Request, session: CurrentSession, db: Db, settings: Config) -> Actor:
        user = session.user
        if auth.ROLES.index(user.role) < auth.ROLES.index(role):
            raise Forbidden(f"This needs the role '{role}'")
        actor = Actor(user.username, user.id, user.role, client_ip(request))
        path = "/api/v1" + request.scope["route"].path.removeprefix("/api/v1")
        if request.method == "GET" and path.startswith(
            (
                "/api/v1/events",
                "/api/v1/alerts",
                "/api/v1/runs",
                "/api/v1/telemetry/",
                "/api/v1/reports/",
                "/api/v1/attack/navigator",
                "/api/v1/verdicts",
                "/api/v1/suggestions",
            )
        ):
            # Never store raw content, query/filter values or arbitrary caller-controlled paths.
            audit.record(
                db, actor, "evidence.read", "route", path, tenant=settings.tenant_id, project=settings.project_id
            )
        return actor

    check.__name__ = f"require_{role}"
    return check


Viewer = Annotated[Actor, Depends(_require("viewer"))]
Analyst = Annotated[Actor, Depends(_require("analyst"))]
Admin = Annotated[Actor, Depends(_require("admin"))]


def _bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise Unauthenticated("A bearer token is required", headers={"WWW-Authenticate": "Bearer"})
    return token.strip()


def current_agent(request: Request, db: Db) -> Agent:
    agent = db.scalar(select(Agent).where(Agent.token_hash == hash_token(_bearer(request))))
    if agent is None or agent.revoked_at is not None:
        raise Unauthenticated("The agent token is not valid")
    return agent


def current_ingest_token(request: Request, db: Db) -> IngestToken:
    token = db.scalar(select(IngestToken).where(IngestToken.token_hash == hash_token(_bearer(request))))
    if token is None or token.revoked_at is not None:
        raise Unauthenticated("The ingest token is not valid")
    token.last_used_at = now()
    return token


CurrentAgent = Annotated[Agent, Depends(current_agent)]
CurrentIngestToken = Annotated[IngestToken, Depends(current_ingest_token)]
