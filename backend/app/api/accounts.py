from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Request, Response
from pydantic import Field
from sqlalchemy import select

from backend.app.api.common import AwareDatetime, Body, Filter, Limit, Offset, Uuid, page, pick
from backend.app.deps import Admin, Config, CurrentSession, Db, Viewer, client_ip, cookie_name, device_cookie_name
from backend.app.errors import Forbidden
from backend.app.models import AuditEntry, User, UserSession
from backend.app.security import DEVICE_DAYS
from backend.app.services import audit, auth
from backend.app.services.audit import Actor

router = APIRouter()
Role = Literal["viewer", "analyst", "admin"]


class Login(Body):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class PasswordChange(Body):
    current: str = Field(min_length=1, max_length=1024)
    new: str = Field(min_length=1, max_length=1024)


class NewUser(Body):
    username: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._\-]{1,63}$")
    password: str = Field(min_length=1, max_length=1024)
    role: Role


class UserChange(Body):
    role: Role | None = None
    active: bool | None = None
    password: str | None = Field(default=None, max_length=1024)


def _me(session: UserSession) -> dict[str, Any]:
    return {"user": pick(session.user, "id", "username", "role"), "csrf_token": session.csrf_token}


@router.post("/auth/login")
def login(body: Login, request: Request, response: Response, db: Db, settings: Config) -> dict[str, Any]:
    name = cookie_name(settings)
    device_name = device_cookie_name(settings)
    token, session, device = auth.login(
        db,
        settings,
        body.username,
        body.password,
        client_ip(request),
        request.cookies.get(name),
        request.cookies.get(device_name),
    )
    if not settings.admits(session.user.username):
        raise Forbidden("No project membership", code="not_member")
    response.set_cookie(
        device_name,
        device,
        max_age=DEVICE_DAYS * 86400,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        name,
        token,
        max_age=settings.session_absolute_hours * 3600,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="strict",
        path="/",
    )
    return _me(session)


@router.get("/auth/me")
def me(session: CurrentSession) -> dict[str, Any]:
    return _me(session)


@router.post("/auth/logout", status_code=204)
def logout(session: CurrentSession, request: Request, response: Response, db: Db, settings: Config) -> None:
    audit.record(db, Actor(session.user.username, session.user_id, ip=client_ip(request)), "auth.logout")
    db.delete(session)
    response.delete_cookie(
        cookie_name(settings), path="/", httponly=True, secure=settings.secure_cookies, samesite="strict"
    )


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordChange, session: CurrentSession, actor: Viewer, db: Db, settings: Config) -> None:
    auth.change_own_password(db, settings, actor, session, body.current, body.new)


def _user(user: User) -> dict[str, Any]:
    return pick(user, "id", "username", "role", "active", "created_at", "last_login_at")


@router.get("/users")
def users(_: Admin, db: Db) -> list[dict[str, Any]]:
    return [_user(u) for u in db.scalars(select(User).order_by(User.username))]


@router.post("/users", status_code=201)
def create_user(body: NewUser, actor: Admin, db: Db) -> dict[str, Any]:
    return _user(auth.create_user(db, actor, body.username, body.password, body.role))


@router.patch("/users/{user_id}")
def update_user(user_id: Uuid, body: UserChange, actor: Admin, db: Db) -> dict[str, Any]:
    return _user(auth.update_user(db, actor, user_id, role=body.role, active=body.active, password=body.password))


@router.get("/audit")
def audit_log(
    _: Admin,
    db: Db,
    action: Filter = "",
    actor: Filter = "",
    since: AwareDatetime | None = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    query = select(AuditEntry).order_by(AuditEntry.id.desc())
    if action:
        query = query.where(AuditEntry.action.startswith(action, autoescape=True))
    if actor:
        query = query.where(AuditEntry.actor.icontains(actor, autoescape=True))
    if since:
        query = query.where(AuditEntry.at >= since)
    rows, total = page(db, query, limit, offset)
    names = ("id", "at", "actor", "action", "object_type", "object_id", "outcome", "details", "ip", "request_id")
    return {"items": [pick(r[0], *names) for r in rows], "total": total}
