from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from backend.app import security
from backend.app.config import Settings
from backend.app.errors import Conflict, Invalid, NotFound, TooManyRequests, Unauthenticated
from backend.app.models import User, UserSession, now
from backend.app.security import hash_password, hash_token, new_token, password_problem, verify_password
from backend.app.services import audit, throttle
from backend.app.services.audit import Actor

ROLES = ("viewer", "analyst", "admin")


def _throttled(seconds: int) -> TooManyRequests:
    return TooManyRequests(
        f"Too many failed attempts. Try again in {seconds} seconds.", headers={"Retry-After": str(seconds)}
    )


def login(
    db: Session,
    settings: Settings,
    username: str,
    password: str,
    ip: str,
    old_token: str | None,
    device_cookie: str | None = None,
) -> tuple[str, UserSession, str]:
    """Returns the session cookie, the session and the device cookie. Attempts are counted before the check."""
    name = username.strip().lower()
    secret = settings.secret_key.get_secret_value()
    window = timedelta(minutes=settings.login_window_minutes)
    actor = Actor(name[:100] or "(empty)", ip=ip)
    user = db.scalar(select(User).where(User.username == name))
    device = security.known_device(secret, device_cookie, user.id, user.password_hash) if user else None
    limits = throttle.login_limits(name[:64], ip, device, settings.login_max_failures, window)
    if wait := throttle.reserve(db, limits, window, now()):
        audit.record(db, actor, "auth.login", outcome="throttled")
        db.commit()
        raise _throttled(wait)
    valid = verify_password(user.password_hash if user else None, password)
    if not user or not valid or not user.active:
        audit.record(db, actor, "auth.login", outcome="failed")
        db.commit()
        raise Unauthenticated("User name or password is wrong", code="login_failed")
    throttle.release(db, limits)
    throttle.prune(db, window, now())
    if old_token:
        db.execute(delete(UserSession).where(UserSession.id == hash_token(old_token)))
    db.execute(delete(UserSession).where(UserSession.expires_at < now()))
    token, session = create_session(db, settings, user, ip)
    user.last_login_at = now()
    audit.record(db, Actor(user.username, user.id, user.role, ip), "auth.login")
    return token, session, security.new_device(secret, user.id, user.password_hash)


def create_session(db: Session, settings: Settings, user: User, ip: str) -> tuple[str, UserSession]:
    token = new_token()
    session = UserSession(
        id=hash_token(token),
        user_id=user.id,
        user=user,
        csrf_token=new_token(),
        expires_at=now() + timedelta(hours=settings.session_absolute_hours),
        ip=ip,
    )
    db.add(session)
    db.flush()
    return token, session


def find_session(db: Session, settings: Settings, token: str | None) -> UserSession | None:
    if not token:
        return None
    session = db.get(UserSession, hash_token(token))
    if session is None:
        return None
    moment = now()
    idle = session.last_seen_at + timedelta(minutes=settings.session_idle_minutes)
    if moment >= session.expires_at or moment >= idle or not session.user.active:
        db.delete(session)
        db.commit()
        return None
    if moment - session.last_seen_at > timedelta(seconds=30):  # spares a write on every request
        # Not through the object: a sign-out at the same moment deletes the row, and that is no error.
        touched = update(UserSession).where(UserSession.id == session.id).values(last_seen_at=moment)
        found = db.execute(touched.returning(UserSession.id)).first()
        db.commit()
        if found is None:
            return None
    return session


def create_user(db: Session, actor: Actor, username: str, password: str, role: str) -> User:
    name = username.strip().lower()
    if role not in ROLES:
        raise Invalid(f"The role must be one of {', '.join(ROLES)}")
    if problem := password_problem(password, name):
        raise Invalid(problem)
    if db.scalar(select(User).where(User.username == name)):
        raise Conflict(f"User '{name}' exists already")
    user = User(username=name, password_hash=hash_password(password), role=role)
    db.add(user)
    db.flush()
    audit.record(db, actor, "user.create", "user", user.id, username=name, role=role)
    return user


def update_user(
    db: Session,
    actor: Actor,
    user_id: str,
    *,
    role: str | None = None,
    active: bool | None = None,
    password: str | None = None,
) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise NotFound("No such user")
    changes: dict[str, Any] = {}
    if role is not None and role != user.role:
        changes["role"] = role
    if active is not None and active != user.active:
        changes["active"] = active
    loses_admin = user.role == "admin" and user.active and (changes.get("role", "admin") != "admin" or active is False)
    if loses_admin:
        # Lock the admin rows, so that two parallel requests cannot remove the last two admins.
        admins = db.scalars(select(User).where(User.role == "admin", User.active).with_for_update()).all()
        if len(admins) <= 1:
            raise Conflict("This is the last active admin")
    if password is not None:
        if problem := password_problem(password, user.username):
            raise Invalid(problem)
        user.password_hash = hash_password(password)
        changes["password_changed"] = True
    if role is not None:
        user.role = role
    if active is not None:
        user.active = active
    if changes:
        db.execute(delete(UserSession).where(UserSession.user_id == user.id))
        audit.record(
            db,
            actor,
            "user.update",
            "user",
            user.id,
            username=user.username,
            **{f"new_{k}": v for k, v in changes.items()},
        )
    return user


def change_own_password(
    db: Session, settings: Settings, actor: Actor, session: UserSession, current: str, new: str
) -> None:
    """Attempts are limited per session: a stolen one cannot guess freely, nor block the owner's other sessions."""
    user = session.user
    window = timedelta(minutes=settings.login_window_minutes)
    limits = [throttle.Limit(f"password:{session.id}", settings.login_max_failures, window, True)]
    if wait := throttle.reserve(db, limits, window, now()):
        raise _throttled(wait)
    if not verify_password(user.password_hash, current):
        audit.record(db, actor, "auth.password_change", "user", user.id, outcome="failed")
        db.commit()
        raise Invalid("The current password is wrong")
    throttle.release(db, limits)
    if problem := password_problem(new, user.username):
        raise Invalid(problem)
    user.password_hash = hash_password(new)
    db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.id != session.id))
    audit.record(db, actor, "auth.password_change", "user", user.id)


def unlock(db: Session, actor: Actor, username: str) -> int:
    name = username.strip().lower()
    count = throttle.unlock(db, name[:64])
    audit.record(db, actor, "auth.unlock", username=name[:100], cleared=count)
    return count
