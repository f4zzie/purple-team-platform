from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from backend.app.logs import redact, request_id
from backend.app.models import AuditEntry


@dataclass(frozen=True, slots=True)
class Actor:
    """Who does something: a user, an agent, a token or the command line."""

    name: str
    id: str | None = None
    role: str = ""
    ip: str = ""


SYSTEM = Actor("system")


def record(
    db: Session,
    actor: Actor,
    action: str,
    object_type: str = "",
    object_id: str = "",
    *,
    outcome: str = "ok",
    **details: Any,
) -> None:
    """Written in the same transaction as the change it describes."""
    db.add(
        AuditEntry(
            actor=actor.name[:100],
            actor_id=actor.id,
            action=action,
            object_type=object_type,
            object_id=object_id[:100],
            outcome=outcome,
            details=redact(details),
            ip=actor.ip,
            request_id=request_id.get(),
        )
    )
