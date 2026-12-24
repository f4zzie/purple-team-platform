"""Deciding on suggestions. Accepting one never deploys anything: at most it creates a disabled draft."""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.app.errors import Conflict, Invalid, NotFound
from backend.app.models import SuggestionRow, now
from backend.app.services import audit, rules
from backend.app.services.audit import Actor

CREATES_RULE = ("new_rule", "revise_rule")


def get(db: Session, suggestion_id: str) -> SuggestionRow:
    row = db.get(SuggestionRow, suggestion_id, with_for_update=True)
    if row is None:
        raise NotFound("No such suggestion")
    return row


def accept(db: Session, actor: Actor, suggestion_id: str, content: str | None = None, note: str = "") -> SuggestionRow:
    """`content` lets the analyst edit the proposed rule before it becomes a draft."""
    row = get(db, suggestion_id)
    if row.status != "open":
        raise Conflict(f"The suggestion is already {row.status}")
    if content is not None and row.kind not in CREATES_RULE:
        raise Invalid("Only proposed rules can be edited")
    if row.kind in CREATES_RULE:
        text = content if content is not None else row.content
        if row.kind == "revise_rule" and row.rule_ids and rules.parse(text).id != row.rule_ids[0]:
            raise Invalid("A revision must keep the id of the rule it revises")
        version = rules.add(db, actor, text, origin="suggestion", note=note or row.title, suggestion_id=row.id)
        row.rule_id, row.rule_version = version.rule_id, version.number
    elif row.kind == "enable_rule" and row.rule_ids:
        row.rule_id = row.rule_ids[0]
    _decide(db, actor, row, "accepted", note)
    return row


def dismiss(db: Session, actor: Actor, suggestion_id: str, note: str) -> SuggestionRow:
    row = get(db, suggestion_id)
    if row.status != "open":
        raise Conflict(f"The suggestion is already {row.status}")
    _decide(db, actor, row, "dismissed", note)
    return row


def _decide(db: Session, actor: Actor, row: SuggestionRow, status: str, note: str) -> None:
    row.status, row.decided_at, row.decided_by, row.decision_note = status, now(), actor.name, note
    audit.record(db, actor, f"suggestion.{status}", "suggestion", row.id, kind=row.kind, rule=row.rule_id,
                 version=row.rule_version)  # fmt: skip
