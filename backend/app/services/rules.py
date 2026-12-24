"""Detection rules: import, immutable versions, activation, test bench."""

from __future__ import annotations

import difflib
from collections.abc import Sequence
from functools import lru_cache
from typing import Any

from sigma.exceptions import SigmaError as PySigmaError
from sigma.rule import SigmaRule as PySigmaRule
from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from backend.app.errors import Conflict, Invalid, NotFound
from backend.app.models import Rule, RuleVersion, now
from backend.app.services import audit
from backend.app.services.audit import SYSTEM, Actor
from engine import rules as builtin
from engine.events import Event
from engine.sigma import SigmaError, SigmaRule, explain, logsource_applies, matches, parse_rule
from engine.verdicts import RuleEntry

parse_cached = lru_cache(maxsize=2048)(parse_rule)


def parse(source: str) -> SigmaRule:
    """Our compiler decides whether a rule can be evaluated; pySigma confirms that it is valid Sigma."""
    try:
        rule = parse_cached(source)
    except SigmaError as exc:
        raise Invalid(str(exc), code=exc.code) from exc
    try:
        checked = PySigmaRule.from_yaml(source)
        for condition in checked.detection.parsed_condition:
            _ = condition.parsed
    except PySigmaError as exc:
        raise Invalid(f"pySigma rejects the rule: {exc}", code="sigma_invalid") from exc
    return rule


def _describe(row: Rule, rule: SigmaRule) -> None:
    row.title, row.level = rule.title[:300], rule.level
    row.logsource, row.techniques = str(rule.logsource), list(rule.techniques)
    row.updated_at = now()


def add(
    db: Session, actor: Actor, source: str, *, origin: str, note: str = "", suggestion_id: str | None = None
) -> RuleVersion:
    """A new rule is disabled; a new version of a known rule is not active until somebody activates it."""
    rule = parse(source)
    row = db.get(Rule, rule.id, with_for_update=True)
    if row is None:
        number = 1
        row = Rule(id=rule.id, origin=origin, enabled=False, active_version=1, latest_version=1)
        _describe(row, rule)
        db.add(row)
        db.flush()
    else:
        latest = version(db, rule.id, row.latest_version)
        if latest.digest == rule.digest:
            raise Conflict(f"'{row.title}' version {latest.number} has exactly this content")
        number = row.latest_version + 1
        row.latest_version = number
        row.updated_at = now()
    entry = RuleVersion(
        rule_id=rule.id,
        number=number,
        source=source,
        digest=rule.digest,
        note=note,
        created_by=actor.name,
        suggestion_id=suggestion_id,
    )
    db.add(entry)
    db.flush()
    audit.record(db, actor, "rule.version_add", "rule", rule.id, version=number, origin=origin, title=rule.title[:300])
    return entry


def sync_builtin(db: Session) -> int:
    """Import the shipped SigmaHQ rules, disabled. A later release only adds versions."""
    count = 0
    for source in builtin.sources().values():
        rule = parse_cached(source)
        row = db.get(Rule, rule.id)
        if row is not None:
            known = select(RuleVersion.id).where(RuleVersion.rule_id == rule.id, RuleVersion.digest == rule.digest)
            if db.scalar(known):
                continue
        add(db, SYSTEM, source, origin="sigmahq", note=f"SigmaHQ {builtin.SIGMAHQ_COMMIT[:12]}")
        count += 1
    return count


def get(db: Session, rule_id: str) -> Rule:
    row = db.get(Rule, rule_id)
    if row is None:
        raise NotFound("No such rule")
    return row


def version(db: Session, rule_id: str, number: int) -> RuleVersion:
    row = db.scalar(select(RuleVersion).where(RuleVersion.rule_id == rule_id, RuleVersion.number == number))
    if row is None:
        raise NotFound("No such rule version")
    return row


def update(db: Session, actor: Actor, rule_id: str, *, enabled: bool | None, active_version: int | None) -> Rule:
    row = db.get(Rule, rule_id, with_for_update=True)
    if row is None:
        raise NotFound("No such rule")
    if active_version is not None and active_version != row.active_version:
        chosen = version(db, rule_id, active_version)
        before, row.active_version = row.active_version, active_version
        _describe(row, parse_cached(chosen.source))
        audit.record(db, actor, "rule.activate_version", "rule", rule_id, before=before, after=active_version)
    if enabled is not None and enabled != row.enabled:
        row.enabled, row.updated_at = enabled, now()
        audit.record(
            db, actor, "rule.enable" if enabled else "rule.disable", "rule", rule_id, version=row.active_version
        )
    return row


def entries(db: Session, snapshot: dict[str, int] | None = None) -> tuple[list[RuleEntry], dict[str, str]]:
    """All rules with their texts. With a snapshot, `enabled` and version are those of that moment."""
    rows = list(db.scalars(select(Rule)))
    if snapshot is None:
        wanted = {r.id: r.active_version for r in rows}
    else:
        wanted = {r.id: snapshot.get(r.id, r.active_version) for r in rows}
    texts: dict[str, str] = {}
    pairs = sorted(wanted.items())
    for start in range(0, len(pairs), 200):
        query = select(RuleVersion.rule_id, RuleVersion.source).where(
            tuple_(RuleVersion.rule_id, RuleVersion.number).in_(pairs[start : start + 200])
        )
        texts.update((rule_id, source) for rule_id, source in db.execute(query))
    out = []
    for row in rows:
        enabled = row.enabled if snapshot is None else row.id in snapshot
        out.append(RuleEntry(parse_cached(texts[row.id]), enabled, wanted[row.id]))
    return out, texts


def snapshot(db: Session) -> dict[str, int]:
    rows = db.scalars(select(Rule).where(Rule.enabled))
    return {r.id: r.active_version for r in rows}


def diff(db: Session, rule_id: str, a: int, b: int) -> str:
    left, right = version(db, rule_id, a), version(db, rule_id, b)
    lines = difflib.unified_diff(
        left.source.splitlines(), right.source.splitlines(), f"version {a}", f"version {b}", lineterm="", n=4
    )
    return "\n".join(lines)


def bench(rule: SigmaRule, events: Sequence[Event], limit: int = 25) -> dict[str, Any]:
    """Match a rule against events and explain the hits first, then the nearest misses."""
    applicable = [e for e in events if logsource_applies(rule.logsource, e)]
    hits = [e for e in applicable if matches(rule, e)]
    hit_ids = {e.id for e in hits}
    shown = [*hits, *(e for e in applicable if e.id not in hit_ids)][:limit]
    return {
        "events": len(events),
        "applicable": len(applicable),
        "matched": len(hits),
        "results": [
            {
                "event_id": e.id,
                "timestamp": e.timestamp.isoformat(),
                "host": e.host,
                "matched": e.id in hit_ids,
                "summary": event_summary(e),
                "explanation": explain(rule, e).to_dict(),
            }
            for e in shown
        ],
    }


def event_summary(event: Event) -> str:
    """One line for lists."""
    ecs, fields = event.ecs, event.fields
    for key in ("process.command_line", "registry.path", "file.path", "dns.question.name"):
        if ecs.get(key):
            return str(ecs[key])[:300]
    if ecs.get("destination.ip"):
        return f"{ecs.get('process.executable', '')} -> {ecs['destination.ip']}:{ecs.get('destination.port', '')}"[:300]
    for key in ("ScriptBlockText", "ServiceName", "TargetUserName", "TargetImage", "message", "full_log"):
        if fields.get(key):
            return f"{key}: {fields[key]}"[:300]
    return ", ".join(f"{k}={v}" for k, v in list(fields.items())[:4])[:300]
