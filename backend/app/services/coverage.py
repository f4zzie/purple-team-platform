from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.errors import Invalid, NotFound
from backend.app.models import CoverageSnapshot, Rule, Run, VerdictRow
from backend.app.services import audit
from backend.app.services.audit import Actor
from engine import attack
from engine import coverage as engine
from engine.coverage import LatestVerdict, TechniqueCoverage
from engine.verdicts import NO_STATEMENT, Verdict


def latest_verdicts(db: Session, origin: str) -> list[VerdictRow]:
    """The newest verdict of each expectation. Runs without a statement do not hide an older result."""
    rank = (
        func.row_number()
        .over(
            partition_by=(VerdictRow.simulation_id, VerdictRow.expectation_id),
            order_by=(Run.started_at.desc(), Run.created_at.desc(), Run.id),
        )
        .label("rank")
    )
    ranked = (
        select(VerdictRow.id, rank)
        .join(Run, Run.id == VerdictRow.run_id)
        .where(Run.data_origin == origin, VerdictRow.verdict.not_in([v.value for v in NO_STATEMENT]))
        .subquery()
    )
    query = select(VerdictRow).join(ranked, ranked.c.id == VerdictRow.id).where(ranked.c.rank == 1)
    return list(db.scalars(query.order_by(VerdictRow.technique, VerdictRow.simulation_id)))


def current(db: Session, origin: str) -> dict[str, TechniqueCoverage]:
    rules = [(techniques, enabled) for techniques, enabled in db.execute(select(Rule.techniques, Rule.enabled))]
    latest = [
        LatestVerdict(v.technique, v.simulation_id, v.expectation_id, v.run_id, Verdict(v.verdict))
        for v in latest_verdicts(db, origin)
    ]
    return engine.compute(rules, latest)


def matrix(coverage: dict[str, TechniqueCoverage]) -> list[dict[str, Any]]:
    """Tactics in ATT&CK order, each with its techniques and sub-techniques."""
    bundle = attack.bundle()
    columns: dict[str, dict[str, Any]] = {
        t["short_name"]: {"id": t["id"], "name": t["name"], "techniques": []} for t in bundle["tactics"]
    }
    children: dict[str, list[dict[str, Any]]] = {}
    for tid, entry in sorted(bundle["techniques"].items()):
        found = coverage.get(tid)
        cell = {"id": tid, "name": entry["name"], "coverage": found.to_dict() if found else None}
        if "." in tid:
            children.setdefault(attack.parent(tid), []).append(cell)
        else:
            for tactic in entry["tactics"]:
                columns[tactic]["techniques"].append(cell | {"children": children.setdefault(tid, [])})
    return list(columns.values())


def take_snapshot(db: Session, actor: Actor, name: str, origin: str) -> CoverageSnapshot:
    coverage = current(db, origin)
    row = CoverageSnapshot(
        name=name,
        created_by=actor.name,
        attack_version=attack.version(),
        origin=origin,
        summary=engine.summary(coverage),
        techniques=[c.to_dict() for _, c in sorted(coverage.items())],
    )
    db.add(row)
    db.flush()
    audit.record(db, actor, "coverage.snapshot", "snapshot", row.id, name=name)
    return row


def compare_snapshots(db: Session, before_id: str, after_id: str) -> dict[str, Any]:
    before, after = db.get(CoverageSnapshot, before_id), db.get(CoverageSnapshot, after_id)
    if before is None or after is None:
        raise NotFound("No such snapshot")
    if before.origin != after.origin:
        raise Invalid("Synthetic and lab coverage cannot be compared")
    left = {t["technique"]: t["state"] for t in before.techniques}
    right = {t["technique"]: t["state"] for t in after.techniques}
    changes = [
        {"technique": t, "name": attack.name(t), "before": left.get(t, "no_rule"), "after": right.get(t, "no_rule")}
        for t in sorted(left.keys() | right.keys())
        if left.get(t, "no_rule") != right.get(t, "no_rule")
    ]
    return {
        "before": {"id": before.id, "name": before.name, "created_at": before.created_at, "summary": before.summary},
        "after": {"id": after.id, "name": after.name, "created_at": after.created_at, "summary": after.summary},
        "changes": changes,
    }
