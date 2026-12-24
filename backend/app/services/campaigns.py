from __future__ import annotations

import secrets
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta
from statistics import median
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.config import Settings
from backend.app.errors import Conflict, Invalid, NotFound
from backend.app.models import Campaign, Run, VerdictRow, now
from backend.app.services import audit, catalog, rules
from backend.app.services.audit import Actor
from backend.app.services.runs import SyntheticOptions, check_synthetic, evaluate_run, run_synthetic
from backend.app.services.runs import get as get_run
from engine.verdicts import FOUND, GAP, MISSED, NO_STATEMENT, Verdict

SPACING = timedelta(minutes=10)


class CampaignItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    simulation_id: str = Field(min_length=3, max_length=80)
    host: str = Field(default="", max_length=253, pattern=r"^[A-Za-z0-9.\-]*$")
    options: SyntheticOptions = Field(default_factory=SyntheticOptions)


def get(db: Session, campaign_id: str) -> Campaign:
    row = db.get(Campaign, campaign_id)
    if row is None:
        raise NotFound("No such campaign")
    return row


def create(
    db: Session,
    actor: Actor,
    name: str,
    items: Sequence[CampaignItem],
    *,
    description: str = "",
    seed: int | None = None,
    parent_id: str | None = None,
) -> Campaign:
    """Store the plan. Everything that could refuse a run is checked now, before the first one is generated."""
    if not items:
        raise Invalid("Choose at least one simulation")
    for item in items:
        simulation = catalog.get(db, item.simulation_id)
        if simulation.archived:
            raise Conflict(f"The simulation '{simulation.id}' is archived")
        check_synthetic(catalog.parse(catalog.current_version(db, simulation).source), item.options)
    campaign = Campaign(
        name=name,
        description=description,
        seed=secrets.randbelow(2**31) if seed is None else seed,
        data_origin="synthetic",
        items=[i.model_dump() for i in items],
        parent_id=parent_id,
        created_by=actor.name,
    )
    db.add(campaign)
    db.flush()
    audit.record(db, actor, "campaign.run", "campaign", campaign.id, runs=len(items), parent=parent_id)
    return campaign


def start_time(campaign: Campaign) -> datetime:
    """The simulations follow each other in synthetic time, and the last one is over now."""
    return now() - SPACING * len(campaign.items)


def run_item(
    db: Session, actor: Actor, campaign_id: str, index: int, start: datetime, enabled_rules: dict[str, Any]
) -> tuple[str, bool]:
    """Generate one run of the campaign, unless it exists already. Returns its id and whether it was judged.

    All runs use the rules that were enabled when the campaign began, even if somebody changes them meanwhile.
    """
    campaign = get(db, campaign_id)
    item, moment = CampaignItem.model_validate(campaign.items[index]), start + SPACING * index
    run = db.scalar(select(Run).where(Run.campaign_id == campaign_id, Run.started_at == moment))
    if run is None:
        run = run_synthetic(
            db, actor, item.simulation_id, item.options, campaign.seed + index, host=item.host, started_at=moment,
            campaign_id=campaign_id, enabled_rules=enabled_rules,
        )  # fmt: skip
    return run.id, run.evaluated_at is not None


def run_all(db: Session, settings: Settings, actor: Actor, campaign: Campaign) -> None:
    """The whole campaign in the caller's transaction, for the command line."""
    start, enabled = start_time(campaign), rules.snapshot(db)
    for index in range(len(campaign.items)):
        run_id, _ = run_item(db, actor, campaign.id, index, start, enabled)
        evaluate_run(db, settings, get_run(db, run_id))


def rerun(db: Session, actor: Actor, campaign_id: str, name: str = "") -> Campaign:
    """The same simulations, faults and seed, but with the rules that are enabled now."""
    old = get(db, campaign_id)
    return create(
        db,
        actor,
        name or f"{old.name} (re-run)"[:300],
        [CampaignItem.model_validate(i) for i in old.items],
        description=f"Re-run of '{old.name}' with the rules enabled at that time.",
        seed=old.seed,
        parent_id=old.id,
    )


# --- figures ------------------------------------------------------------------------------------


def metrics(rows: Sequence[VerdictRow]) -> dict[str, Any]:
    """Every rate comes with its numerator and denominator. Unjudged expectations are never counted as misses.

    A possible detection was judged but is not counted as detected, so the rate is a lower bound.
    """
    counts = Counter(r.verdict for r in rows)
    detected = sum(counts[v] for v in FOUND)
    possible = counts[Verdict.POSSIBLY_DETECTED]
    judged = detected + possible + sum(counts[v] for v in MISSED)
    observed = judged + sum(counts[v] for v in GAP)
    sure = [r for r in rows if r.verdict in FOUND]
    latencies = [r.latency_seconds for r in sure if r.latency_seconds is not None]
    qualities = [r.quality_score for r in sure if r.quality_score is not None]
    return {
        "expectations": len(rows),
        "executed": observed + counts[Verdict.EXECUTION_FAILED],
        "prevented": counts[Verdict.PREVENTED],
        "observed": observed,
        "judged": judged,
        "detected": detected,
        "possibly_detected": possible,
        "detection_rate": round(detected / judged, 4) if judged else None,
        "telemetry_rate": round(judged / observed, 4) if observed else None,
        "median_latency_seconds": round(median(latencies), 3) if latencies else None,
        "mean_quality": round(sum(qualities) / len(qualities), 1) if qualities else None,
        "verdicts": {v.value: counts.get(v.value, 0) for v in Verdict},
    }


def verdict_rows(db: Session, campaign_id: str) -> list[tuple[Run, VerdictRow]]:
    query = (
        select(Run, VerdictRow)
        .join(VerdictRow, VerdictRow.run_id == Run.id)
        .where(Run.campaign_id == campaign_id)
        .order_by(Run.started_at, VerdictRow.expectation_id)
    )
    return [(run, row) for run, row in db.execute(query)]


def run_counts(db: Session, ids: Sequence[str], judged: bool = False) -> dict[str, int]:
    query = select(Run.campaign_id, func.count()).where(Run.campaign_id.in_(ids)).group_by(Run.campaign_id)
    if judged:
        query = query.where(Run.evaluated_at.is_not(None))
    return {str(i): n for i, n in db.execute(query)}


_LEVEL = {
    **{v.value: 0 for v in (*GAP, *NO_STATEMENT)},
    **{v.value: 1 for v in MISSED},
    Verdict.POSSIBLY_DETECTED.value: 2,
    Verdict.DETECTED_LATE.value: 3,
    Verdict.DETECTED.value: 4,
    Verdict.PREVENTED.value: 4,
}


def compare(db: Session, before_id: str, after_id: str) -> dict[str, Any]:
    """Pair the expectations of two campaigns. Order of quality: not judged < missed < possible < late < detected, prevented."""
    before, after = get(db, before_id), get(db, after_id)
    if before.id == after.id:
        raise Invalid("Choose two different campaigns")
    counts = run_counts(db, [before.id, after.id], judged=True)
    if unfinished := [c.name for c in (before, after) if counts.get(c.id, 0) < len(c.items)]:
        raise Conflict(f"Not all runs of '{unfinished[0]}' are judged yet", code="unfinished")
    left, right = _keyed(verdict_rows(db, before.id)), _keyed(verdict_rows(db, after.id))
    items = []
    for key in sorted(left.keys() | right.keys()):
        a, b = left.get(key), right.get(key)
        row = (b or a)[1]  # type: ignore[index]
        items.append(
            {
                "simulation_id": row.simulation_id,
                "technique": row.technique,
                "expectation_id": row.expectation_id,
                "description": row.description,
                "change": _change(a[1] if a else None, b[1] if b else None),
                "before": _side(a),
                "after": _side(b),
            }
        )
    order = ("regressed", "improved", "changed", "removed", "added", "unchanged")
    items.sort(key=lambda i: (order.index(str(i["change"])), str(i["technique"]), str(i["simulation_id"])))
    changes = Counter(str(i["change"]) for i in items)
    return {
        "before": {"id": before.id, "name": before.name, "created_at": before.created_at}
        | metrics([v for _, v in left.values()]),
        "after": {"id": after.id, "name": after.name, "created_at": after.created_at}
        | metrics([v for _, v in right.values()]),
        "same_setup": before.items == after.items and before.seed == after.seed,
        "changes": {name: changes.get(name, 0) for name in order},
        "items": items,
    }


def _keyed(rows: Sequence[tuple[Run, VerdictRow]]) -> dict[tuple[str, int, str], tuple[Run, VerdictRow]]:
    """A campaign may contain a simulation several times, so the occurrence is part of the key."""
    seen: dict[str, list[str]] = {}
    out = {}
    for run, row in rows:
        order = seen.setdefault(run.simulation_id, [])
        if run.id not in order:
            order.append(run.id)
        out[(run.simulation_id, order.index(run.id), row.expectation_id)] = (run, row)
    return out


def _change(before: VerdictRow | None, after: VerdictRow | None) -> str:
    if before is None:
        return "added"
    if after is None:
        return "removed"
    a, b = _LEVEL[before.verdict], _LEVEL[after.verdict]
    if a != b:
        return "improved" if b > a else "regressed"
    return "unchanged" if before.verdict == after.verdict else "changed"


def _side(pair: tuple[Run, VerdictRow] | None) -> dict[str, Any] | None:
    if pair is None:
        return None
    run, row = pair
    return {
        "run_id": run.id,
        "verdict": row.verdict,
        "summary": row.summary,
        "latency_seconds": row.latency_seconds,
        "quality_score": row.quality_score,
    }
