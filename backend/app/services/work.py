"""What the background jobs do. Each step is one short transaction, and each can be repeated."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from backend.app.errors import AppError
from backend.app.models import Campaign, Job, Run
from backend.app.services import audit, campaigns, jobs, runs, telemetry
from backend.app.services.audit import Actor
from backend.app.services.jobs import Task


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:40]


# --- judging ------------------------------------------------------------------------------------


def evaluate_later(
    db: Session, actor: Actor, run_ids: Sequence[str], label: str, *, asked: bool = False, limited: bool = True
) -> Job:
    """`asked`: a person wants this run judged again, which belongs in the audit log and must not fail quietly."""
    ids = sorted(run_ids)
    return jobs.enqueue(
        db,
        actor,
        "evaluate",
        f"evaluate:{_digest(ids, asked)}",
        label,
        {"run_ids": ids, "asked": asked},
        subject=ids[0] if len(ids) == 1 else "",
        total=len(ids),
        limited=limited,
    )


def _judge(task: Task, run_id: str, audited: bool) -> dict[str, Any]:
    with task.db.sessions.begin() as session:
        run = runs.get(session, run_id)
        before = run.verdict
        runs.evaluate_run(session, task.settings, run)
        if audited:
            audit.record(session, task.actor, "run.evaluate", "run", run_id, before=before, after=run.verdict)
        return {"run_id": run_id, "before": before, "after": run.verdict, "error": None}


def evaluate(task: Task) -> dict[str, Any]:
    out: list[dict[str, Any]] = []
    asked = bool(task.params["asked"])
    for done, run_id in enumerate(task.params["run_ids"], 1):
        try:
            out.append(_judge(task, run_id, asked))
        except (AppError, IntegrityError, StaleDataError) as exc:
            if len(task.params["run_ids"]) == 1:
                raise
            text = exc.message if isinstance(exc, AppError) else jobs.GONE
            out.append({"run_id": run_id, "before": None, "after": None, "error": text})
        task.advance(done)
    return {"evaluated": out}


# --- Wazuh --------------------------------------------------------------------------------------


def wazuh_later(db: Session, actor: Actor, run: Run) -> Job:
    return jobs.enqueue(
        db, actor, "wazuh", f"wazuh:{run.id}", "Fetch from Wazuh", {"run_ids": [run.id]}, subject=run.id, total=2
    )


def wazuh(task: Task) -> dict[str, Any]:
    [run_id] = task.params["run_ids"]
    with task.db.sessions() as session:
        run = runs.get(session, run_id)
        parsed = telemetry.fetch_wazuh(task.settings, run)  # the network, outside of any write
    with task.db.sessions.begin() as session:
        batch = telemetry.store_wazuh(session, task.actor, run_id, parsed)
        counts = {"records": batch.records, "events": batch.events, "alerts": batch.alerts, "batch_id": batch.id}
    task.advance(1)
    return counts | {"evaluated": [_judge(task, run_id, False)]}


# --- campaigns ----------------------------------------------------------------------------------


def campaign_later(db: Session, actor: Actor, campaign: Campaign, rules: dict[str, Any], start: datetime) -> Job:
    return jobs.enqueue(
        db,
        actor,
        "campaign",
        f"campaign:{campaign.id}",
        campaign.name,
        {"campaign_id": campaign.id, "enabled_rules": rules, "start": start.isoformat()},
        subject=campaign.id,
        total=len(campaign.items),
    )


def campaign(task: Task) -> dict[str, Any]:
    """Continues where an interrupted attempt stopped: a run that exists already is not generated again."""
    campaign_id, start = task.params["campaign_id"], datetime.fromisoformat(task.params["start"])
    with task.db.sessions() as session:
        count = len(campaigns.get(session, campaign_id).items)
    for index in range(count):
        with task.db.sessions.begin() as session:
            run_id, judged = campaigns.run_item(
                session, task.actor, campaign_id, index, start, task.params["enabled_rules"]
            )
        if not judged:
            _judge(task, run_id, False)
        task.advance(index + 1)
    return {"campaign_id": campaign_id, "runs": count}


HANDLERS: dict[str, jobs.Handler] = {"evaluate": evaluate, "wazuh": wazuh, "campaign": campaign}
