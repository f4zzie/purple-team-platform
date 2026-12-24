"""Runs, campaigns, verdicts and suggestions."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from pydantic import Field
from sqlalchemy import func, select

from backend.app.api.common import AwareDatetime, Body, Filter, Limit, Note, Offset, Origin, Title, Uuid, page, pick
from backend.app.api.library import SimId
from backend.app.deps import Analyst, Config, Db, Sign, Viewer
from backend.app.models import (
    AlertRow,
    Campaign,
    EventRow,
    Rule,
    Run,
    RunAlert,
    RunEvent,
    RunStep,
    Simulation,
    SuggestionRow,
    VerdictRow,
)
from backend.app.services import audit, campaigns, improve, lab, rules, runs, telemetry
from backend.app.services.campaigns import CampaignItem
from backend.app.services.runs import SyntheticOptions
from engine import attack
from engine.verdicts import CONCLUSIONS, Verdict

router = APIRouter()

_RUN = (
    "id", "campaign_id", "simulation_id", "mode", "data_origin", "status", "status_reason", "host", "marker", "options",
    "started_at", "ended_at", "clock_skew_seconds", "agent_id", "agent_pid", "authorization_id", "execution", "verdict",
    "evaluated_at", "created_at", "created_by",
)  # fmt: skip
_VERDICT = (
    "id", "run_id", "simulation_id", "technique", "expectation_id", "description", "verdict", "reason", "summary",
    "latency_seconds", "max_latency_seconds", "quality_score", "flags", "created_at",
)  # fmt: skip
_SUGGESTION = (
    "id", "run_id", "kind", "expectation_id", "technique", "title", "rationale", "content", "content_kind",
    "event_ids", "alert_ids", "rule_ids", "validation", "status", "created_at", "decided_at", "decided_by",
    "decision_note", "rule_id", "rule_version",
)  # fmt: skip
ALERT = (
    "id", "data_origin", "timestamp", "ingested_at", "host", "source", "rule_ref", "rule_name", "sigma_id",
    "severity", "techniques", "event_ids", "pid", "image", "user",
)  # fmt: skip
VerdictName = Literal[
    "", "PREVENTED", "DETECTED", "DETECTED_LATE", "POSSIBLY_DETECTED", "MISSED_NO_RULE", "MISSED_RULE_FAILED",
    "MISSED_ALERT_NOT_RAISED", "TELEMETRY_PARTIAL", "TELEMETRY_MISSING", "INSUFFICIENT_EVIDENCE", "EXECUTION_FAILED",
    "NOT_EXECUTED",
]  # fmt: skip


class SyntheticRunBody(Body):
    simulation_id: SimId
    host: str = Field(default="", max_length=253, pattern=r"^[A-Za-z0-9.\-]*$")
    seed: int = Field(default=1, ge=0, le=2**31 - 1)
    options: SyntheticOptions = Field(default_factory=SyntheticOptions)


class ExternalRunBody(Body):
    simulation_id: SimId
    target_id: Uuid
    started_at: AwareDatetime | None = None
    ended_at: AwareDatetime | None = None


class AgentRunBody(Body):
    simulation_id: SimId
    agent_id: Uuid
    mode: Literal["dry_run", "execute"] = "dry_run"
    authorization_id: Uuid | None = None


class CampaignBody(Body):
    name: Title
    description: Note = ""
    seed: int | None = Field(default=None, ge=0, le=2**31 - 1)
    items: list[CampaignItem] = Field(min_length=1, max_length=60)


class RerunBody(Body):
    name: Annotated[str, Field(max_length=300)] = ""


class Decision(Body):
    note: Note = ""
    content: str | None = Field(default=None, max_length=600_000)


def verdict_row(v: VerdictRow) -> dict[str, Any]:
    return pick(v, *_VERDICT) | {"conclusion": CONCLUSIONS[Verdict(v.verdict)].value}


def run_row(run: Run, name: str) -> dict[str, Any]:
    return pick(run, *_RUN) | {"simulation_name": name}


def _run_answer(db: Db, run: Run) -> dict[str, Any]:
    simulation = db.get(Simulation, run.simulation_id)
    return run_row(run, simulation.name if simulation else run.simulation_id)


@router.get("/runs")
def list_runs(
    _: Viewer,
    db: Db,
    settings: Config,
    origin: Literal["", "synthetic", "lab"] = "",
    simulation_id: Filter = "",
    verdict: VerdictName = "",
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    runs.expire_jobs(db, settings)
    query = select(Run, Simulation.name).join(Simulation).order_by(Run.created_at.desc(), Run.id)
    if origin:
        query = query.where(Run.data_origin == origin)
    if simulation_id:
        query = query.where(Run.simulation_id == simulation_id)
    if verdict:
        query = query.where(Run.verdict == verdict)
    rows, total = page(db, query, limit, offset)
    return {"items": [run_row(r, n) for r, n in rows], "total": total}


@router.post("/runs/synthetic", status_code=201)
def synthetic_run(body: SyntheticRunBody, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    run = runs.run_synthetic(db, settings, actor, body.simulation_id, body.options, body.seed, host=body.host)
    return _run_answer(db, run)


@router.post("/runs/external", status_code=201)
def external_run(body: ExternalRunBody, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    run = runs.start_external(db, actor, body.simulation_id, body.target_id, body.started_at, body.ended_at)
    if run.status == "completed":
        runs.evaluate_run(db, settings, run)
    return _run_answer(db, run)


@router.post("/runs/agent", status_code=201)
def agent_run(body: AgentRunBody, actor: Analyst, db: Db, signer: Sign) -> dict[str, Any]:
    run = lab.start_agent_run(db, signer, actor, body.simulation_id, body.agent_id, body.mode, body.authorization_id)
    return _run_answer(db, run)


@router.get("/runs/{run_id}")
def get_run(run_id: Uuid, _: Viewer, db: Db, settings: Config) -> dict[str, Any]:
    runs.expire_jobs(db, settings)
    run = runs.get(db, run_id)
    definition = runs.definition_of(db, run)
    events = db.execute(
        select(EventRow, RunEvent)
        .join(RunEvent, RunEvent.event_id == EventRow.id)
        .where(RunEvent.run_id == run_id)
        .order_by(EventRow.timestamp, EventRow.id)
        .limit(1000)
    ).all()
    alerts = db.execute(
        select(AlertRow, RunAlert.role)
        .join(RunAlert, RunAlert.alert_id == AlertRow.id)
        .where(RunAlert.run_id == run_id)
        .order_by(AlertRow.timestamp, AlertRow.id)
    ).all()
    verdicts = db.scalars(select(VerdictRow).where(VerdictRow.run_id == run_id).order_by(VerdictRow.expectation_id))
    suggestions = db.scalars(
        select(SuggestionRow).where(SuggestionRow.run_id == run_id).order_by(SuggestionRow.position)
    )
    steps = db.scalars(select(RunStep).where(RunStep.run_id == run_id).order_by(RunStep.id))
    campaign = db.get(Campaign, run.campaign_id) if run.campaign_id else None
    total = db.scalar(select(func.count()).select_from(RunEvent).where(RunEvent.run_id == run_id))
    return _run_answer(db, run) | {
        "campaign_name": campaign.name if campaign else None,
        "simulation": {
            "technique": definition.technique,
            "technique_name": attack.name(definition.technique),
            "tactics": definition.tactics,
            "platform": definition.platform,
            "description": definition.description,
        },
        "findings": run.findings,
        "steps": [pick(s, "at", "name", "status", "detail") for s in steps],
        "verdicts": [verdict_row(v) | v.detail for v in verdicts],
        "events_total": total,
        "events": [event_row(e) | pick(link, "method", "confidence", "outside_window") for e, link in events],
        "alerts": [pick(a, *ALERT) | {"role": role} for a, role in alerts],
        "suggestions": [pick(s, *_SUGGESTION) for s in suggestions],
    }


def event_row(e: EventRow) -> dict[str, Any]:
    return pick(e, "id", "data_origin", "timestamp", "ingested_at", "host", "source", "service", "categories") | {
        "summary": rules.event_summary(telemetry.to_event(e))
    }


@router.post("/runs/{run_id}/evaluate")
def evaluate(run_id: Uuid, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    run = runs.get(db, run_id)
    before = run.verdict
    runs.evaluate_run(db, settings, run)
    audit.record(db, actor, "run.evaluate", "run", run.id, before=before, after=run.verdict)
    return _run_answer(db, run)


@router.post("/runs/{run_id}/finish")
def finish(run_id: Uuid, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    return _run_answer(db, runs.finish_external(db, settings, actor, runs.get(db, run_id)))


@router.post("/runs/{run_id}/cancel")
def cancel(run_id: Uuid, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    return _run_answer(db, runs.cancel(db, settings, actor, runs.get(db, run_id)))


# --- campaigns ----------------------------------------------------------------------------------

_CAMPAIGN = ("id", "name", "description", "seed", "data_origin", "parent_id", "created_at", "created_by")


@router.get("/campaigns")
def list_campaigns(_: Viewer, db: Db, limit: Limit = 50, offset: Offset = 0) -> dict[str, Any]:
    rows, total = page(db, select(Campaign).order_by(Campaign.created_at.desc(), Campaign.id), limit, offset)
    found: list[Campaign] = [r[0] for r in rows]
    counts = campaigns.run_counts(db, [c.id for c in found])
    items = [
        pick(c, *_CAMPAIGN)
        | {"runs": counts.get(c.id, 0), "metrics": campaigns.metrics([v for _, v in campaigns.verdict_rows(db, c.id)])}
        for c in found
    ]
    return {"items": items, "total": total}


@router.post("/campaigns", status_code=201)
def create_campaign(body: CampaignBody, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    row = campaigns.create(db, settings, actor, body.name, body.items, description=body.description, seed=body.seed)
    return pick(row, *_CAMPAIGN)


@router.get("/campaigns/compare")
def compare(_: Viewer, db: Db, before: Annotated[Uuid, Query()], after: Annotated[Uuid, Query()]) -> dict[str, Any]:
    return campaigns.compare(db, before, after)


@router.get("/campaigns/{campaign_id}")
def get_campaign(campaign_id: Uuid, _: Viewer, db: Db) -> dict[str, Any]:
    row = campaigns.get(db, campaign_id)
    pairs = campaigns.verdict_rows(db, campaign_id)
    children = db.scalars(select(Campaign).where(Campaign.parent_id == campaign_id).order_by(Campaign.created_at))
    open_count = db.scalar(
        select(func.count())
        .select_from(SuggestionRow)
        .join(Run, Run.id == SuggestionRow.run_id)
        .where(Run.campaign_id == campaign_id, SuggestionRow.status == "open")
    )
    return pick(row, *_CAMPAIGN, "items") | {
        "metrics": campaigns.metrics([v for _, v in pairs]),
        "verdicts": [
            verdict_row(v) | {"host": run.host, "started_at": run.started_at, "options": run.options}
            for run, v in pairs
        ],
        "reruns": [pick(c, "id", "name", "created_at") for c in children],
        "open_suggestions": open_count,
    }


@router.post("/campaigns/{campaign_id}/rerun", status_code=201)
def rerun(campaign_id: Uuid, body: RerunBody, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    return pick(campaigns.rerun(db, settings, actor, campaign_id, body.name.strip()), *_CAMPAIGN)


# --- verdicts and suggestions -------------------------------------------------------------------


@router.get("/verdicts")
def verdicts(
    _: Viewer,
    db: Db,
    origin: Origin = "synthetic",
    verdict: VerdictName = "",
    technique: Annotated[str, Query(pattern=r"^([Tt]\d{4}(\.\d{3})?)?$")] = "",
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    query = (
        select(VerdictRow, Run.host, Run.started_at, Simulation.name)
        .join(Run, Run.id == VerdictRow.run_id)
        .join(Simulation, Simulation.id == Run.simulation_id)
        .where(Run.data_origin == origin)
        .order_by(Run.started_at.desc(), VerdictRow.id)
    )
    if verdict:
        query = query.where(VerdictRow.verdict == verdict)
    if technique:
        query = query.where(VerdictRow.technique.startswith(attack.canonical(technique), autoescape=True))
    rows, total = page(db, query, limit, offset)
    items = [
        verdict_row(v) | {"host": host, "started_at": started, "simulation_name": name}
        for v, host, started, name in rows
    ]
    return {"items": items, "total": total}


@router.get("/suggestions")
def suggestions(
    _: Viewer,
    db: Db,
    status: Literal["", "open", "accepted", "dismissed"] = "open",
    kind: Literal[
        "", "enable_source", "check_filter", "enable_rule", "revise_rule", "new_rule", "fix_alerting", "reduce_latency"
    ] = "",
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    query = (
        select(SuggestionRow, Simulation.name, Run.data_origin, Run.campaign_id)
        .join(Run, Run.id == SuggestionRow.run_id)
        .join(Simulation, Simulation.id == Run.simulation_id)
        .order_by(SuggestionRow.created_at.desc(), SuggestionRow.run_id, SuggestionRow.position)
    )
    if status:
        query = query.where(SuggestionRow.status == status)
    if kind:
        query = query.where(SuggestionRow.kind == kind)
    rows, total = page(db, query, limit, offset)
    items = [
        pick(s, *_SUGGESTION) | {"simulation_name": name, "data_origin": origin, "campaign_id": campaign}
        for s, name, origin, campaign in rows
    ]
    return {"items": items, "total": total}


@router.post("/suggestions/{suggestion_id}/accept")
def accept(suggestion_id: Uuid, body: Decision, actor: Analyst, db: Db) -> dict[str, Any]:
    row = improve.accept(db, actor, suggestion_id, body.content, body.note)
    rule = db.get(Rule, row.rule_id) if row.rule_id else None
    return pick(row, *_SUGGESTION) | {
        "rule": pick(rule, "id", "title", "enabled", "active_version", "latest_version") if rule else None
    }


@router.post("/suggestions/{suggestion_id}/dismiss")
def dismiss(suggestion_id: Uuid, body: Decision, actor: Analyst, db: Db) -> dict[str, Any]:
    return pick(improve.dismiss(db, actor, suggestion_id, body.note), *_SUGGESTION)
