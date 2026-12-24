"""Overview, ATT&CK coverage and reports."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, select

from backend.app import __version__
from backend.app.api.common import Body, Origin, Title, Uuid, pick
from backend.app.api.validation import run_row
from backend.app.deps import Analyst, Config, Db, Viewer
from backend.app.errors import NotFound
from backend.app.models import (
    AlertRow,
    Campaign,
    CoverageSnapshot,
    EventRow,
    Rule,
    Run,
    Simulation,
    SuggestionRow,
)
from backend.app.services import campaigns, coverage, reports, runs
from engine import attack
from engine import coverage as engine_coverage
from engine.verdicts import SEVERITY_ORDER

router = APIRouter()
Format = Literal["html", "json", "csv"]


@router.get("/health")
def health(db: Db) -> dict[str, str]:
    db.execute(select(1))
    return {"status": "ok"}


@router.get("/meta")
def meta(_: Viewer, db: Db) -> dict[str, Any]:
    counts = {str(o): n for o, n in db.execute(select(Run.data_origin, func.count()).group_by(Run.data_origin))}
    return {
        "version": __version__,
        "attack_version": attack.version(),
        "runs": {"synthetic": counts.get("synthetic", 0), "lab": counts.get("lab", 0)},
    }


@router.get("/openapi.json")
def openapi(_: Viewer, request: Request) -> dict[str, Any]:
    schema: dict[str, Any] = request.app.openapi()
    return schema


@router.get("/overview")
def overview(_: Viewer, db: Db, settings: Config, origin: Origin = "synthetic") -> dict[str, Any]:
    runs.expire_jobs(db, settings)
    latest = coverage.latest_verdicts(db, origin)
    recent = db.execute(
        select(Run, Simulation.name)
        .join(Simulation)
        .where(Run.data_origin == origin)
        .order_by(Run.created_at.desc(), Run.started_at.desc())
        .limit(8)
    )
    trend = db.scalars(
        select(Campaign).where(Campaign.data_origin == origin).order_by(Campaign.created_at.desc()).limit(12)
    ).all()
    open_suggestions = db.execute(
        select(SuggestionRow.kind, func.count())
        .join(Run, Run.id == SuggestionRow.run_id)
        .where(SuggestionRow.status == "open", Run.data_origin == origin)
        .group_by(SuggestionRow.kind)
    )
    order = {v.value: i for i, v in enumerate(SEVERITY_ORDER)}
    gaps = sorted(
        (v for v in latest if v.verdict not in ("DETECTED", "PREVENTED")), key=lambda v: (order[v.verdict], v.technique)
    )
    return {
        "metrics": campaigns.metrics(latest),
        "coverage": engine_coverage.summary(coverage.current(db, origin)),
        "rules": {
            "enabled": db.scalar(select(func.count()).select_from(Rule).where(Rule.enabled)),
            "total": db.scalar(select(func.count()).select_from(Rule)),
        },
        "events": db.scalar(select(func.count()).select_from(EventRow).where(EventRow.data_origin == origin)),
        "alerts": db.scalar(select(func.count()).select_from(AlertRow).where(AlertRow.data_origin == origin)),
        "suggestions": {str(kind): count for kind, count in open_suggestions},
        "recent_runs": [run_row(r, n) for r, n in recent],
        "gaps": [
            pick(v, "run_id", "simulation_id", "technique", "verdict", "summary")
            | {"technique_name": attack.name(v.technique)}
            for v in gaps[:10]
        ],
        "gaps_total": len(gaps),
        "trend": [
            pick(c, "id", "name", "created_at")
            | {"metrics": campaigns.metrics([v for _, v in campaigns.verdict_rows(db, c.id)])}
            for c in reversed(trend)
        ],
    }


# --- ATT&CK -------------------------------------------------------------------------------------


class NewSnapshot(Body):
    name: Title
    origin: Origin = "synthetic"


@router.get("/attack/matrix")
def matrix(_: Viewer, db: Db, origin: Origin = "synthetic") -> dict[str, Any]:
    current = coverage.current(db, origin)
    return {
        "version": attack.version(),
        "states": {k: {"label": label, "description": text} for k, (label, text) in engine_coverage.STATES.items()},
        "summary": engine_coverage.summary(current),
        "tactics": coverage.matrix(current),
    }


@router.get("/attack/navigator")
def navigator(_: Viewer, db: Db, origin: Origin = "synthetic") -> JSONResponse:
    layer = engine_coverage.navigator_layer(
        coverage.current(db, origin),
        f"Detection validation ({origin})",
        f"Exported by the Purple Team Detection Validation Platform from {origin} runs.",
    )
    name = f"navigator-{origin}.json"
    return JSONResponse(layer, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/attack/snapshots")
def snapshots(_: Viewer, db: Db) -> list[dict[str, Any]]:
    rows = db.scalars(select(CoverageSnapshot).order_by(CoverageSnapshot.created_at.desc()).limit(200))
    return [pick(s, "id", "name", "created_at", "created_by", "attack_version", "origin", "summary") for s in rows]


@router.post("/attack/snapshots", status_code=201)
def snapshot(body: NewSnapshot, actor: Analyst, db: Db) -> dict[str, Any]:
    row = coverage.take_snapshot(db, actor, body.name, body.origin)
    return pick(row, "id", "name", "created_at", "origin", "summary")


@router.get("/attack/snapshots/compare")
def compare_snapshots(
    _: Viewer, db: Db, before: Annotated[Uuid, Query()], after: Annotated[Uuid, Query()]
) -> dict[str, Any]:
    return coverage.compare_snapshots(db, before, after)


# --- reports ------------------------------------------------------------------------------------


@router.get("/reports/run/{run_id}")
def run_report(run_id: Uuid, actor: Viewer, db: Db, format: Format = "html", download: bool = False) -> Response:
    if actor.role == "viewer" and runs.get(db, run_id).data_origin != "synthetic":
        raise NotFound("No such run")
    return reports.render(reports.run_report(db, run_id), format, download)


@router.get("/reports/campaign/{campaign_id}")
def campaign_report(campaign_id: Uuid, _: Viewer, db: Db, format: Format = "html", download: bool = False) -> Response:
    return reports.render(reports.campaign_report(db, campaign_id), format, download)


@router.get("/reports/compare")
def comparison_report(
    _: Viewer,
    db: Db,
    before: Annotated[Uuid, Query()],
    after: Annotated[Uuid, Query()],
    format: Format = "html",
    download: bool = False,
) -> Response:
    return reports.render(reports.comparison_report(db, before, after), format, download)
