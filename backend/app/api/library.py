"""Simulations, Atomic Red Team descriptions and detection rules."""

from __future__ import annotations

from typing import Annotated, Any, Literal, Self

from fastapi import APIRouter, Query
from pydantic import Field, model_validator
from sqlalchemy import select

from backend.app.api.common import Body, Filter, Limit, Note, Offset, Origin, Source, Uuid, pick
from backend.app.config import Settings
from backend.app.deps import Admin, Analyst, Config, Db, Viewer
from backend.app.errors import Invalid
from backend.app.models import Rule, RuleVersion, Simulation, SimulationVersion
from backend.app.services import catalog, coverage, rules, runs, telemetry
from engine import attack, normalize
from engine.normalize import ParseError
from engine.scenarios.baseline import baseline_events
from integrations import atomic

router = APIRouter()
SimId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9\-]{2,79}$")]


class SourceBody(Body):
    source: Source


# --- simulations --------------------------------------------------------------------------------


def _simulation(row: Simulation, version: SimulationVersion) -> dict[str, Any]:
    definition = catalog.parse(version.source)
    return pick(row, "id", "name", "technique", "platform", "origin", "current_version", "archived") | {
        "technique_name": attack.name(row.technique),
        "tactics": definition.tactics,
        "description": definition.description,
        "synthetic": definition.synthetic is not None,
        "lab_agent": definition.lab_agent.model_dump() if definition.lab_agent else None,
        "expectations": len(definition.expected_detections),
    }


@router.get("/simulations")
def simulations(_: Viewer, db: Db, origin: Origin = "synthetic", archived: bool = False) -> list[dict[str, Any]]:
    latest: dict[str, list[dict[str, Any]]] = {}
    for v in coverage.latest_verdicts(db, origin):
        latest.setdefault(v.simulation_id, []).append(pick(v, "expectation_id", "verdict", "run_id"))
    return [_simulation(s, v) | {"latest": latest.get(s.id, [])} for s, v in catalog.list_simulations(db, archived)]


@router.get("/simulations/{sim_id}")
def simulation(sim_id: SimId, _: Viewer, db: Db) -> dict[str, Any]:
    row = catalog.get(db, sim_id)
    current = catalog.current_version(db, row)
    definition = catalog.parse(current.source)
    versions = db.scalars(
        select(SimulationVersion).where(SimulationVersion.simulation_id == sim_id).order_by(SimulationVersion.number)
    )
    return _simulation(row, current) | {
        "source": current.source,
        "digest": current.digest,
        "references": definition.references,
        "related_techniques": definition.related_techniques,
        "expected_telemetry": [t.model_dump() for t in definition.expected_telemetry],
        "expected_detections": [d.model_dump() for d in definition.expected_detections],
        "versions": [pick(v, "number", "digest", "created_at", "created_by") for v in versions],
    }


@router.post("/simulations", status_code=201)
def save_simulation(body: SourceBody, actor: Analyst, db: Db) -> dict[str, Any]:
    row = catalog.save_custom(db, actor, body.source)
    return _simulation(row, catalog.current_version(db, row))


@router.post("/simulations/validate")
def validate_simulation(body: SourceBody, _: Analyst) -> dict[str, Any]:
    definition = catalog.parse(body.source)
    return {"id": definition.id, "name": definition.name, "technique": definition.technique}


@router.post("/simulations/{sim_id}/archive")
def archive_simulation(sim_id: SimId, actor: Analyst, db: Db) -> dict[str, Any]:
    row = catalog.archive(db, actor, sim_id)
    return _simulation(row, catalog.current_version(db, row))


# --- Atomic Red Team ----------------------------------------------------------------------------

_ATOMIC = (
    "guid", "name", "technique", "source_technique", "description", "platforms", "executor", "elevation_required",
    "has_cleanup", "arguments", "command_sha256", "source_url", "commit",
)  # fmt: skip


class AtomicImport(Body):
    technique: str = Field(default="", pattern=r"^(T\d{4}(\.\d{3})?)?$")
    source: str = Field(default="", max_length=900_000)
    commit: str = Field(default=atomic.COMMIT, pattern=r"^[0-9a-f]{40}$")

    @model_validator(mode="after")
    def _one(self) -> Self:
        if bool(self.technique) == bool(self.source):
            raise ValueError("give either a technique or a YAML source")
        return self


@router.get("/atomics")
def atomics(
    _: Viewer,
    db: Db,
    q: Filter = "",
    technique: Annotated[str, Query(pattern=r"^([Tt]\d{4}(\.\d{3})?)?$")] = "",
    platform: Annotated[str, Query(pattern=r"^[a-z0-9:\-]{0,30}$")] = "",
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    rows, total = catalog.search_atomics(db, q, technique, platform, limit, offset)
    return {"items": [pick(r, *_ATOMIC) for r in rows], "total": total}


@router.post("/atomics/import")
def import_atomics(body: AtomicImport, actor: Admin, db: Db) -> dict[str, int]:
    return catalog.import_atomics(db, actor, technique=body.technique, source=body.source, commit=body.commit)


@router.get("/atomics/{guid}/template")
def atomic_template(guid: Uuid, _: Analyst, db: Db) -> dict[str, str]:
    return {"source": catalog.atomic_template(db, guid)}


# --- rules --------------------------------------------------------------------------------------

_RULE = (
    "id", "title", "level", "origin", "logsource", "techniques", "enabled", "active_version", "latest_version",
    "created_at", "updated_at",
)  # fmt: skip


class NewRule(SourceBody):
    note: Note = ""


class RuleChange(Body):
    enabled: bool | None = None
    active_version: int | None = Field(default=None, ge=1)


class Bulk(Body):
    ids: list[Uuid] = Field(min_length=1, max_length=500)
    enabled: bool


class Bench(SourceBody):
    """Match a rule against a run, the benign baseline or pasted events. Nothing is stored."""

    against: Literal["run", "baseline", "text"]
    run_id: Uuid | None = None
    platform: Literal["windows", "linux"] = "windows"
    text: str = Field(default="", max_length=5_000_000)
    parser: Literal["auto", "windows", "wazuh", "auditd"] = "auto"


@router.get("/rules")
def list_rules(
    _: Viewer,
    db: Db,
    q: Filter = "",
    technique: Annotated[str, Query(pattern=r"^([Tt]\d{4}(\.\d{3})?)?$")] = "",
    enabled: bool | None = None,
    origin: Literal["", "sigmahq", "import", "suggestion"] = "",
) -> list[dict[str, Any]]:
    query = select(Rule).order_by(Rule.title)
    if q:
        query = query.where(telemetry.text_filter(Rule.title, Rule.logsource, q))
    if enabled is not None:
        query = query.where(Rule.enabled.is_(enabled))
    if origin:
        query = query.where(Rule.origin == origin)
    found = list(db.scalars(query))
    if technique:
        found = [
            r for r in found if attack.best_relation([attack.canonical(technique)], r.techniques) in ("exact", "child")
        ]
    return [pick(r, *_RULE) for r in found]


@router.post("/rules", status_code=201)
def add_rule(body: NewRule, actor: Analyst, db: Db) -> dict[str, Any]:
    version = rules.add(db, actor, body.source, origin="import", note=body.note)
    return pick(rules.get(db, version.rule_id), *_RULE) | {"version": version.number}


@router.post("/rules/validate")
def validate_rule(body: SourceBody, _: Analyst) -> dict[str, Any]:
    rule = rules.parse(body.source)
    return {
        **pick(rule, "id", "title", "level", "status", "field_names", "techniques", "warnings", "condition_texts"),
        "logsource": str(rule.logsource),
    }


@router.post("/rules/test")
def bench_rule(body: Bench, _: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    rule = rules.parse(body.source)
    return rules.bench(rule, _bench_events(body, db, settings), 25)


def _bench_events(body: Bench, db: Db, settings: Settings) -> list[Any]:
    if body.against == "baseline":
        return list(baseline_events(body.platform))
    if body.against == "run":
        if body.run_id is None:
            raise Invalid("Choose a run")
        run = runs.get(db, body.run_id)
        window = telemetry.for_run(db, settings, run)[0]
        start, end = run.started_at, run.ended_at
        return [e for e in window if start and end and start <= e.timestamp <= end]
    try:
        return normalize.parse(body.text, body.parser).events
    except ParseError as exc:
        raise Invalid(str(exc), code="telemetry_invalid") from exc


@router.post("/rules/bulk")
def bulk(body: Bulk, actor: Analyst, db: Db) -> dict[str, int]:
    for rule_id in body.ids:
        rules.update(db, actor, rule_id, enabled=body.enabled, active_version=None)
    return {"changed": len(body.ids)}


@router.get("/rules/{rule_id}")
def get_rule(rule_id: Uuid, _: Viewer, db: Db) -> dict[str, Any]:
    row = rules.get(db, rule_id)
    versions = db.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule_id).order_by(RuleVersion.number.desc()))
    active = rules.version(db, rule_id, row.active_version)
    parsed = rules.parse_cached(active.source)
    return pick(row, *_RULE) | {
        **pick(
            parsed,
            "description",
            "author",
            "status",
            "field_names",
            "falsepositives",
            "references",
            "license",
            "warnings",
        ),
        "versions": [
            pick(v, "number", "source", "digest", "note", "created_at", "created_by", "suggestion_id") for v in versions
        ],
    }


@router.patch("/rules/{rule_id}")
def update_rule(rule_id: Uuid, body: RuleChange, actor: Analyst, db: Db) -> dict[str, Any]:
    return pick(rules.update(db, actor, rule_id, enabled=body.enabled, active_version=body.active_version), *_RULE)


@router.get("/rules/{rule_id}/diff")
def rule_diff(
    rule_id: Uuid, _: Viewer, db: Db, a: Annotated[int, Query(ge=1)], b: Annotated[int, Query(ge=1)]
) -> dict[str, str]:
    return {"diff": rules.diff(db, rule_id, a, b)}
