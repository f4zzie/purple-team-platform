"""Simulations and Atomic Red Team descriptions."""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

import yaml
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from backend.app.errors import Conflict, Invalid, NotFound, UpstreamFailed
from backend.app.models import AtomicTestRow, Simulation, SimulationVersion
from backend.app.services import audit
from backend.app.services.audit import SYSTEM, Actor
from engine import attack
from engine.sigma.rule import digest
from engine.simulations import library
from engine.simulations.model import DefinitionError, SimulationDefinition, parse_definition
from integrations import atomic
from integrations.http import OutboundError

parse_cached = lru_cache(maxsize=512)(parse_definition)


def parse(source: str) -> SimulationDefinition:
    try:
        return parse_cached(source)
    except DefinitionError as exc:
        raise Invalid(str(exc), code="definition_invalid") from exc


def sync_builtin(db: Session) -> dict[str, int]:
    """Bring the shipped simulations and atomics into the database. Older versions stay for old runs."""
    changed = 0
    for sim_id, source in library.sources().items():
        row = db.get(Simulation, sim_id)
        if row is not None and row.origin != "builtin":
            raise Conflict(f"A custom simulation already uses the id '{sim_id}'")
        if row is None or current_version(db, row).digest != digest(source):
            _store(db, SYSTEM, parse_definition(source), source, "builtin", row)
            changed += 1
    known = set(db.scalars(select(AtomicTestRow.guid)))
    new = [t for t in atomic.bundled() if t.guid not in known]
    db.add_all(AtomicTestRow(**_atomic_values(t)) for t in new)
    db.flush()
    return {"simulations": changed, "atomics": len(new)}


def _store(
    db: Session, actor: Actor, definition: SimulationDefinition, source: str, origin: str, row: Simulation | None
) -> Simulation:
    number = row.current_version + 1 if row else 1
    if row is None:
        row = Simulation(id=definition.id, origin=origin)
        db.add(row)
    row.name, row.technique, row.platform = definition.name, definition.technique, definition.platform
    row.current_version, row.archived = number, False
    db.flush()
    db.add(
        SimulationVersion(
            simulation_id=row.id, number=number, source=source, digest=digest(source), created_by=actor.name
        )
    )
    db.flush()
    return row


def save_custom(db: Session, actor: Actor, source: str) -> Simulation:
    definition = parse(source)
    row = db.get(Simulation, definition.id)
    if row is not None and row.origin == "builtin":
        raise Conflict(f"'{definition.id}' is a built-in simulation; choose another id")
    if row is not None and not row.archived and current_version(db, row).digest == digest(source):
        raise Conflict("This version is already stored")
    row = _store(db, actor, definition, source, "custom", row)
    audit.record(db, actor, "simulation.save", "simulation", row.id, version=row.current_version)
    return row


def archive(db: Session, actor: Actor, sim_id: str) -> Simulation:
    row = get(db, sim_id)
    if row.origin == "builtin":
        raise Conflict("Built-in simulations cannot be archived")
    row.archived = True
    audit.record(db, actor, "simulation.archive", "simulation", row.id)
    return row


def get(db: Session, sim_id: str) -> Simulation:
    row = db.get(Simulation, sim_id)
    if row is None:
        raise NotFound("No such simulation")
    return row


def current_version(db: Session, row: Simulation) -> SimulationVersion:
    return db.scalars(
        select(SimulationVersion).where(
            SimulationVersion.simulation_id == row.id, SimulationVersion.number == row.current_version
        )
    ).one()


def list_simulations(db: Session, archived: bool = False) -> list[tuple[Simulation, SimulationVersion]]:
    query = (
        select(Simulation, SimulationVersion)
        .join(
            SimulationVersion,
            (SimulationVersion.simulation_id == Simulation.id)
            & (SimulationVersion.number == Simulation.current_version),
        )
        .order_by(Simulation.technique, Simulation.id)
    )
    if not archived:
        query = query.where(Simulation.archived.is_(False))
    return [(s, v) for s, v in db.execute(query)]


# --- Atomic Red Team ----------------------------------------------------------------------------


def _atomic_values(test: atomic.AtomicTest) -> dict[str, Any]:
    return test.to_dict() | {"platforms": list(test.platforms), "arguments": list(test.arguments)}


def search_atomics(
    db: Session, text: str, technique: str, platform: str, limit: int, offset: int
) -> tuple[list[AtomicTestRow], int]:
    query = select(AtomicTestRow)
    if text:
        query = query.where(
            or_(
                AtomicTestRow.name.icontains(text, autoescape=True),
                AtomicTestRow.description.icontains(text, autoescape=True),
            )
        )
    if technique:
        wanted = attack.canonical(technique)
        query = query.where(
            or_(AtomicTestRow.technique == wanted, AtomicTestRow.technique.startswith(wanted + ".", autoescape=True))
        )
    rows = list(db.scalars(query.order_by(AtomicTestRow.technique, AtomicTestRow.name)))
    if platform:  # a JSON list; both databases together have no common operator for it
        rows = [r for r in rows if platform in r.platforms]
    return rows[offset : offset + limit], len(rows)


def import_atomics(
    db: Session, actor: Actor, *, technique: str = "", source: str = "", commit: str = atomic.COMMIT
) -> dict[str, int]:
    """From pasted YAML, or from the pinned commit on GitHub. Commands are dropped in either case."""
    try:
        tests = atomic.parse_atomics(source, commit) if source else atomic.fetch_atomics(technique, commit=commit)
    except atomic.AtomicError as exc:
        raise Invalid(str(exc), code="atomic_invalid") from exc
    except OutboundError as exc:
        raise UpstreamFailed(str(exc)) from exc
    added = updated = 0
    for test in tests:
        row = db.get(AtomicTestRow, test.guid)
        if row is None:
            db.add(AtomicTestRow(**_atomic_values(test)))
            added += 1
        else:
            for key, value in _atomic_values(test).items():
                setattr(row, key, value)
            updated += 1
    audit.record(
        db,
        actor,
        "atomic.import",
        "technique",
        technique or tests[0].technique if tests else "",
        commit=commit,
        added=added,
        updated=updated,
    )
    return {"added": added, "updated": updated}


def atomic_template(db: Session, guid: str) -> str:
    """A simulation skeleton for this test. The expectations have to be written by a person."""
    row = db.get(AtomicTestRow, guid)
    if row is None:
        raise NotFound("No such test")
    platform = next((p for p in row.platforms if p in ("windows", "linux", "macos")), "windows")
    slug = re.sub(r"[^a-z0-9]+", "-", row.name.lower()).strip("-")[:50] or "test"
    body = {
        "id": f"art-{slug}-{guid[:8]}",
        "name": row.name[:200],
        "description": (row.description or row.name)[:2000]
        + f" Based on Atomic Red Team test {row.guid}; run it yourself on a lab host and upload the telemetry.",
        "technique": row.technique,
        "platform": platform,
        "references": [row.source_url],
        "expected_telemetry": [
            {
                "id": "process",
                "description": "The process this test starts",
                "category": "process_creation",
                "match": {"selection": {"CommandLine|contains": "REPLACE-WITH-A-DISTINCTIVE-ARGUMENT"}},
            }
        ],
        "expected_detections": [
            {
                "id": "alert",
                "description": "An alert for this behaviour",
                "techniques": [row.technique],
                "max_latency_seconds": 300,
            }
        ],
    }
    return yaml.safe_dump(body, sort_keys=False, allow_unicode=True, width=110)
