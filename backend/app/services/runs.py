"""The life of a run: start, collect, evaluate, suggest."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from backend.app.config import Settings
from backend.app.errors import Conflict, Invalid, NotFound
from backend.app.models import (
    AgentJob,
    LabTarget,
    Run,
    RunAlert,
    RunEvent,
    RunStep,
    SimulationVersion,
    SuggestionRow,
    VerdictRow,
    now,
)
from backend.app.services import audit, catalog, rules, telemetry
from backend.app.services.audit import SYSTEM, Actor
from engine.correlation import RunWindow
from engine.events import host_key
from engine.normalize import ParseResult
from engine.scenarios import generator
from engine.scenarios.generator import FailureModes
from engine.simulations.model import SimulationDefinition
from engine.suggestions import suggest
from engine.verdicts import Execution, RunEvaluation, RunFacts, evaluate

ACTIVE = ("queued", "sent", "running")
# The program was to be started for real, so the host may hold evidence about it.
ATTEMPTED = ("completed", "failed", "timeout")


class SyntheticOptions(BaseModel):
    """Deliberate faults of the synthetic pipeline; mirrors engine.scenarios.generator.FailureModes."""

    model_config = ConfigDict(extra="forbid")

    drop_feeds: list[str] = Field(default_factory=list, max_length=20)
    rename_binary: bool = False
    alert_delay_seconds: float = Field(default=0, ge=0, le=86_400)
    duplicate_alerts: int = Field(default=0, ge=0, le=20)
    suppress_alerts: bool = False
    stray_alert: bool = False
    noise: int = Field(default=12, ge=0, le=500)
    clock_skew_seconds: float = Field(default=0, ge=-86_400, le=86_400)
    fail_execution: bool = False
    program_error: bool = False
    blocked: bool = False
    bare_alerts: bool = False

    def modes(self) -> FailureModes:
        return FailureModes(**{**self.model_dump(), "drop_feeds": tuple(self.drop_feeds)})


def new_marker() -> str:
    return f"ptp-{secrets.token_hex(6)}"


def get(db: Session, run_id: str) -> Run:
    run = db.get(Run, run_id)
    if run is None:
        raise NotFound("No such run")
    return run


def definition_of(db: Session, run: Run) -> SimulationDefinition:
    version = db.get(SimulationVersion, run.simulation_version_id)
    if version is None:
        raise NotFound("The run's simulation version is gone")
    return catalog.parse(version.source)


def step(db: Session, run: Run, name: str, detail: str = "", status: str = "ok") -> None:
    db.add(RunStep(run_id=run.id, name=name, detail=detail[:4000], status=status))


def new_run(
    db: Session, actor: Actor, sim_id: str, enabled_rules: dict[str, Any] | None = None, **values: Any
) -> tuple[Run, SimulationDefinition]:
    simulation = catalog.get(db, sim_id)
    if simulation.archived:
        raise Conflict("The simulation is archived")
    version = catalog.current_version(db, simulation)
    run = Run(
        simulation_id=simulation.id,
        simulation_version_id=version.id,
        marker=new_marker(),
        enabled_rules=rules.snapshot(db) if enabled_rules is None else enabled_rules,
        created_by=actor.name,
        **values,
    )
    db.add(run)
    db.flush()
    return run, catalog.parse(version.source)


# --- synthetic ----------------------------------------------------------------------------------


def check_synthetic(definition: SimulationDefinition, options: SyntheticOptions) -> None:
    if definition.synthetic is None:
        raise Invalid("This simulation has no synthetic steps; run it on a lab host")
    if options.blocked and definition.platform != "windows":
        raise Invalid("Only a Windows simulation can be generated as blocked")


def run_synthetic(
    db: Session,
    actor: Actor,
    sim_id: str,
    options: SyntheticOptions,
    seed: int,
    *,
    host: str = "",
    started_at: datetime | None = None,
    campaign_id: str | None = None,
    enabled_rules: dict[str, Any] | None = None,
) -> Run:
    """Generate telemetry and let the synthetic SIEM raise alerts from the enabled rules. Judging is a second step."""
    started = started_at or now() - timedelta(minutes=10)
    run, definition = new_run(
        db,
        actor,
        sim_id,
        enabled_rules,
        mode="synthetic",
        data_origin="synthetic",
        status="running",
        host="pending",
        options=options.model_dump() | {"seed": seed},
        started_at=started,
        campaign_id=campaign_id,
        clock_skew_seconds=options.clock_skew_seconds or None,
    )
    check_synthetic(definition, options)
    run.host = host or generator.DEFAULT_HOST[definition.platform]
    entries, _ = rules.entries(db, run.enabled_rules)
    made = generator.run(
        definition,
        host=run.host,
        marker=run.marker,
        started_at=started,
        seed=seed,
        modes=options.modes(),
        enabled_rules=[e.rule for e in entries if e.enabled],
    )
    run.ended_at = made.ended_at
    run.status, run.status_reason = ("failed", made.failure) if made.failure else ("completed", "")
    if made.failure:
        step(db, run, "generate", made.failure, "failed")
    if made.events or made.alerts:
        parsed = ParseResult(events=made.events, alerts=made.alerts, records=len(made.events) + len(made.alerts))
        telemetry.store(db, actor, parsed, origin="synthetic", channel="synthetic", parser="synthetic", label=sim_id)
    if not made.failure:
        step(db, run, "generate", f"{len(made.events)} synthetic events, {len(made.alerts)} synthetic alerts")
    audit.record(db, actor, "run.synthetic", "run", run.id, simulation=sim_id)
    return run


# --- carried out by a person --------------------------------------------------------------------


def lab_target(db: Session, target_id: str, platform: str) -> LabTarget:
    target = db.get(LabTarget, target_id)
    if target is None or not target.active:
        raise NotFound("No such active lab target")
    if target.platform != platform:
        raise Invalid(f"The simulation is for {platform}, the target runs {target.platform}")
    return target


def start_external(
    db: Session,
    actor: Actor,
    sim_id: str,
    target_id: str,
    started_at: datetime | None,
    ended_at: datetime | None,
    campaign_id: str | None = None,
) -> Run:
    """A person performs the behaviour; the platform only records window and marker."""
    moment = now()
    start = started_at or moment
    if start > moment + timedelta(minutes=1) or (ended_at and not start <= ended_at <= moment + timedelta(minutes=1)):
        raise Invalid("The time window must lie in the past and end after it starts")
    if (ended_at or moment) - start > timedelta(hours=24):
        raise Invalid("A run window may last at most 24 hours")
    run, definition = new_run(
        db,
        actor,
        sim_id,
        mode="external",
        data_origin="lab",
        status="completed" if ended_at else "running",
        host="pending",
        started_at=start,
        ended_at=ended_at,
        campaign_id=campaign_id,
    )
    run.host = lab_target(db, target_id, definition.platform).hostname
    step(db, run, "start", f"Performed by hand on {run.host}; put {run.marker} into the command line if you can")
    audit.record(db, actor, "run.external_start", "run", run.id, simulation=sim_id, host=run.host)
    return run


def finish_external(db: Session, actor: Actor, run: Run) -> Run:
    if run.mode != "external" or run.status != "running":
        raise Conflict("Only a running manual run can be finished")
    run.ended_at, run.status = now(), "completed"
    if run.started_at and run.ended_at - run.started_at > timedelta(hours=24):
        raise Invalid("The run has been open for more than 24 hours; cancel it and record the exact window instead")
    step(db, run, "finish", "Window closed")
    audit.record(db, actor, "run.external_finish", "run", run.id)
    return run


def cancel(db: Session, settings: Settings, actor: Actor, run: Run) -> Run:
    if run.status not in ACTIVE:
        raise Conflict("The run is already over")
    job = db.scalar(select(AgentJob).where(AgentJob.run_id == run.id))
    if job is not None:
        if job.status != "queued":
            raise Conflict("The agent already has the job; wait for its result or for the expiry")
        job.status = "expired"
    run.status, run.status_reason, run.ended_at = "cancelled", f"Cancelled by {actor.name}.", now()
    step(db, run, "cancel", run.status_reason, "failed")
    audit.record(db, actor, "run.cancel", "run", run.id)
    evaluate_run(db, settings, run)
    return run


# --- evaluation ---------------------------------------------------------------------------------


def execution_of(run: Run) -> Execution:
    """What the platform knows about the program itself, before it looks for a control that blocked it."""
    if run.status == "completed":
        return Execution.EXECUTED
    if run.status == "no_result":
        return Execution.UNKNOWN
    if run.status not in ATTEMPTED:
        return Execution.NOT_EXECUTED
    if run.mode == "synthetic":
        started = not run.options.get("fail_execution")
    else:
        # A process id exists only when the program was started. An exit code says that it ran, not why it failed.
        started = run.agent_pid is not None
    return Execution.EXECUTION_FAILED if started else Execution.NOT_EXECUTED


def evaluate_run(db: Session, settings: Settings, run: Run) -> RunEvaluation:
    """Judge the run again from the stored evidence. Rules count as they were when the run started.

    Everything is read and computed before the first write. SQLite has one writer at a time, and this can take
    seconds, during which nobody could sign in otherwise.
    """
    if run.status in ACTIVE:
        raise Conflict("The run is not finished yet")
    with db.no_autoflush:
        definition = definition_of(db, run)
        moment = now()
        start = run.started_at or run.created_at
        end = run.ended_at or start
        window = RunWindow(run.host, start, end, run.marker, run.agent_pid, run.launcher_pid, run.clock_skew_seconds)
        attempted = run.status in ATTEMPTED
        facts = RunFacts(
            window,
            execution_of(run),
            run.status,
            run.status_reason,
            attempted=attempted,
            outcome_known=run.mode != "external",
            observed_until=moment if run.data_origin == "lab" else None,
        )
        entries, texts = rules.entries(db, run.enabled_rules)
        events, alerts = telemetry.for_run(db, settings, run) if attempted else ([], [])
        if attempted:
            feeds = ((t.category, t.service) for t in definition.expected_telemetry)
            facts.last_seen = telemetry.last_seen(db, run, feeds)
        result = evaluate(definition, facts, events, alerts, entries)
        suggestions = suggest(definition, result, events, entries, texts, moment.date())
    db.flush()
    # Two evaluations of one run must not mix their rows, and the run may be gone by now.
    if db.scalar(select(Run.id).where(Run.id == run.id).with_for_update()) is None:
        raise NotFound("The run was deleted while it was judged")
    run.started_at, run.ended_at = start, end
    _save(db, run, definition, result)
    _save_suggestions(db, run, suggestions)
    run.verdict, run.execution, run.evaluated_at = result.headline.value, result.execution.value, moment
    step(db, run, "evaluate", f"{run.verdict}: {len(events)} events and {len(alerts)} alerts considered")
    db.flush()
    return result


def _save(db: Session, run: Run, definition: SimulationDefinition, result: RunEvaluation) -> None:
    db.execute(delete(VerdictRow).where(VerdictRow.run_id == run.id))
    db.execute(delete(RunEvent).where(RunEvent.run_id == run.id))
    db.execute(delete(RunAlert).where(RunAlert.run_id == run.id))
    for v in result.verdicts:
        detail = {
            "chain": v.chain,
            "telemetry": [t.to_dict() for t in v.telemetry],
            "rules": [r.to_dict() for r in v.rules],
            "event_ids": v.event_ids[:200],
            "alert_ids": v.alert_ids[:200],
            "notes": v.notes,
            "quality": v.quality,
        }
        db.add(
            VerdictRow(
                run_id=run.id,
                simulation_id=run.simulation_id,
                technique=definition.technique,
                expectation_id=v.expectation_id,
                description=v.description,
                verdict=v.verdict.value,
                reason=v.reason,
                summary=telemetry.storable(v.summary),
                latency_seconds=v.latency_seconds,
                max_latency_seconds=v.max_latency_seconds,
                quality_score=v.quality["score"] if v.quality else None,
                flags=v.flags,
                detail=telemetry.storable(detail),
            )
        )
    db.add_all(
        RunEvent(run_id=run.id, event_id=i, method=a.method, confidence=a.confidence, outside_window=a.outside_window)
        for i, a in result.correlation.events.items()
    )
    roles = {i: "evidence" for v in result.verdicts for i in v.alert_ids}
    for group in result.duplicates:
        roles.setdefault(group["first_alert_id"], "related")
        roles.update(dict.fromkeys(group["duplicate_ids"], "duplicate"))
    roles.update({i["alert_id"]: "incorrect" for i in result.incorrect})
    db.add_all(RunAlert(run_id=run.id, alert_id=i, role=role) for i, role in roles.items())
    run.findings = {"duplicates": result.duplicates, "incorrect": result.incorrect}
    if result.blocks:
        run.findings |= {"blocks": telemetry.storable([b.to_dict() for b in result.blocks[:50]])}
    db.flush()


def _save_suggestions(db: Session, run: Run, found: Sequence[Any]) -> None:
    """Decided suggestions stay; open ones that no longer apply disappear."""
    existing = {s.key: s for s in db.scalars(select(SuggestionRow).where(SuggestionRow.run_id == run.id))}
    keys = set()
    for position, item in enumerate(found):
        if item.key in keys:
            continue
        keys.add(item.key)
        row = existing.get(item.key)
        if row is None:
            row = SuggestionRow(run_id=run.id, key=item.key)
            db.add(row)
        elif row.status != "open":
            continue
        row.position, row.kind, row.expectation_id = position, item.kind, item.expectation_id
        row.technique, row.title, row.rationale = item.technique, item.title[:300], telemetry.storable(item.rationale)
        row.content, row.content_kind = telemetry.storable(item.content), item.content_kind
        row.event_ids, row.alert_ids, row.rule_ids = item.event_ids[:100], item.alert_ids[:100], item.rule_ids
        row.validation = telemetry.storable(item.validation.to_dict())
    for key, row in existing.items():
        if key not in keys and row.status == "open":
            db.delete(row)
    db.flush()


def affected_by(db: Session, parsed: ParseResult) -> list[str]:
    """New lab telemetry can change the verdict of runs on the same host. These are to be judged again."""
    times = [e.timestamp for e in parsed.events] + [a.timestamp for a in parsed.alerts]
    hosts = {host_key(e.host) for e in parsed.events} | {host_key(a.host) for a in parsed.alerts}
    if not times:
        return []
    query = (
        select(Run.id, Run.host)
        .where(
            Run.data_origin == "lab",
            Run.status.in_(ATTEMPTED),
            Run.started_at <= max(times) + telemetry.MARGIN,
            Run.ended_at >= min(times) - telemetry.LATE_ALERTS,
        )
        .order_by(Run.started_at.desc())
        .limit(500)
    )
    return [run_id for run_id, host in db.execute(query) if host_key(host) in hosts][:50]


def expire_jobs(db: Session, settings: Settings) -> None:
    """Jobs nobody answered in time. Called whenever runs or jobs are looked at; there is no background task."""
    query = select(AgentJob).where(AgentJob.status.in_(("queued", "sent")), AgentJob.expires_at <= now())
    for job in db.scalars(query):
        run = get(db, job.run_id)
        if job.status == "queued":
            status, reason = "expired", "The agent never fetched the job."
        elif job.protocol >= 2 and job.acknowledged_at is None:
            status, reason = "expired", "The agent never confirmed the job, so it did not execute it."
        else:  # it may have run, so this is not the same as "not executed"
            status, reason = "no_result", "The agent fetched the job but sent no result."
        job.status, run.status, run.status_reason, run.ended_at = "expired", status, reason, job.expires_at
        step(db, run, "expire", reason, "failed")
        evaluate_run(db, settings, run)
        audit.record(db, SYSTEM, "run.expire", "run", run.id, reason=reason)
