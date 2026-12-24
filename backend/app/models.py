from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import CheckConstraint, ForeignKey, Index, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.db import Base, Json


def new_id() -> str:
    return str(uuid.uuid4())


def now() -> datetime:
    return datetime.now(UTC)


Id = String(36)
Short = String(100)
Name = String(300)


class WorkspaceBinding(Base):
    __tablename__ = "workspace_binding"
    __table_args__ = (CheckConstraint("id = 1", name="one_workspace"),)
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    tenant: Mapped[str] = mapped_column(String(64))
    project: Mapped[str] = mapped_column(String(64))


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(16))
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_login_at: Mapped[datetime | None]


class UserSession(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # SHA-256 of the cookie value
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_seen_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime]
    ip: Mapped[str] = mapped_column(String(64), default="")
    user: Mapped[User] = relationship(lazy="joined")


class LoginThrottle(Base):
    """Counters of failed password attempts, see services/throttle.py."""

    __tablename__ = "login_throttle"
    key: Mapped[str] = mapped_column(String(160), primary_key=True)
    failures: Mapped[int]
    last_at: Mapped[datetime] = mapped_column(index=True)
    blocked_until: Mapped[datetime | None]


class AuditEntry(Base):
    """Append-only: the migration adds triggers that refuse UPDATE and DELETE."""

    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(default=now, index=True)
    actor: Mapped[str] = mapped_column(Short)
    actor_id: Mapped[str | None] = mapped_column(Id)
    action: Mapped[str] = mapped_column(Short, index=True)
    object_type: Mapped[str] = mapped_column(Short, default="")
    object_id: Mapped[str] = mapped_column(Short, default="")
    outcome: Mapped[str] = mapped_column(String(16), default="ok")
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")
    request_id: Mapped[str] = mapped_column(String(64), default="")


class LabTarget(Base):
    __tablename__ = "lab_targets"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    hostname: Mapped[str] = mapped_column(String(253), unique=True)
    platform: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text, default="")
    lab_confirmed: Mapped[bool] = mapped_column(default=False)
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    created_by: Mapped[str] = mapped_column(Short)


class Authorization(Base):
    __tablename__ = "authorizations"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    statement: Mapped[str] = mapped_column(Text)
    issued_by: Mapped[str] = mapped_column(Short)
    targets: Mapped[list[str]]  # host names
    techniques: Mapped[list[str]]
    not_before: Mapped[datetime]
    expires_at: Mapped[datetime]
    payload: Mapped[str] = mapped_column(Text)  # the exact signed text
    signature: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(default=now)
    revoked_at: Mapped[datetime | None]
    revoked_by: Mapped[str | None] = mapped_column(Short)


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(Short, unique=True)
    target_id: Mapped[str] = mapped_column(ForeignKey("lab_targets.id"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    created_by: Mapped[str] = mapped_column(Short)
    revoked_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]
    version: Mapped[str] = mapped_column(String(32), default="")
    reported_hostname: Mapped[str] = mapped_column(String(253), default="")
    execute_enabled: Mapped[bool] = mapped_column(default=False)
    clock_skew_seconds: Mapped[float | None]
    target: Mapped[LabTarget] = relationship(lazy="joined")


class Simulation(Base):
    __tablename__ = "simulations"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    name: Mapped[str] = mapped_column(Name)
    technique: Mapped[str] = mapped_column(String(16), index=True)
    platform: Mapped[str] = mapped_column(String(16))
    origin: Mapped[str] = mapped_column(String(16))  # builtin | custom
    current_version: Mapped[int]
    archived: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(default=now)


class SimulationVersion(Base):
    __tablename__ = "simulation_versions"
    __table_args__ = (UniqueConstraint("simulation_id", "number"),)
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    simulation_id: Mapped[str] = mapped_column(ForeignKey("simulations.id"), index=True)
    number: Mapped[int]
    source: Mapped[str] = mapped_column(Text)
    digest: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=now)
    created_by: Mapped[str] = mapped_column(Short)


class AtomicTestRow(Base):
    """Descriptions imported from Atomic Red Team. There is no command column on purpose."""

    __tablename__ = "atomic_tests"
    guid: Mapped[str] = mapped_column(Id, primary_key=True)
    name: Mapped[str] = mapped_column(Name)
    technique: Mapped[str] = mapped_column(String(16), index=True)
    source_technique: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text)
    platforms: Mapped[list[str]]
    executor: Mapped[str] = mapped_column(String(40))
    elevation_required: Mapped[bool]
    has_cleanup: Mapped[bool]
    arguments: Mapped[list[str]]
    command_sha256: Mapped[str] = mapped_column(String(64))
    source_url: Mapped[str] = mapped_column(String(300))
    commit: Mapped[str] = mapped_column(String(40))


class Campaign(Base):
    __tablename__ = "campaigns"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(Name)
    description: Mapped[str] = mapped_column(Text, default="")
    seed: Mapped[int]
    data_origin: Mapped[str] = mapped_column(String(16))
    items: Mapped[list[Any]]  # [{simulation_id, options}]
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("campaigns.id"))
    created_at: Mapped[datetime] = mapped_column(default=now, index=True)
    created_by: Mapped[str] = mapped_column(Short)


class Run(Base):
    __tablename__ = "runs"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    campaign_id: Mapped[str | None] = mapped_column(ForeignKey("campaigns.id"), index=True)
    simulation_id: Mapped[str] = mapped_column(ForeignKey("simulations.id"), index=True)
    simulation_version_id: Mapped[str] = mapped_column(ForeignKey("simulation_versions.id"))
    mode: Mapped[str] = mapped_column(String(16))  # synthetic | agent | external
    data_origin: Mapped[str] = mapped_column(String(16))  # synthetic | lab
    status: Mapped[str] = mapped_column(String(16), index=True)
    status_reason: Mapped[str] = mapped_column(Text, default="")
    host: Mapped[str] = mapped_column(String(253))
    marker: Mapped[str] = mapped_column(String(16), unique=True)
    options: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # Which rule version was enabled when the run started: {rule id: version}
    enabled_rules: Mapped[dict[str, Any]] = mapped_column(default=dict)
    started_at: Mapped[datetime | None] = mapped_column(index=True)
    ended_at: Mapped[datetime | None]
    clock_skew_seconds: Mapped[float | None]
    agent_pid: Mapped[int | None]
    launcher_pid: Mapped[int | None]  # the agent itself: the parent of a program that was not allowed to start
    agent_id: Mapped[str | None] = mapped_column(ForeignKey("agents.id"))
    authorization_id: Mapped[str | None] = mapped_column(ForeignKey("authorizations.id"))
    execution: Mapped[str | None] = mapped_column(String(20))  # engine.verdicts.Execution, set by the evaluation
    verdict: Mapped[str | None] = mapped_column(String(32), index=True)
    evaluated_at: Mapped[datetime | None]
    findings: Mapped[dict[str, Any]] = mapped_column(default=dict)  # duplicates, incorrect detections, blocks
    created_at: Mapped[datetime] = mapped_column(default=now, index=True)
    created_by: Mapped[str] = mapped_column(Short)


class RunStep(Base):
    __tablename__ = "run_steps"
    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(default=now)
    name: Mapped[str] = mapped_column(Short)
    status: Mapped[str] = mapped_column(String(16), default="ok")
    detail: Mapped[str] = mapped_column(Text, default="")


class AgentJob(Base):
    __tablename__ = "agent_jobs"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), unique=True)
    test_id: Mapped[str] = mapped_column(String(80))
    sha256: Mapped[str] = mapped_column(String(64))
    mode: Mapped[str] = mapped_column(String(16))  # dry_run | execute
    status: Mapped[str] = mapped_column(String(16), index=True)  # queued | sent | done | expired
    created_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime]
    protocol: Mapped[int] = mapped_column(default=1)  # from 2 on the agent executes nothing without acknowledgement
    acknowledged_at: Mapped[datetime | None]
    instance: Mapped[str | None] = mapped_column(String(64))  # which copy of the agent has the job
    result: Mapped[dict[str, Any] | None]
    result_digest: Mapped[str | None] = mapped_column(String(64))


class Job(Base):
    """Work that would keep an HTTP request waiting; see services/jobs.py."""

    __tablename__ = "jobs"
    __table_args__ = (
        Index(
            "uq_jobs_waiting",
            "key",
            unique=True,
            sqlite_where=text("state = 'queued'"),
            postgresql_where=text("state = 'queued'"),
        ),
    )
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(16))  # evaluate | wazuh | campaign
    key: Mapped[str] = mapped_column(String(64))
    subject: Mapped[str] = mapped_column(Id, default="", index=True)  # the run or campaign it is about, if one
    label: Mapped[str] = mapped_column(Name)
    params: Mapped[dict[str, Any]]
    state: Mapped[str] = mapped_column(String(16), default="queued", index=True)  # queued | running | done | failed
    attempts: Mapped[int] = mapped_column(default=0)
    joined: Mapped[int] = mapped_column(default=0)  # later requests that share this job
    done: Mapped[int] = mapped_column(default=0)
    total: Mapped[int] = mapped_column(default=1)
    result: Mapped[dict[str, Any] | None]
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(default=now)
    created_by: Mapped[str] = mapped_column(Short)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]


class IngestToken(Base):
    __tablename__ = "ingest_tokens"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(Short, unique=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    created_by: Mapped[str] = mapped_column(Short)
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]


class IngestBatch(Base):
    __tablename__ = "ingest_batches"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    at: Mapped[datetime] = mapped_column(default=now, index=True)
    channel: Mapped[str] = mapped_column(String(16))  # synthetic | upload | api | wazuh
    label: Mapped[str] = mapped_column(Name, default="")
    parser: Mapped[str] = mapped_column(String(32))
    records: Mapped[int]
    events: Mapped[int]
    alerts: Mapped[int]
    duplicates: Mapped[int]
    error_count: Mapped[int]
    errors: Mapped[list[Any]]
    created_by: Mapped[str] = mapped_column(Short)


class EventRow(Base):
    __tablename__ = "events"
    __table_args__ = (Index("ix_events_host_time", "data_origin", "host_key", "timestamp"),)
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    data_origin: Mapped[str] = mapped_column(String(16))
    timestamp: Mapped[datetime]
    ingested_at: Mapped[datetime] = mapped_column(default=now)
    host: Mapped[str] = mapped_column(String(253))
    host_key: Mapped[str] = mapped_column(String(253))
    source: Mapped[str] = mapped_column(String(64))
    product: Mapped[str | None] = mapped_column(String(32))
    service: Mapped[str | None] = mapped_column(Short)
    categories: Mapped[list[str]]
    feeds: Mapped[str] = mapped_column(Name, default="")  # "|process_creation|sysmon|" for lookups
    fields: Mapped[dict[str, Any]]
    ecs: Mapped[dict[str, Any]]
    raw: Mapped[Any] = mapped_column(Json)
    parser: Mapped[str] = mapped_column(String(32))
    parser_version: Mapped[str] = mapped_column(String(16))
    batch_id: Mapped[str | None] = mapped_column(ForeignKey("ingest_batches.id"))


class AlertRow(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_host_time", "data_origin", "host_key", "timestamp"),)
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    data_origin: Mapped[str] = mapped_column(String(16))
    timestamp: Mapped[datetime]
    ingested_at: Mapped[datetime] = mapped_column(default=now)
    host: Mapped[str] = mapped_column(String(253))
    host_key: Mapped[str] = mapped_column(String(253))
    source: Mapped[str] = mapped_column(String(64))
    rule_ref: Mapped[str] = mapped_column(String(160), index=True)
    rule_name: Mapped[str] = mapped_column(Name)
    sigma_id: Mapped[str | None] = mapped_column(Id)
    severity: Mapped[str] = mapped_column(String(16))
    techniques: Mapped[list[str]]
    event_ids: Mapped[list[str]]
    process_guid: Mapped[str | None] = mapped_column(Short)
    pid: Mapped[int | None]
    image: Mapped[str | None] = mapped_column(Text)
    user: Mapped[str | None] = mapped_column("user_name", Name)
    raw: Mapped[Any] = mapped_column(Json)
    batch_id: Mapped[str | None] = mapped_column(ForeignKey("ingest_batches.id"))


class RunEvent(Base):
    """How an event was attributed to a run."""

    __tablename__ = "run_events"
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.id", ondelete="CASCADE"), primary_key=True)
    method: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[float]
    outside_window: Mapped[bool] = mapped_column(default=False)


class RunAlert(Base):
    __tablename__ = "run_alerts"
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(32))  # evidence | duplicate | incorrect | related


class Rule(Base):
    __tablename__ = "rules"
    id: Mapped[str] = mapped_column(Id, primary_key=True)  # the Sigma id
    title: Mapped[str] = mapped_column(Name)
    level: Mapped[str] = mapped_column(String(16))
    origin: Mapped[str] = mapped_column(String(16))  # sigmahq | import | suggestion
    logsource: Mapped[str] = mapped_column(Name)
    techniques: Mapped[list[str]]
    enabled: Mapped[bool] = mapped_column(default=False)
    active_version: Mapped[int]  # the version that counts when the rule is enabled
    latest_version: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(default=now)
    updated_at: Mapped[datetime] = mapped_column(default=now)


class RuleVersion(Base):
    """Immutable. A change is a new version."""

    __tablename__ = "rule_versions"
    __table_args__ = (UniqueConstraint("rule_id", "number"),)
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    rule_id: Mapped[str] = mapped_column(ForeignKey("rules.id"), index=True)
    number: Mapped[int]
    source: Mapped[str] = mapped_column(Text)
    digest: Mapped[str] = mapped_column(String(64))
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(default=now)
    created_by: Mapped[str] = mapped_column(Short)
    suggestion_id: Mapped[str | None] = mapped_column(Id)


class VerdictRow(Base):
    __tablename__ = "verdicts"
    __table_args__ = (UniqueConstraint("run_id", "expectation_id"),)
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    simulation_id: Mapped[str] = mapped_column(String(80), index=True)
    technique: Mapped[str] = mapped_column(String(16), index=True)
    expectation_id: Mapped[str] = mapped_column(String(40))
    description: Mapped[str] = mapped_column(Name)
    verdict: Mapped[str] = mapped_column(String(32), index=True)
    reason: Mapped[str] = mapped_column(String(40))
    summary: Mapped[str] = mapped_column(Text)
    latency_seconds: Mapped[float | None]
    max_latency_seconds: Mapped[int]
    quality_score: Mapped[int | None]
    flags: Mapped[list[str]]
    # chain, telemetry checks, rule findings, evidence ids, notes, quality components
    detail: Mapped[dict[str, Any]]
    created_at: Mapped[datetime] = mapped_column(default=now, index=True)


class SuggestionRow(Base):
    __tablename__ = "suggestions"
    __table_args__ = (UniqueConstraint("run_id", "key"),)
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(Id)
    position: Mapped[int]
    kind: Mapped[str] = mapped_column(String(32), index=True)
    expectation_id: Mapped[str] = mapped_column(String(40))
    technique: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(Name)
    rationale: Mapped[str] = mapped_column(Text)
    content: Mapped[str] = mapped_column(Text)
    content_kind: Mapped[str] = mapped_column(String(16))
    event_ids: Mapped[list[str]]
    alert_ids: Mapped[list[str]]
    rule_ids: Mapped[list[str]]
    validation: Mapped[dict[str, Any]]
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open | accepted | dismissed
    created_at: Mapped[datetime] = mapped_column(default=now, index=True)
    decided_at: Mapped[datetime | None]
    decided_by: Mapped[str | None] = mapped_column(Short)
    decision_note: Mapped[str] = mapped_column(Text, default="")
    rule_id: Mapped[str | None] = mapped_column(Id)
    rule_version: Mapped[int | None]


class CoverageSnapshot(Base):
    __tablename__ = "coverage_snapshots"
    id: Mapped[str] = mapped_column(Id, primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(Name)
    created_at: Mapped[datetime] = mapped_column(default=now, index=True)
    created_by: Mapped[str] = mapped_column(Short)
    attack_version: Mapped[str] = mapped_column(String(16))
    origin: Mapped[str] = mapped_column(String(16))
    summary: Mapped[dict[str, Any]]
    techniques: Mapped[list[Any]]
