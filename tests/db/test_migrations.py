"""The schema comes from migrations only, goes down again, and equals the models."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import MetaData, inspect, text
from sqlalchemy.exc import DatabaseError, IntegrityError

from backend.app import models
from backend.app.cli import migrate
from backend.app.db import Base, Database
from backend.app.main import schema_problem
from tests import conftest


@pytest.fixture
def empty(tmp_path: Path) -> Iterator[Database]:
    if not conftest.POSTGRES:
        db = Database(f"sqlite:///{tmp_path / 'm.db'}")
        yield db
        db.engine.dispose()
        return
    name = f"ptp_migration_{tmp_path.name.lower()[-20:].replace('-', '_')}"
    conftest._admin(f"DROP DATABASE IF EXISTS {name}")
    conftest._admin(f"CREATE DATABASE {name}")
    db = Database(conftest._named(name))
    yield db
    db.engine.dispose()
    conftest._admin(f"DROP DATABASE {name} WITH (FORCE)")


def tables(db: Database) -> set[str]:
    return set(inspect(db.engine).get_table_names()) - {"alembic_version"}


def test_up_down_up(empty: Database) -> None:
    assert schema_problem(empty)
    migrate(empty)
    assert schema_problem(empty) is None
    assert tables(empty) == set(Base.metadata.tables)
    migrate(empty, "base")
    assert tables(empty) == set()
    migrate(empty)
    assert tables(empty) == set(Base.metadata.tables)


def test_migrations_and_models_agree(empty: Database) -> None:
    migrate(empty)
    with empty.engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True})
        assert compare_metadata(context, Base.metadata) == []


def test_migrating_down_one_step_keeps_the_data(empty: Database) -> None:
    migrate(empty)
    with empty.sessions.begin() as session:
        session.add(models.User(username="kept", password_hash="x", role="viewer"))
    migrate(empty, "0001")
    migrate(empty)
    with empty.sessions() as session:
        assert session.scalar(text("SELECT username FROM users")) == "kept"


def test_the_server_refuses_an_outdated_schema(empty: Database, tmp_path: Path) -> None:
    migrate(empty, "head")
    migrate(empty, "0001")
    problem = schema_problem(empty)
    assert problem is not None
    assert "ptp migrate" in problem


def test_constraints_hold_in_the_database(empty: Database) -> None:
    migrate(empty)
    with pytest.raises(IntegrityError), empty.sessions.begin() as session:
        session.add(models.UserSession(id="a", user_id="missing", csrf_token="c", expires_at=models.now()))
    with empty.sessions.begin() as session:
        session.add(models.AuditEntry(actor="a", action="x", details={}))
    for statement in ("UPDATE audit_log SET actor = 'b'", "DELETE FROM audit_log"):
        with pytest.raises(DatabaseError, match="append-only"), empty.sessions.begin() as session:
            session.execute(text(statement))


def test_stored_verdicts_lose_the_certainty_they_never_had(empty: Database) -> None:
    """Rows as version 0003 wrote them: weak links stored as DETECTED, failed programs as NOT_EXECUTED."""
    migrate(empty)
    migrate(empty, "0003")
    stamp = models.now()
    old = {  # run id: status, reason, pid, verdict, flags
        "sure": ("completed", "", 5, "DETECTED", []),
        "weak": ("completed", "", None, "DETECTED", ["WEAK_CORRELATION"]),
        "early": ("completed", "", None, "DETECTED_LATE", ["NEGATIVE_LATENCY"]),
        "miss": ("completed", "", None, "MISSED_NO_RULE", ["WEAK_CORRELATION"]),
        "failed": ("failed", "exit status 1", 9, "NOT_EXECUTED", []),
        "nostart": ("failed", "no such file", None, "NOT_EXECUTED", []),
        "lost": ("expired", "The agent fetched the job but sent no result.", None, "NOT_EXECUTED", []),
        "idle": ("expired", "The agent never fetched the job.", None, "NOT_EXECUTED", []),
    }
    meta = MetaData()
    meta.reflect(empty.engine)
    with empty.engine.begin() as c:

        def add(table: str, **values: Any) -> None:
            c.execute(meta.tables[table].insert().values(created_at=stamp, **values))

        add("simulations", id="s", name="s", technique="T1033", platform="linux", origin="custom", current_version=1,
            archived=False)  # fmt: skip
        add("simulation_versions", id="v", simulation_id="s", number=1, source="x", digest="x", created_by="a")
        for number, (name, (status, reason, pid, verdict, flags)) in enumerate(old.items()):
            add("runs", id=name, simulation_id="s", simulation_version_id="v", mode="agent", data_origin="lab",
                status=status, status_reason=reason, host="h", marker=f"m{number}", options={}, enabled_rules={},
                agent_pid=pid, verdict=verdict, findings={}, created_by="a")  # fmt: skip
            add("verdicts", id=name, run_id=name, simulation_id="s", technique="T1033", expectation_id="e",
                description="d", verdict=verdict, reason="r", summary="s", max_latency_seconds=60, flags=flags,
                detail={"notes": ["old"]})  # fmt: skip
        for name, ids in (("green", ["sure"]), ("doubt", ["sure", "weak"])):
            add("coverage_snapshots", id=name, name="n", created_by="a", attack_version="19", origin="lab",
                summary={"validated_detected": 1, "no_rule": 5},
                techniques=[{"technique": "T1033", "state": "validated_detected", "run_ids": ids}])  # fmt: skip
    migrate(empty)
    with empty.sessions() as session:
        runs = {r.id: (r.status, r.execution, r.verdict) for r in session.query(models.Run)}
        rows = {v.id: v for v in session.query(models.VerdictRow)}
        snapshots = {s.id: (s.techniques[0]["state"], s.summary) for s in session.query(models.CoverageSnapshot)}
    assert runs == {
        "sure": ("completed", "EXECUTED", "DETECTED"),
        "weak": ("completed", "EXECUTED", "POSSIBLY_DETECTED"),
        "early": ("completed", "EXECUTED", "POSSIBLY_DETECTED"),
        "miss": ("completed", "EXECUTED", "MISSED_NO_RULE"),
        "failed": ("failed", "EXECUTION_FAILED", "EXECUTION_FAILED"),
        "nostart": ("failed", "NOT_EXECUTED", "NOT_EXECUTED"),
        "lost": ("no_result", "UNKNOWN", "INSUFFICIENT_EVIDENCE"),
        "idle": ("expired", "NOT_EXECUTED", "NOT_EXECUTED"),
    }
    assert {i: v.verdict for i, v in rows.items()} == {i: r[2] for i, r in runs.items()}
    assert (rows["early"].reason, rows["weak"].reason) == ("ALERT_BEFORE_CAUSE", "WEAK_CORRELATION")
    assert rows["weak"].detail["notes"][0] == "old"
    assert "lowered when the database was upgraded" in rows["weak"].detail["notes"][1]
    assert rows["sure"].detail["notes"] == ["old"]
    assert snapshots["green"][0] == "validated_detected"
    assert snapshots["doubt"] == (
        "possibly_detected",
        {"validated_detected": 0, "possibly_detected": 1, "no_rule": 5},
    )
    migrate(empty, "0003")
    with empty.engine.connect() as c:
        assert {v for (v,) in c.execute(text("SELECT verdict FROM runs"))} <= {v for *_, v, _ in old.values()}
