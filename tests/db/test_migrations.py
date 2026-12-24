"""The schema comes from migrations only, goes down again, and equals the models."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect, text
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
