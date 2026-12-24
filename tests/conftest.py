"""Fixtures for everything above the engine.

The database is migrated and filled once and then copied for each test. With PTP_TEST_POSTGRES_URL set,
the same tests run on PostgreSQL, where the copy is made with CREATE DATABASE ... TEMPLATE.
"""

from __future__ import annotations

import os
import secrets
import shutil
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from backend.app.cli import migrate
from backend.app.config import Settings
from backend.app.db import Database
from backend.app.main import create_app
from backend.app.services import auth, catalog, rules
from backend.app.services.audit import SYSTEM

for _name in list(os.environ):
    if _name.startswith("PTP_") and _name != "PTP_TEST_POSTGRES_URL":
        del os.environ[_name]

POSTGRES = os.environ.get("PTP_TEST_POSTGRES_URL", "")
PASSWORD = "Correct-Horse-9-Battery"
BASE = "http://127.0.0.1"


def _fill(url: str) -> None:
    db = Database(url)
    migrate(db)
    with db.sessions.begin() as session:
        catalog.sync_builtin(session)
        rules.sync_builtin(session)
        for role in auth.ROLES:
            auth.create_user(session, SYSTEM, f"{role}1", PASSWORD, role)
    db.engine.dispose()


def _admin(statement: str) -> None:
    engine = create_engine(make_url(POSTGRES).set(drivername="postgresql+psycopg"), isolation_level="AUTOCOMMIT")
    with engine.connect() as connection:
        connection.execute(text(statement))
    engine.dispose()


def _named(name: str) -> str:
    return make_url(POSTGRES).set(database=name).render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def template(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    if not POSTGRES:
        path = tmp_path_factory.mktemp("template") / "t.db"
        _fill(f"sqlite:///{path}")
        yield str(path)
        return
    name = f"ptp_template_{uuid.uuid4().hex[:8]}"
    _admin(f"CREATE DATABASE {name}")
    _fill(_named(name))
    yield name
    _admin(f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture
def database_url(template: str, tmp_path: Path) -> Iterator[str]:
    if not POSTGRES:
        path = tmp_path / "ptp.db"
        shutil.copy(template, path)
        yield f"sqlite:///{path}"
        return
    name = f"ptp_test_{uuid.uuid4().hex[:12]}"
    _admin(f"CREATE DATABASE {name} TEMPLATE {template}")
    yield _named(name)
    _admin(f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture
def settings(database_url: str, tmp_path: Path) -> Settings:
    return make_settings(database_url=database_url, frontend_dir=tmp_path / "no-frontend")


def make_settings(**values: Any) -> Settings:
    defaults = {"env": "dev", "log_level": "ERROR", "secret_key": secrets.token_urlsafe(48)}
    return Settings(_env_file=None, **{**defaults, **values})  # type: ignore[call-arg]


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    return create_app(settings)


@pytest.fixture
def anonymous(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, base_url=BASE, raise_server_exceptions=False) as client:
        yield client


Login = Callable[[str], TestClient]


@pytest.fixture
def login(app: FastAPI, anonymous: TestClient) -> Login:
    """A signed-in client for a role, with the CSRF header set."""

    def sign_in(role: str) -> TestClient:
        client = TestClient(app, base_url=BASE, raise_server_exceptions=False)
        answer = client.post("/api/v1/auth/login", json={"username": f"{role}1", "password": PASSWORD})
        assert answer.status_code == 200, answer.text
        client.headers["X-CSRF-Token"] = answer.json()["csrf_token"]
        return client

    return sign_in


@pytest.fixture
def viewer(login: Login) -> TestClient:
    return login("viewer")


@pytest.fixture
def analyst(login: Login) -> TestClient:
    return login("analyst")


@pytest.fixture
def admin(login: Login) -> TestClient:
    return login("admin")


@pytest.fixture
def db(app: FastAPI) -> Iterator[Any]:
    with app.state.db.sessions() as session:
        yield session


def ok(response: Any, status: int = 200) -> Any:
    assert response.status_code == status, f"{response.status_code}: {response.text[:800]}"
    return response.json() if response.content else None


def finished(client: Any, job: dict[str, Any] | None, state: str = "done") -> dict[str, Any]:
    """Wait for a background job, as the interface does, and return it."""
    assert job is not None, "no job was started"
    deadline = time.monotonic() + 60
    while job["state"] in ("queued", "running"):
        assert time.monotonic() < deadline, f"the job is still {job['state']}"
        time.sleep(0.02)
        job = ok(client.get(f"/api/v1/jobs/{job['id']}"))
    assert job["state"] == state, job["error"]
    return job


def judged(client: Any, response: Any, status: int = 201) -> dict[str, Any]:
    """The run that this answer is about, once it has been judged."""
    answer = ok(response, status)
    finished(client, answer["job"])
    return ok(client.get(f"/api/v1/runs/{answer['id']}"))  # type: ignore[no-any-return]


def refused(response: Any, status: int, code: str) -> dict[str, Any]:
    """Every error has the documented shape."""
    assert response.status_code == status, f"{response.status_code}: {response.text[:800]}"
    error = response.json()["error"]
    assert set(error) == {"code", "message", "details", "request_id"}
    assert error["code"] == code, error
    assert error["request_id"] == response.headers["x-request-id"]
    return error  # type: ignore[no-any-return]
