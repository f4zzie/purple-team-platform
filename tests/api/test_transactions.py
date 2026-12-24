"""An answer is sent only after the transaction is stored."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from tests.conftest import PASSWORD, refused


def test_the_commit_comes_before_the_answer(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> None:
    """A browser may use its new session at once, so it must be stored when the cookie arrives."""
    order: list[str] = []
    commit = Session.commit

    def recorded(self: Session) -> None:
        commit(self)
        order.append("commit")

    monkeypatch.setattr(Session, "commit", recorded)
    body = json.dumps({"username": "admin1", "password": PASSWORD}).encode()
    headers = [(b"host", b"127.0.0.1"), (b"content-type", b"application/json"), (b"content-length", b"%d" % len(body))]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/auth/login",
        "raw_path": b"/api/v1/auth/login",
        "root_path": "",
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 80),
    }

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: Any) -> None:
        order.append(message["type"])

    asyncio.run(app(scope, receive, send))
    assert "commit" in order
    assert "commit" not in order[order.index("http.response.start") :], order


def test_a_failed_commit_is_not_reported_as_success(admin: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Session) -> None:
        raise RuntimeError("the disk is full")

    monkeypatch.setattr(Session, "commit", fail)
    answer = admin.post("/api/v1/users", json={"username": "newuser", "password": PASSWORD, "role": "viewer"})
    refused(answer, 500, "internal")
