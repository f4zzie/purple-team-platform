"""Authentication, roles, CSRF, throttling, headers and limits."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from backend.app.models import AuditEntry, User, UserSession, now
from backend.app.security import hash_token
from tests.conftest import BASE, PASSWORD, Login, make_settings, ok, refused

ZERO = "00000000-0000-4000-8000-000000000000"
PUBLIC = {("GET", "/api/v1/health"), ("POST", "/api/v1/auth/login")}
TOKEN_ONLY = {
    ("POST", "/api/v1/agent/poll"),
    ("POST", "/api/v1/agent/jobs/{job_id}/ack"),
    ("POST", "/api/v1/agent/jobs/{job_id}/result"),
    ("POST", "/api/v1/telemetry/ingest"),
}
# The complete list of what each role may do. A new route fails the test until somebody decides here.
ADMIN = {
    ("GET", "/api/v1/users"), ("POST", "/api/v1/users"), ("PATCH", "/api/v1/users/{user_id}"), ("GET", "/api/v1/audit"),
    ("POST", "/api/v1/atomics/import"), ("POST", "/api/v1/targets"), ("PATCH", "/api/v1/targets/{target_id}"),
    ("POST", "/api/v1/authorizations"), ("POST", "/api/v1/authorizations/{auth_id}/revoke"),
    ("POST", "/api/v1/agents"), ("POST", "/api/v1/agents/{agent_id}/revoke"), ("GET", "/api/v1/ingest-tokens"),
    ("POST", "/api/v1/ingest-tokens"), ("POST", "/api/v1/ingest-tokens/{token_id}/revoke"),
}  # fmt: skip
ANALYST = {
    ("GET", "/api/v1/telemetry/batches"), ("GET", "/api/v1/telemetry/sources"),
    ("GET", "/api/v1/events/{event_id}"), ("GET", "/api/v1/alerts/{alert_id}"),
    ("POST", "/api/v1/simulations"), ("POST", "/api/v1/simulations/validate"),
    ("POST", "/api/v1/simulations/{sim_id}/archive"), ("GET", "/api/v1/atomics/{guid}/template"),
    ("POST", "/api/v1/rules"), ("POST", "/api/v1/rules/validate"), ("POST", "/api/v1/rules/test"),
    ("POST", "/api/v1/rules/bulk"), ("PATCH", "/api/v1/rules/{rule_id}"), ("POST", "/api/v1/runs/synthetic"),
    ("POST", "/api/v1/runs/external"), ("POST", "/api/v1/runs/agent"), ("POST", "/api/v1/runs/{run_id}/evaluate"),
    ("POST", "/api/v1/runs/{run_id}/finish"), ("POST", "/api/v1/runs/{run_id}/cancel"),
    ("POST", "/api/v1/runs/{run_id}/wazuh"), ("POST", "/api/v1/campaigns"),
    ("POST", "/api/v1/campaigns/{campaign_id}/rerun"), ("POST", "/api/v1/suggestions/{suggestion_id}/accept"),
    ("POST", "/api/v1/suggestions/{suggestion_id}/dismiss"), ("POST", "/api/v1/telemetry/upload"),
    ("GET", "/api/v1/wazuh/status"), ("GET", "/api/v1/wazuh/agents"), ("GET", "/api/v1/lab/public-key"),
    ("POST", "/api/v1/attack/snapshots"),
}  # fmt: skip
VIEWER_WRITES = {("POST", "/api/v1/auth/logout"), ("POST", "/api/v1/auth/password")}


def routes(app: FastAPI) -> set[tuple[str, str]]:
    found = {
        (method.upper(), path)
        for path, item in app.openapi()["paths"].items()
        for method in item
        if method in ("get", "post", "put", "patch", "delete")
    }
    assert len(found) > 60
    return found


def url(path: str) -> str:
    return re.sub(r"\{sim_id\}", "win-user-discovery", re.sub(r"\{(?!sim_id)\w+\}", ZERO, path))


def test_every_route_refuses_anonymous_callers(app: FastAPI, anonymous: TestClient) -> None:
    for method, path in sorted(routes(app) - PUBLIC):
        answer = anonymous.request(method, url(path))
        assert answer.status_code == 401, (method, path, answer.status_code)
        refused(answer, 401, "unauthenticated")


def test_no_route_is_hidden_from_the_matrix(app: FastAPI) -> None:
    """Routes left out of the schema would escape the test above."""

    def walk(items: Any, prefix: str = "") -> set[str]:
        out: set[str] = set()
        for route in items:
            inner = getattr(route, "original_router", None) or getattr(route, "app", None)
            if getattr(inner, "routes", None):
                out |= walk(inner.routes, prefix)
            elif not getattr(route, "include_in_schema", True):
                out.add(route.path)
        return out

    assert walk(app.routes) == {"/{path:path}", "/api/v1/{path:path}"}


def test_role_matrix(app: FastAPI, login: Login) -> None:
    """Too small a role is refused before the request is even validated; a sufficient one never is."""
    everything = routes(app)
    assert everything >= (ADMIN | ANALYST | VIEWER_WRITES | TOKEN_ONLY | PUBLIC)
    clients = {role: login(role) for role in ("viewer", "analyst", "admin")}
    for method, path in sorted(everything - PUBLIC - TOKEN_ONLY - VIEWER_WRITES):
        minimum = "admin" if (method, path) in ADMIN else "analyst" if (method, path) in ANALYST else "viewer"
        if minimum == "viewer":
            assert method == "GET", f"{method} {path} changes something and is open to viewers"
        for rank, role in enumerate(("viewer", "analyst", "admin")):
            answer = clients[role].request(method, url(path))
            allowed = rank >= ("viewer", "analyst", "admin").index(minimum)
            assert (answer.status_code == 403) != allowed, (role, method, path, answer.status_code)
            assert answer.status_code < 500, (role, method, path, answer.text)


def test_session_cookies_do_not_open_token_routes(admin: TestClient) -> None:
    for method, path in sorted(TOKEN_ONLY):
        refused(admin.request(method, url(path)), 401, "unauthenticated")


def test_every_write_needs_the_csrf_token(app: FastAPI, admin: TestClient) -> None:
    token = admin.headers.pop("X-CSRF-Token")
    writes = [r for r in routes(app) - PUBLIC - TOKEN_ONLY if r[0] != "GET"]
    assert len(writes) > 25
    for method, path in writes:
        refused(admin.request(method, url(path)), 403, "csrf_failed")
        refused(admin.request(method, url(path), headers={"X-CSRF-Token": token[:-1] + "!"}), 403, "csrf_failed")


def test_login_cookie_and_answer(anonymous: TestClient, db: Any) -> None:
    answer = anonymous.post("/api/v1/auth/login", json={"username": "Admin1", "password": PASSWORD})
    body = ok(answer)
    assert body["user"]["role"] == "admin"
    assert "hash" not in answer.text
    cookie = answer.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    token = answer.cookies["ptp_session"]
    stored = db.scalars(select(UserSession)).one()
    assert stored.id == hash_token(token) != token


def test_cookie_is_secure_and_host_bound_outside_dev(database_url: str, tmp_path: Any) -> None:
    from backend.app.main import create_app

    settings = make_settings(
        env="production",
        secret_key="k9$Lm2xQ7!vR4tZ8wB1nC5yH3jF6dGsP",
        database_url=database_url,
        frontend_dir=tmp_path,
    )
    with TestClient(create_app(settings), base_url="https://127.0.0.1") as client:
        answer = client.post("/api/v1/auth/login", json={"username": "admin1", "password": PASSWORD})
        cookies = answer.headers.get_list("set-cookie")
        assert {c.split("=")[0] for c in cookies} == {"__Host-ptp_session", "__Host-ptp_device"}
        assert all("; Secure" in c and "HttpOnly" in c and "SameSite=strict" in c for c in cookies)
        assert client.get("/api/v1/auth/me").status_code == 200


@pytest.mark.parametrize("secret", ["", "short", "a" * 64, "development-only-secret-do-not-use-elsewhere"])
def test_production_refuses_weak_secrets(secret: str) -> None:
    with pytest.raises(ValidationError, match="PTP_SECRET_KEY"):
        make_settings(env="production", secret_key=secret)


def test_login_rotates_the_session(anonymous: TestClient) -> None:
    credentials = {"username": "viewer1", "password": PASSWORD}
    first = anonymous.post("/api/v1/auth/login", json=credentials).cookies["ptp_session"]
    second = anonymous.post("/api/v1/auth/login", json=credentials).cookies["ptp_session"]
    assert first != second
    anonymous.cookies.clear()
    refused(anonymous.get("/api/v1/auth/me", headers={"Cookie": f"ptp_session={first}"}), 401, "unauthenticated")


def test_a_chosen_session_id_is_not_accepted(anonymous: TestClient) -> None:
    anonymous.cookies.set("ptp_session", "attacker-chosen-value")
    answer = anonymous.post("/api/v1/auth/login", json={"username": "viewer1", "password": PASSWORD})
    assert answer.cookies["ptp_session"] != "attacker-chosen-value"


def test_logout_ends_the_session_on_the_server(viewer: TestClient) -> None:
    token = viewer.cookies["ptp_session"]
    assert viewer.post("/api/v1/auth/logout").status_code == 204
    viewer.cookies.clear()
    refused(viewer.get("/api/v1/auth/me", headers={"Cookie": f"ptp_session={token}"}), 401, "unauthenticated")


@pytest.mark.parametrize(
    "change",
    [
        lambda s: setattr(s, "last_seen_at", now() - timedelta(minutes=61)),
        lambda s: setattr(s, "expires_at", now() - timedelta(seconds=1)),
    ],
    ids=["idle", "absolute"],
)
def test_sessions_expire(viewer: TestClient, db: Any, change: Any) -> None:
    session = db.scalars(select(UserSession)).one()
    change(session)
    db.commit()
    refused(viewer.get("/api/v1/auth/me"), 401, "unauthenticated")


def test_login_is_throttled_and_audited(anonymous: TestClient, db: Any) -> None:
    for _ in range(5):
        answer = anonymous.post("/api/v1/auth/login", json={"username": "admin1", "password": "wrong"})
        refused(answer, 401, "login_failed")
    answer = anonymous.post("/api/v1/auth/login", json={"username": "admin1", "password": PASSWORD})
    refused(answer, 429, "too_many_requests")
    assert int(answer.headers["retry-after"]) > 0
    # Somebody else at the same address can still sign in.
    ok(anonymous.post("/api/v1/auth/login", json={"username": "viewer1", "password": PASSWORD}))
    outcomes = db.scalars(select(AuditEntry.outcome).where(AuditEntry.actor == "admin1")).all()
    assert outcomes == ["failed"] * 5 + ["throttled"]
    assert "wrong" not in str([e.details for e in db.scalars(select(AuditEntry))])


def test_unknown_user_and_wrong_password_look_the_same(anonymous: TestClient) -> None:
    a = anonymous.post("/api/v1/auth/login", json={"username": "admin1", "password": "x"}).json()["error"]
    b = anonymous.post("/api/v1/auth/login", json={"username": "nobody", "password": "x"}).json()["error"]
    assert (a["code"], a["message"]) == (b["code"], b["message"])


def test_login_needs_a_json_content_type(anonymous: TestClient) -> None:
    """A form on another site can send text/plain without a preflight request, but not JSON."""
    body = f'{{"username": "admin1", "password": "{PASSWORD}"}}'
    answer = anonymous.post("/api/v1/auth/login", content=body, headers={"Content-Type": "text/plain"})
    refused(answer, 422, "invalid")


def test_role_change_and_deactivation_take_effect_at_once(admin: TestClient, login: Login, db: Any) -> None:
    analyst = login("analyst")
    user = db.scalars(select(User).where(User.username == "analyst1")).one()
    ok(admin.patch(f"/api/v1/users/{user.id}", json={"role": "viewer"}))
    refused(analyst.get("/api/v1/auth/me"), 401, "unauthenticated")
    ok(admin.patch(f"/api/v1/users/{user.id}", json={"active": False}))
    again = analyst.post("/api/v1/auth/login", json={"username": "analyst1", "password": PASSWORD})
    refused(again, 401, "login_failed")


def test_the_last_admin_cannot_be_removed(admin: TestClient, db: Any) -> None:
    user = db.scalars(select(User).where(User.username == "admin1")).one()
    refused(admin.patch(f"/api/v1/users/{user.id}", json={"role": "viewer"}), 409, "conflict")
    refused(admin.patch(f"/api/v1/users/{user.id}", json={"active": False}), 409, "conflict")


def test_password_change(login: Login) -> None:
    here, elsewhere = login("viewer"), login("viewer")
    path = "/api/v1/auth/password"
    refused(here.post(path, json={"current": "nope", "new": "Another-Long-Secret-7"}), 422, "invalid")
    refused(here.post(path, json={"current": PASSWORD, "new": "short"}), 422, "invalid")
    refused(here.post(path, json={"current": PASSWORD, "new": "viewer1-is-my-name"}), 422, "invalid")
    assert here.post(path, json={"current": PASSWORD, "new": "Another-Long-Secret-7"}).status_code == 204
    ok(here.get("/api/v1/auth/me"))
    refused(elsewhere.get("/api/v1/auth/me"), 401, "unauthenticated")


def test_password_change_is_throttled(viewer: TestClient) -> None:
    body = {"current": "nope", "new": "Another-Long-Secret-7"}
    for _ in range(5):
        refused(viewer.post("/api/v1/auth/password", json=body), 422, "invalid")
    refused(viewer.post("/api/v1/auth/password", json=body | {"current": PASSWORD}), 429, "too_many_requests")


def test_rejected_input_is_not_echoed(admin: TestClient) -> None:
    body = {"username": "x y", "password": "My-Secret-Value-1", "role": "root"}
    answer = admin.post("/api/v1/users", json=body)
    refused(answer, 422, "invalid")
    assert "My-Secret-Value-1" not in answer.text


def test_audit_log_is_append_only_in_the_database(admin: TestClient, db: Any) -> None:
    for statement in ("UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log"):
        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(text(statement))
        db.rollback()
    page = ok(admin.get("/api/v1/audit", params={"action": "auth."}))
    assert page["total"] >= 1
    assert {i["action"] for i in page["items"]} == {"auth.login"}


def test_security_headers(anonymous: TestClient) -> None:
    for path in ("/api/v1/health", "/api/v1/auth/me", "/", "/api/v1/none"):
        headers = anonymous.get(path).headers
        policy = headers["content-security-policy"]
        assert "script-src 'self'" in policy
        assert "unsafe" not in policy
        assert headers["x-content-type-options"] == "nosniff"
        assert "frame-ancestors 'none'" in policy


def test_unknown_host_header_is_refused(app: FastAPI, anonymous: TestClient) -> None:
    refused(anonymous.get("/api/v1/health", headers={"Host": "evil.example"}), 400, "bad_host")


def test_request_size_limits(admin: TestClient, app: FastAPI) -> None:
    refused(admin.post("/api/v1/rules", json={"source": "x" * 1_100_000}), 413, "too_large")

    def chunks() -> Any:  # no Content-Length
        for _ in range(12):
            yield b"x" * 100_000

    refused(admin.post("/api/v1/rules", content=chunks()), 413, "too_large")
    answer = admin.post("/api/v1/telemetry/upload", json={"content": "x" * 1_100_000})
    refused(answer, 422, "telemetry_invalid")  # large bodies are fine here; this one is just not telemetry
    app.state.settings.max_upload_mb = 20
    refused(admin.post("/api/v1/telemetry/upload", content=b"x" * (20 * 1024 * 1024 + 1)), 413, "too_large")


def test_deeply_nested_json_is_an_ordinary_error(admin: TestClient) -> None:
    body = "[" * 200_000 + "]" * 200_000
    answer = admin.post("/api/v1/rules", content=body, headers={"Content-Type": "application/json"})
    assert answer.status_code in (400, 422)
    assert "error" in answer.json()


def test_unexpected_errors_reveal_nothing(app: FastAPI, admin: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_: Any) -> None:
        raise RuntimeError("internal detail /etc/secret")

    monkeypatch.setattr("backend.app.services.telemetry.sources", explode)
    answer = admin.get("/api/v1/telemetry/sources")
    refused(answer, 500, "internal")
    assert "secret" not in answer.text


def test_frontend_never_leaves_its_directory(database_url: str, tmp_path: Any) -> None:
    from backend.app.main import create_app

    (tmp_path / "secret.txt").write_text("outside")
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html>app")
    (dist / "assets" / "a.js").write_text("1")
    with TestClient(create_app(make_settings(database_url=database_url, frontend_dir=dist)), base_url=BASE) as client:
        assert client.get("/runs/abc").text == "<!doctype html>app"
        assert client.get("/assets/a.js").status_code == 200
        for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/assets/..%2f..%2fsecret.txt", "/assets/missing.js"):
            answer = client.get(path)
            assert "outside" not in answer.text
            assert answer.status_code == 404
