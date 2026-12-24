"""Login limits: atomic, per account and source, and not usable against the owner of an account."""

from __future__ import annotations

import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from backend.app import security
from backend.app.models import LoginThrottle, now
from backend.app.services import auth
from backend.app.services.audit import SYSTEM
from tests.conftest import BASE, PASSWORD

DEVICE = "ptp_device"


def browser(app: FastAPI, address: str) -> TestClient:
    return TestClient(app, base_url=BASE, client=(address, 50000), raise_server_exceptions=False)


def login(client: TestClient, name: str, password: str) -> Any:
    return client.post("/api/v1/auth/login", json={"username": name, "password": password})


def sessions(app: FastAPI) -> Any:
    return app.state.db.sessions()


def expire_waits(app: FastAPI) -> None:
    with sessions(app) as db:
        db.execute(update(LoginThrottle).values(blocked_until=now() - timedelta(seconds=1)))
        db.commit()


def waits(app: FastAPI) -> dict[str, int]:
    with sessions(app) as db:
        return {row.key: row.failures for row in db.scalars(select(LoginThrottle))}


def test_parallel_attempts_cannot_pass_the_limit(app: FastAPI) -> None:
    """S2: 17 to 19 of 40 parallel guesses were checked before, although the limit is 5."""
    ready = threading.Barrier(40)

    def guess(_: int) -> int:
        client = browser(app, "198.51.100.7")
        ready.wait()
        return login(client, "admin1", "wrong password").status_code

    with ThreadPoolExecutor(40) as pool:
        codes = Counter(pool.map(guess, range(40)))
    assert codes == {401: 5, 429: 35}


def test_a_stranger_cannot_lock_the_owner_out(app: FastAPI) -> None:
    """S1: five failures from anywhere used to block the right password from everywhere."""
    stranger, owner = browser(app, "203.0.113.9"), browser(app, "198.51.100.7")
    codes = [login(stranger, "admin1", "wrong password").status_code for _ in range(8)]
    assert codes == [401] * 5 + [429] * 3
    assert login(owner, "admin1", PASSWORD).status_code == 200


def test_a_known_browser_gets_in_during_a_distributed_attack(app: FastAPI) -> None:
    owner = browser(app, "198.51.100.7")
    assert login(owner, "admin1", PASSWORD).status_code == 200
    for n in range(50):
        login(browser(app, f"203.0.113.{n}"), "admin1", "wrong password")
    # The account as a whole now waits, but at most a minute, and not for the browser its owner uses.
    refusal = login(browser(app, "192.0.2.1"), "admin1", PASSWORD)
    assert refusal.status_code == 429
    assert 0 < int(refusal.headers["retry-after"]) <= 60
    assert login(owner, "admin1", PASSWORD).status_code == 200


def test_a_device_cookie_is_no_way_around_the_limit(app: FastAPI) -> None:
    owner = browser(app, "198.51.100.7")
    login(owner, "admin1", PASSWORD)
    codes = [login(owner, "admin1", "wrong password").status_code for _ in range(7)]
    assert codes == [401] * 5 + [429] * 2
    forged = browser(app, "203.0.113.9")
    good = owner.cookies[DEVICE]
    issued, nonce, mac = good.split(".")
    codes = []
    for cookie in ("x", "..", f"{issued}.{nonce}.", f"{int(issued) + 1}.{nonce}.{mac}", f"{issued}.other.{mac}", ""):
        forged.cookies.clear()
        forged.cookies.set(DEVICE, cookie)
        codes.append(login(forged, "admin1", "wrong password").status_code)
    assert codes == [401] * 5 + [429]  # all counted together as unknown browsers
    other = browser(app, "203.0.113.10")
    other.cookies.set(DEVICE, good)
    login(other, "viewer1", "wrong password")  # a genuine cookie of somebody else
    assert waits(app)["pair:203.0.113.10|viewer1"] == 1


def test_waits_grow_and_end(app: FastAPI) -> None:
    client = browser(app, "203.0.113.9")
    for _ in range(4):
        assert login(client, "admin1", "wrong password").status_code == 401
    seen = []
    for _ in range(7):
        assert login(client, "admin1", "wrong password").status_code == 401
        refusal = login(client, "admin1", PASSWORD)
        assert refusal.status_code == 429
        seen.append(int(refusal.headers["retry-after"]))
        expire_waits(app)
    assert [round(s / 30) for s in seen] == [1, 2, 4, 8, 16, 30, 30]  # never longer than the window
    assert login(client, "admin1", PASSWORD).status_code == 200
    assert "pair:203.0.113.9|admin1" not in waits(app)


def test_refused_attempts_do_not_prolong_the_wait(app: FastAPI) -> None:
    client = browser(app, "203.0.113.9")
    for _ in range(5):
        login(client, "admin1", "wrong password")
    before = waits(app)
    for _ in range(5):
        assert login(client, "admin1", "wrong password").status_code == 429
    assert waits(app) == before


def test_existing_and_unknown_names_are_treated_alike(app: FastAPI) -> None:
    def answers(name: str, address: str) -> list[tuple[int, str]]:
        client = browser(app, address)
        replies = [login(client, name, "wrong password") for _ in range(6)]
        assert not any(DEVICE in r.headers.get("set-cookie", "") for r in replies)
        return [(r.status_code, r.json()["error"]["message"].split(" in ")[0]) for r in replies]

    assert answers("admin1", "203.0.113.9") == answers("nobody-here", "203.0.113.10")


def test_one_source_cannot_spray_many_names_even_with_ipv6(app: FastAPI) -> None:
    codes = [
        login(browser(app, f"2001:db8:1:2::{n:x}"), f"guess{n}", "wrong password").status_code for n in range(20 + 1)
    ]
    assert codes == [401] * 20 + [429]
    assert login(browser(app, "2001:db8:1:3::1"), "viewer1", PASSWORD).status_code == 200


def test_successful_logins_do_not_use_up_shared_limits(app: FastAPI) -> None:
    for _ in range(20 + 5):
        assert login(browser(app, "198.51.100.7"), "viewer1", PASSWORD).status_code == 200
    assert set(waits(app).values()) == {0}


def test_a_new_password_ends_old_device_cookies() -> None:
    cookie = security.new_device("secret", 1, "hash-a")
    assert security.known_device("secret", cookie, 1, "hash-a")
    assert not security.known_device("secret", cookie, 1, "hash-b")
    assert not security.known_device("secret", cookie, 2, "hash-a")
    assert not security.known_device("other", cookie, 1, "hash-a")
    assert not security.known_device("secret", "٣.a.b", 1, "hash-a")
    assert not security.known_device("secret", None, 1, "hash-a")


def test_the_operator_can_unlock(app: FastAPI) -> None:
    client = browser(app, "203.0.113.9")
    for name in ("admin1", "viewer1"):
        for _ in range(5):
            login(client, name, "wrong password")
    with sessions(app) as db:
        assert auth.unlock(db, SYSTEM, "Admin1") == 2
        db.commit()
    assert login(client, "admin1", PASSWORD).status_code == 200
    assert login(client, "viewer1", PASSWORD).status_code == 429
