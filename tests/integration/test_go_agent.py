"""The real agent binary against the real server. Only the harmless echo test is ever executed."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from tests.conftest import BASE, PASSWORD

AGENT = Path(__file__).parents[2] / "integrations" / "agent"
TEST = "linux-echo-marker"
HOST = platform.node()
PORT = int(os.environ.get("PTP_TEST_PORT") or 8101)

pytestmark = [
    pytest.mark.skipif(shutil.which("go") is None, reason="Go is not installed"),
    pytest.mark.skipif(platform.system() != "Linux", reason="the echo test is defined for Linux"),
]

SIMULATION = f"""
id: lab-echo-marker
name: Echo the run marker
description: Prints a line. It proves the path from order to verdict without touching anything.
technique: T1059.004
platform: linux
expected_telemetry:
  - id: echo-start
    description: Process creation of echo with the marker
    category: process_creation
    match:
      program: {{'Image|endswith': /echo}}
expected_detections:
  - id: echo-alert
    description: An alert for the echo
    techniques: [T1059.004]
lab_agent: {{test_id: {TEST}, sha256: {hashlib.sha256((AGENT / "tests" / f"{TEST}.json").read_bytes()).hexdigest()}}}
"""


@pytest.fixture(scope="module")
def binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("agent") / "ptp-agent"
    subprocess.run(["go", "build", "-o", str(path), "."], cwd=AGENT, check=True, timeout=300)
    return path


@pytest.fixture
def url(app: FastAPI) -> Iterator[str]:
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT, log_config=None))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert thread.is_alive(), f"the server did not start; is port {PORT} in use?"
        assert time.monotonic() < deadline
        time.sleep(0.02)
    yield BASE + f":{PORT}"
    server.should_exit = True
    thread.join(10)


class Lab:
    """An admin's HTTP session plus the files of one agent."""

    def __init__(self, url: str, directory: Path, binary: Path):
        self.http = httpx.Client(base_url=url + "/api/v1", timeout=20)
        login = self.http.post("/auth/login", json={"username": "admin1", "password": PASSWORD})
        self.http.headers["X-CSRF-Token"] = login.raise_for_status().json()["csrf_token"]
        self.post("/simulations", source=SIMULATION)
        self.target = self.post("/targets", hostname=HOST, platform="linux", lab_confirmed=True)["id"]
        agent = self.post("/agents", name="real", target_id=self.target)
        self.agent, self.dir, self.binary, self.sensor = agent["id"], directory, binary, ""
        shutil.copytree(AGENT / "tests", directory / "tests")
        self.write("token", agent["token"])
        digests = subprocess.run(
            [binary, "-digests", directory / "tests"], capture_output=True, text=True, check=True, timeout=20
        )
        listed = [t for t in json.loads(digests.stdout)["tests"] if t["id"] == TEST]
        self.write("allowlist.json", json.dumps({"tests": listed}))
        self.config = {
            "server_url": url,
            "agent_id": self.agent,
            "token_file": "token",
            "server_public_key": agent["server_public_key"],
            "tests_dir": "tests",
            "allowlist_file": "allowlist.json",
            "state_file": "state.json",
            "scope": {"hostnames": [HOST]},
        }

    def write(self, name: str, text: str) -> None:
        path = self.dir / name
        path.write_text(text)
        path.chmod(0o600)

    def post(self, path: str, **body: Any) -> dict[str, Any]:
        answer = self.http.post(path, json=body)
        assert answer.is_success, answer.text
        return answer.json() if answer.content else {}  # type: ignore[no-any-return]

    def install(self, test_id: str, command: list[str]) -> str:
        """Add another harmless test to this host and a simulation that uses it."""
        definition = json.loads((AGENT / "tests" / f"{TEST}.json").read_text()) | {"id": test_id, "command": command}
        path = self.dir / "tests" / f"{test_id}.json"
        path.write_text(json.dumps(definition))
        path.chmod(0o600)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        allowed = json.loads((self.dir / "allowlist.json").read_text())
        allowed["tests"].append({"id": test_id, "sha256": digest})
        self.write("allowlist.json", json.dumps(allowed))
        source = SIMULATION.replace("lab-echo-marker", test_id).replace("/echo", "/" + command[0].rsplit("/", 1)[-1])
        head = source.split("lab_agent:")[0]
        self.post("/simulations", source=f"{head}lab_agent: {{test_id: {test_id}, sha256: {digest}}}\n")
        return test_id

    def ingest(self, content: str, **params: str) -> dict[str, Any]:
        if not self.sensor:
            self.sensor = self.post("/ingest-tokens", name="sensor")["token"]
        pushed = httpx.post(
            f"{self.http.base_url}telemetry/ingest",
            content=content,
            params=params,
            headers={"Authorization": f"Bearer {self.sensor}"},
            timeout=20,
        )
        assert pushed.status_code == 200, pushed.text
        return pushed.json()  # type: ignore[no-any-return]

    def authorize(self) -> str:
        moment = datetime.now(UTC)
        body = {
            "statement": "Echo test on the build machine",
            "target_ids": [self.target],
            "techniques": ["T1059.004"],
            "not_before": (moment - timedelta(minutes=1)).isoformat(),
            "expires_at": (moment + timedelta(minutes=30)).isoformat(),
        }
        return str(self.post("/authorizations", **body)["id"])

    def order(self, mode: str, authorization: str | None = None, simulation: str = "lab-echo-marker") -> str:
        return str(
            self.post(
                "/runs/agent",
                simulation_id=simulation,
                agent_id=self.agent,
                mode=mode,
                authorization_id=authorization,
            )["id"]
        )

    def poll(self, **config: Any) -> subprocess.CompletedProcess[str]:
        self.write("agent.json", json.dumps(self.config | config))
        return subprocess.run(
            [self.binary, "-config", self.dir / "agent.json", "-once"], capture_output=True, text=True, timeout=30
        )

    def run(self, run_id: str) -> dict[str, Any]:
        """The run, once the background job that judges it is over."""
        deadline = time.monotonic() + 30
        while True:
            run: dict[str, Any] = self.http.get(f"/runs/{run_id}").raise_for_status().json()
            if not run["job"] or run["job"]["state"] in ("done", "failed"):
                return run
            assert time.monotonic() < deadline, "the run was not judged in time"
            time.sleep(0.05)


@pytest.fixture
def lab(url: str, tmp_path: Path, binary: Path) -> Iterator[Lab]:
    directory = tmp_path / "agent"
    directory.mkdir()
    lab = Lab(url, directory, binary)
    yield lab
    lab.http.close()


def test_dry_run_and_local_switch(lab: Lab) -> None:
    dry = lab.order("dry_run")
    assert lab.poll(execute=True).returncode == 0
    run = lab.run(dry)
    assert (run["status"], run["verdict"]) == ("dry_run", "NOT_EXECUTED")
    assert f"Would run: /usr/bin/echo purple-team {run['marker']}" in run["status_reason"]

    # The server asks for an execution, but the owner of the host has not switched it on.
    asked = lab.order("execute", lab.authorize())
    assert lab.poll().returncode == 0
    run = lab.run(asked)
    assert (run["status"], run["verdict"]) == ("dry_run", "NOT_EXECUTED")


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"scope": {"hostnames": ["some-other-host"]}}, "out_of_scope"),
        ({"allowlist_file": "empty.json"}, "not_allowed"),
    ],
)
def test_the_agent_refuses_what_its_owner_did_not_allow(lab: Lab, change: dict[str, Any], reason: str) -> None:
    lab.write("empty.json", '{"tests": []}')
    order = lab.order("execute", lab.authorize())
    assert lab.poll(execute=True, **change).returncode == 0
    run = lab.run(order)
    assert (run["status"], run["verdict"]) == ("refused", "NOT_EXECUTED")
    assert reason in run["status_reason"]


def test_a_changed_test_file_is_refused(lab: Lab) -> None:
    path = lab.dir / "tests" / f"{TEST}.json"
    path.write_text(path.read_text().replace("purple-team", "something-else"))
    path.chmod(0o600)
    order = lab.order("execute", lab.authorize())
    lab.poll(execute=True)
    assert "digest_mismatch" in lab.run(order)["status_reason"]


def test_another_servers_key_is_refused(lab: Lab) -> None:
    order = lab.order("dry_run")
    result = lab.poll(server_public_key="A" * 43 + "=")
    assert result.returncode == 1
    assert "bad_signature" in result.stderr
    assert lab.run(order)["status"] == "sent", "an unverified job is neither run nor answered"


@pytest.mark.skipif(os.geteuid() == 0, reason="the agent refuses to run as root")
def test_an_authorised_echo_runs_and_is_judged_by_its_telemetry(lab: Lab) -> None:
    order = lab.order("execute", lab.authorize())
    assert lab.poll(execute=True).returncode == 0
    run = lab.run(order)
    assert run["status"] == "completed"
    assert run["agent_pid"] > 0
    assert run["verdict"] == "TELEMETRY_MISSING", "no sensor has delivered anything yet"

    lab.ingest(process_record(run, "/usr/bin/echo", f"/usr/bin/echo purple-team {run['marker']}"))
    run = lab.run(order)
    assert run["verdict"] == "MISSED_NO_RULE"
    assert run["events"][0]["method"] == "marker"
    assert run["verdicts"][0]["flags"] == ["PROVISIONAL"], "an alert could still arrive"


def process_record(run: dict[str, Any], image: str, command: str) -> str:
    """A test fixture in the format of Sysmon for Linux. It stands in for a sensor and proves nothing about one."""
    when = (datetime.fromisoformat(run["started_at"])).isoformat(timespec="milliseconds")
    event = {
        "@timestamp": when,
        "winlog": {
            "channel": "Linux-Sysmon/Operational",
            "provider_name": "Linux-Sysmon",
            "event_id": 1,
            "record_id": 77,
            "computer_name": HOST,
            "event_data": {
                "ProcessId": str(run["agent_pid"]),
                "Image": image,
                "CommandLine": command,
                "User": "tester",
            },
        },
    }
    return json.dumps(event)


not_root = pytest.mark.skipif(os.geteuid() == 0, reason="the agent refuses to run as root")


@not_root
def test_a_program_that_ran_and_failed_is_not_called_not_executed(lab: Lab) -> None:
    """Finding P2 of the audit: exit code 1 was reported as "the simulation did not run"."""
    test = lab.install("linux-false-marker", ["/usr/bin/false", "{marker}"])
    order = lab.order("execute", lab.authorize(), test)
    assert lab.poll(execute=True).returncode == 0
    run = lab.run(order)
    assert (run["status"], run["execution"], run["verdict"]) == ("failed", "EXECUTION_FAILED", "EXECUTION_FAILED")
    assert "exit status 1" in run["verdicts"][0]["summary"]
    assert "No security control" in " ".join(run["verdicts"][0]["notes"])

    # Its telemetry arrives: the behaviour took place, so it is judged like any other.
    lab.ingest(process_record(run, "/usr/bin/false", f"/usr/bin/false {run['marker']}"))
    run = lab.run(order)
    assert (run["execution"], run["verdict"]) == ("EXECUTION_FAILED", "MISSED_NO_RULE")
    assert "EXECUTION_FAILED" in run["verdicts"][0]["flags"]


@not_root
def test_a_program_that_does_not_exist_was_not_executed(lab: Lab) -> None:
    test = lab.install("linux-no-program", ["/usr/bin/ptp-no-such-program", "{marker}"])
    order = lab.order("execute", lab.authorize(), test)
    assert lab.poll(execute=True).returncode == 0
    run = lab.run(order)
    assert (run["status"], run["execution"], run["verdict"]) == ("failed", "NOT_EXECUTED", "NOT_EXECUTED")
    assert "could not be started" in run["status_reason"]
    assert run["agent_pid"] is None


@not_root
def test_only_a_control_that_names_the_process_makes_it_prevented(lab: Lab) -> None:
    test = lab.install("linux-false-marker", ["/usr/bin/false", "{marker}"])
    order = lab.order("execute", lab.authorize(), test)
    assert lab.poll(execute=True).returncode == 0
    run = lab.run(order)
    stamp = datetime.fromisoformat(run["started_at"]).timestamp()

    def denial(pid: int, serial: int) -> str:
        """The format of an AppArmor denial in the audit log; a test fixture, not a real denial."""
        return (
            f'type=AVC msg=audit({stamp:.3f}:{serial}): apparmor="DENIED" operation="exec" profile="lab" '
            f'name="/usr/bin/false" pid={pid} comm="ptp-agent"'
        )

    lab.ingest(denial(run["agent_pid"] + 100_000, 1), parser="auditd", host=HOST)
    other = lab.run(order)
    assert other["verdict"] == "EXECUTION_FAILED", "the denial of another process proves nothing"
    assert other["findings"]["blocks"][0]["confirmed"] is False

    lab.ingest(denial(run["agent_pid"], 2), parser="auditd", host=HOST)
    mine = lab.run(order)
    assert (mine["status"], mine["execution"], mine["verdict"]) == ("failed", "PREVENTED", "PREVENTED")
    assert "AppArmor blocked the test" in mine["verdicts"][0]["summary"]
