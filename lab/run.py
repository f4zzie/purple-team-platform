"""Runs the whole path once with real parts: order, agent, auditd, Wazuh, correlation, verdict, coverage.

    uv run python lab/run.py up          build and start everything
    uv run python lab/run.py run         run the five tests and print what the platform concludes
    uv run python lab/run.py indexer     add the Wazuh indexer to the running lab
    uv run python lab/run.py down        remove the lab's containers, volumes and files

With the indexer, `run` uses the platform's own Wazuh lookup; without it, it uploads the files that the manager wrote. Nothing is generated or changed on the way.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
STATE = LAB / "state"
HOST = "ptp-lab-host"
# What a platform that judges correctly has to say. The lab does not enforce it, it only compares.
# (execution, conclusion). A program that fails but leaves all traces is judged like any other; see ARCHITECTURE.md.
CASES = {
    "lab-detected": ("EXECUTED", "DETECTED"),
    "lab-no-rule": ("EXECUTED", "NOT_DETECTED"),
    "lab-blind": ("EXECUTED", "INSUFFICIENT_EVIDENCE"),
    "lab-prevented": ("PREVENTED", "PREVENTED"),
    "lab-failed": ("EXECUTION_FAILED", "NOT_DETECTED"),
}
NEEDED_MB = {False: 2000, True: 3200}


def compose_command(*args: str) -> list[str]:
    return ["docker", "compose", "--env-file", str(STATE / ".env"), "-f", str(LAB / "compose.yml"), *args]


def compose(*args: str, text: str | None = None, capture: bool = False) -> str:
    command = compose_command(*args)
    # Every part is fixed or made by this script.
    done = subprocess.run(command, input=text, text=True, check=True, stdout=subprocess.PIPE if capture else None)  # noqa: S603
    return done.stdout or ""


def wait(what: str, check: Any, seconds: int) -> Any:
    print(f"waiting for {what} ...", flush=True)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if found := check():
            return found
        time.sleep(3)
    sys.exit(f"{what}: nothing after {seconds} s. Look at: docker logs {HOST}, docker logs ptp-lab-manager")


class Platform:
    """The administrator's session. Everything goes through the public API, as in the browser."""

    def __init__(self) -> None:
        env = dict(line.split("=", 1) for line in (STATE / ".env").read_text().splitlines())
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{env['PTP_LAB_PORT']}/api/v1", timeout=60)
        self.password = env["PTP_LAB_ADMIN_PASSWORD"]

    def ready(self) -> bool:
        try:
            return self.http.get("/health").is_success
        except httpx.TransportError:
            return False

    def sign_in(self) -> Platform:
        answer = self.call("POST", "/auth/login", username="lab", password=self.password)
        self.http.headers["X-CSRF-Token"] = answer["csrf_token"]
        return self

    def call(self, method: str, path: str, **body: Any) -> Any:
        answer = self.http.request(method, path, json=body or None)
        if not answer.is_success:
            sys.exit(f"{method} {path}: {answer.status_code} {answer.text}")
        return answer.json() if answer.content else None

    def job(self, job: dict[str, Any] | None) -> dict[str, Any] | None:
        while job and job["state"] in ("queued", "running"):
            time.sleep(0.5)
            job = self.call("GET", f"/jobs/{job['id']}")
        return job


def make_state(port: int) -> None:
    STATE.mkdir(mode=0o700, exist_ok=True)
    if not (STATE / ".env").exists():
        values = {
            "PTP_LAB_SECRET": secrets.token_urlsafe(48),
            "PTP_LAB_ADMIN_PASSWORD": secrets.token_urlsafe(18),
            "PTP_LAB_INDEXER_PASSWORD": "Aa1." + secrets.token_urlsafe(18),
            "PTP_LAB_PORT": str(port),
            "PTP_LAB_KVM_GID": str(os.stat("/dev/kvm").st_gid),
        }
        (STATE / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
        (STATE / ".env").chmod(0o600)
    certs = STATE / "certs"
    if not (certs / "node.pem").exists():
        certs.mkdir(exist_ok=True)
        names = (
            "subjectAltName=DNS:indexer.ptp-lab.test,DNS:manager.ptp-lab.test\nextendedKeyUsage=serverAuth,clientAuth"
        )
        (certs / "ext").write_text(names)
        for args in (
            "req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=ptp-lab-ca -keyout ca.key -out ca.pem",
            "req -newkey rsa:2048 -nodes -subj /O=ptp-lab/CN=node -keyout node.key -out node.csr",
            "x509 -req -in node.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out node.pem",
        ):
            command = ["openssl", *args.split()]
            subprocess.run(command, cwd=certs, check=True, capture_output=True)  # noqa: S603
        (certs / "ca.key").unlink()  # nothing else is to be signed
        (certs / "node.key").chmod(0o644)  # read by the containers' own users; it is worth nothing outside the lab


def up(port: int, indexer: bool) -> None:
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        sys.exit("The lab host needs KVM: /dev/kvm is missing or not accessible.")
    memory = dict(line.split(":") for line in Path("/proc/meminfo").read_text().splitlines())
    free = sum(int(memory[k].split()[0]) for k in ("MemAvailable", "SwapFree"))
    if free // 1024 < NEEDED_MB[indexer]:
        sys.exit(
            f"Only {free // 1024} MB of memory and swap are available; the lab needs about {NEEDED_MB[indexer]} MB."
        )
    make_state(port)
    compose("up", "-d", "--build", "server", "manager")
    platform = Platform()
    wait("the platform", platform.ready, 180)
    compose("exec", "-T", "server", "ptp", "create-admin", "lab", text=platform.password + "\n")
    platform.sign_in()
    register(platform)
    compose("--profile", "host", "up", "-d", "--build", "host")
    wait("the lab agent", lambda: platform.call("GET", "/agents")[0]["last_seen_at"], 600)
    connected()
    print("the lab is ready")


def connected() -> None:
    def active() -> bool:
        command = compose_command("exec", "-T", "manager", "/var/ossec/bin/agent_control", "-l")
        done = subprocess.run(command, text=True, capture_output=True)  # noqa: S603 - fails while the manager starts
        return "Active" in done.stdout.partition(HOST)[2]

    wait("the Wazuh agent", active, 300)


def indexer() -> None:
    """Certificates and password of this lab instead of the image's demo ones; then alerts and archives are shipped."""
    image = next(x.split("image: ")[1] for x in (LAB / "compose.yml").read_text().splitlines() if "wazuh-indexer:" in x)
    env = dict(line.split("=", 1) for line in (STATE / ".env").read_text().splitlines())
    tool = "OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk bash plugins/opensearch-security/tools/hash.sh -env PW"
    command = ["docker", "run", "--rm", "--network", "none", "-e", "PW", "--entrypoint", "bash", image, "-c", tool]
    made = subprocess.run(  # noqa: S603
        command, check=True, text=True, stdout=subprocess.PIPE, env=os.environ | {"PW": env["PTP_LAB_INDEXER_PASSWORD"]}
    )
    digest = next(x for x in made.stdout.splitlines() if x.startswith("$2"))
    users = {
        "_meta": {"type": "internalusers", "config_version": 2},
        "admin": {"hash": digest, "reserved": True, "backend_roles": ["admin"]},
    }
    (STATE / "internal_users.yml").write_text(json.dumps(users))  # JSON is YAML
    certs = "/usr/share/wazuh-indexer/config/certs"
    config: dict[str, Any] = {
        "network.host": "0.0.0.0",  # noqa: S104  # nosec B104 - inside the closed network of the lab
        "node.name": "lab",
        "cluster.name": "ptp-lab",
        "path.data": "/var/lib/wazuh-indexer",
        "path.logs": "/var/log/wazuh-indexer",
        "discovery.type": "single-node",
        "compatibility.override_main_response_version": True,
        "plugins.security.allow_default_init_securityindex": True,
        "plugins.security.nodes_dn": ["CN=node,O=ptp-lab"],
        "plugins.security.ssl.http.enabled": True,
    }
    for layer in ("http", "transport"):
        config |= {
            f"plugins.security.ssl.{layer}.pemcert_filepath": f"{certs}/node.pem",
            f"plugins.security.ssl.{layer}.pemkey_filepath": f"{certs}/node.key",
            f"plugins.security.ssl.{layer}.pemtrustedcas_filepath": f"{certs}/root-ca.pem",
        }
    (STATE / "opensearch.yml").write_text(json.dumps(config, indent=2))
    compose("--profile", "indexer", "up", "-d", "indexer")
    platform = Platform().sign_in()
    wait("the Wazuh indexer", lambda: platform.call("GET", "/wazuh/status").get("reachable"), 300)
    # The image ships alerts only. Without archives a missing event looks like a missing alert.
    change = "sed -i '/archives:/{n;s/false/true/}' /etc/filebeat/filebeat.yml"
    compose("exec", "-T", "manager", "sh", "-c", change)
    before = len(logs("archives"))
    compose("restart", "manager")
    # "Active" is out of date after a restart. The agent keeps its records and sends them when it is back.
    wait("records of the lab host", lambda: len(logs("archives")) > before, 300)
    print("the indexer is ready")


def register(platform: Platform) -> None:
    """Host, agent and simulations, and the files that the owner of the lab host puts there."""
    target = platform.call("POST", "/targets", hostname=HOST, platform="linux", lab_confirmed=True)
    agent = platform.call("POST", "/agents", name="lab", target_id=target["id"])
    files = STATE / "agent"
    shutil.rmtree(files, ignore_errors=True)
    (files / "tests").mkdir(parents=True)
    allowed = []
    for path in [*(ROOT / "integrations/agent/tests").glob("linux-*.json"), *(LAB / "tests").glob("*.json")]:
        shutil.copy(path, files / "tests")
        allowed.append({"id": path.stem, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    (files / "allowlist.json").write_text(json.dumps({"tests": allowed}, indent=2))
    (files / "token").write_text(agent["token"])
    config = {
        "server_url": "http://server.ptp-lab.test:8101",
        "allow_insecure_http": True,  # the network of the lab has no other members and no way out
        "agent_id": agent["id"],
        "token_file": "token",
        "server_public_key": agent["server_public_key"],
        "tests_dir": "tests",
        "allowlist_file": "allowlist.json",
        "state_file": "/var/lib/ptp-agent/state.json",
        "scope": {"hostnames": [HOST]},
        "execute": True,
        "poll_seconds": 5,
    }
    (files / "agent.json").write_text(json.dumps(config, indent=2))
    for name in CASES:
        platform.call("POST", "/simulations", source=(LAB / "simulations" / f"{name}.yml").read_text())


def logs(name: str) -> str:
    return compose("exec", "-T", "manager", "cat", f"/var/ossec/logs/{name}/{name}.json", capture=True)


def run(settle: int, approval: str) -> bool:
    if not approval:
        sys.exit("An independent administrator must issue a permit first; supply --approval ID")
    platform = Platform().sign_in()
    [agent] = platform.call("GET", "/agents")
    now = datetime.now(UTC)
    permits = platform.call("GET", "/authorizations")
    permit = next((p for p in permits if p["id"] == approval and p["issued_by"] != "lab"), None)
    if not permit:
        sys.exit("Independent approval not found")
    wazuh = platform.call("GET", "/wazuh/status").get("reachable")
    ids: dict[str, str] = {}
    for name in CASES:
        body = {"simulation_id": name, "agent_id": agent["id"], "mode": "execute", "authorization_id": permit["id"]}
        ids[name] = started = platform.call("POST", "/runs/agent", **body)["id"]
        wait(name, lambda run_id=started: platform.call("GET", f"/runs/{run_id}")["ended_at"], 120)
    print(f"giving the sensor and Wazuh {settle} s ...", flush=True)
    time.sleep(settle)
    if wazuh:
        for run_id in ids.values():
            platform.job(platform.call("POST", f"/runs/{run_id}/wazuh")["job"])
    else:
        for name in ("archives", "alerts"):
            batch = platform.call("POST", "/telemetry/upload", content=logs(name), parser="wazuh", label=f"lab {name}")
            print(f"{name}.json: {batch['records']} records, {batch['events']} events, {batch['alerts']} alerts")
            platform.job(batch["job"])
    out = {"at": now.isoformat(), "source": "Wazuh indexer" if wazuh else "files of the manager", "runs": {}}
    good = True
    for name, expected in CASES.items():
        row = platform.call("GET", f"/runs/{ids[name]}")
        platform.job(row["job"])
        row = platform.call("GET", f"/runs/{ids[name]}")
        out["runs"][name] = row
        found = (row["execution"], row["verdicts"][0]["conclusion"])
        good &= found == expected
        print(f"{name:15} {found[0]:17} {found[1]:22} {'as expected' if found == expected else f'expected {expected}'}")
        print(f"{'':15} {row['verdicts'][0]['summary']}")
    out["coverage"] = platform.call("GET", "/attack/matrix?origin=lab")
    path = STATE / f"result-{now:%Y%m%d-%H%M%S}.json"
    path.write_text(json.dumps(out, indent=2))
    print(f"written to {path}")
    return good


def down() -> None:
    compose("--profile", "host", "--profile", "indexer", "down", "-v", "--remove-orphans")
    shutil.rmtree(STATE)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["up", "run", "indexer", "down"])
    parser.add_argument("--port", type=int, default=8111)
    parser.add_argument("--indexer", action="store_true")
    parser.add_argument("--approval", default="", help="permit issued by a different administrator")
    parser.add_argument("--settle", type=int, default=20, help="seconds between the last test and the evaluation")
    args = parser.parse_args()
    if args.action == "up":
        up(args.port, args.indexer)
        if args.indexer:
            indexer()
    elif args.action == "indexer":
        indexer()
    elif args.action == "run":
        sys.exit(0 if run(args.settle, args.approval) else 1)
    else:
        down()


if __name__ == "__main__":
    main()
