"""Runs the whole path once with real parts: order, agent, auditd, Wazuh, correlation, verdict, coverage.

    uv run python lab/run.py up          build and start everything
    uv run python lab/run.py run         run the five tests and print what the platform concludes
    uv run python lab/run.py down        remove the lab's containers, volumes and files

Wazuh 5 decodes the agent's records into events in its indexer, and the indexer's detectors turn rule matches into
findings; `run` reads both through the platform's own Wazuh lookup. Nothing is generated or changed on the way.
Without KVM the virtual machine is emulated: the same lab, only slower.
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
NEEDED_MB = 5000
KVM = os.access("/dev/kvm", os.R_OK | os.W_OK)
SLOWER = 1 if KVM else 6  # an emulated virtual machine boots and installs about this many times slower
FILES = "ptp-lab-wazuh-files"  # the volume of lab/compose.yml that holds what Wazuh reads only from root
INDEXER = "https://localhost:9200"
MANAGER_API = "https://localhost:55000"


def compose_command(*args: str) -> list[str]:
    files = ["-f", str(LAB / "compose.yml")] + (["-f", str(LAB / "compose.kvm.yml")] if KVM else [])
    return ["docker", "compose", "--env-file", str(STATE / ".env"), *files, *args]


def env() -> dict[str, str]:
    return dict(line.split("=", 1) for line in (STATE / ".env").read_text().splitlines())


def curl(service: str, method: str, url: str, user: str, body: Any = None, token: str = "") -> Any:
    """A request from inside a container of the lab. The password goes in on standard input, not on a command line."""
    config = f'user = "{user}"\n' if not token else f'header = "Authorization: Bearer {token}"\n'
    command = ["exec", "-T", service, "curl", "-sk", "-K", "-", "-X", method, url]
    if body is not None:
        command += ["-H", "Content-Type: application/json", "--data-binary", json.dumps(body)]
    answer = compose(*command, text=config, capture=True)
    try:
        return json.loads(answer)
    except json.JSONDecodeError:
        return answer.strip()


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


def password() -> str:
    """Wazuh's rule: 12 to 64 characters with a lower and an upper case letter, a digit and one of . , _ + : @ % ^ = ~ -"""
    return "Aa1." + secrets.token_urlsafe(18)


def make_state(port: int) -> None:
    STATE.mkdir(mode=0o700, exist_ok=True)
    if not (STATE / ".env").exists():
        values = {
            "PTP_LAB_SECRET": secrets.token_urlsafe(48),
            "PTP_LAB_ADMIN_PASSWORD": secrets.token_urlsafe(18),
            "PTP_LAB_INDEXER_PASSWORD": password(),  # the indexer's admin, which the platform reads with
            "PTP_LAB_KIBANASERVER_PASSWORD": password(),
            "PTP_LAB_MANAGER_PASSWORD": password(),  # the manager's own account in the indexer
            "PTP_LAB_API_PASSWORD": password(),  # the Wazuh API's "wazuh"
            "PTP_LAB_WUI_PASSWORD": password(),
            "PTP_LAB_PORT": str(port),
        }
        if KVM:
            values["PTP_LAB_KVM_GID"] = str(os.stat("/dev/kvm").st_gid)
        (STATE / ".env").write_text("".join(f"{k}={v}\n" for k, v in values.items()))
        (STATE / ".env").chmod(0o600)
    certs = STATE / "certs"
    if not (certs / "apid.pem").exists():
        shutil.rmtree(certs, ignore_errors=True)
        certs.mkdir()
        openssl(
            certs,
            "req -x509 -newkey rsa:2048 -nodes -days 30 -subj /O=ptp-lab/CN=ptp-lab-ca -keyout ca.key -out ca.pem"
            " -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign",
        )
        # Wazuh 5 accepts a server certificate only for its one purpose and with CA:FALSE stated.
        for name, cn, use, names in (
            ("indexer", "indexer", "serverAuth,clientAuth", "DNS:indexer.ptp-lab.test"),
            ("remoted", "manager", "serverAuth", "DNS:manager.ptp-lab.test"),
            ("apid", "manager", "serverAuth", "DNS:manager.ptp-lab.test,DNS:localhost,IP:127.0.0.1"),
        ):
            (certs / f"{name}.ext").write_text(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                f"extendedKeyUsage={use}\nsubjectAltName={names}\n"
            )
            openssl(
                certs, f"req -newkey rsa:2048 -nodes -subj /O=ptp-lab/CN={cn} -keyout {name}-key.pem -out {name}.csr"
            )
            openssl(
                certs,
                f"x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile {name}.ext -out {name}.pem",
            )
        for name in ("remoted", "apid"):  # agents and API clients get the chain
            (certs / f"{name}.pem").write_text((certs / f"{name}.pem").read_text() + (certs / "ca.pem").read_text())
        for leftover in [*certs.glob("*.csr"), *certs.glob("*.ext"), certs / "ca.key", certs / "ca.srl"]:
            leftover.unlink(missing_ok=True)  # nothing else is to be signed
        (certs / "ca.pem").chmod(0o644)  # read by the platform's container
    wazuh_files()


def openssl(where: Path, args: str) -> None:
    command = ["openssl", *args.split()]  # every part is fixed or made by this script
    subprocess.run(command, cwd=where, check=True, capture_output=True)  # noqa: S603


def image(service: str) -> str:
    return next(
        x.split("image: ")[1] for x in (LAB / "compose.yml").read_text().splitlines() if f"/wazuh-{service}:" in x
    )


def wazuh_files() -> None:
    """Certificates and the indexer's configuration in the volume, owned by root: Wazuh 5 refuses anything else."""
    files = STATE / "wazuh"
    shutil.rmtree(files, ignore_errors=True)
    files.mkdir()
    for name in (
        "ca.pem",
        "indexer.pem",
        "indexer-key.pem",
        "remoted.pem",
        "remoted-key.pem",
        "apid.pem",
        "apid-key.pem",
    ):
        shutil.copy(STATE / "certs" / name, files / name)
    (files / "opensearch.yml").write_text(opensearch_yml())
    subprocess.run(["docker", "volume", "create", FILES], check=True, capture_output=True)  # noqa: S603 S607
    copy = "cp /from/* /files/ && chown root:101 /files/* && chmod 0640 /files/*"
    command = ["docker", "run", "--rm", "--network", "none", "--user", "root", "--entrypoint", "sh"]
    command += ["-v", f"{FILES}:/files", "-v", f"{files}:/from:ro", image("indexer"), "-c", copy]
    subprocess.run(command, check=True)  # noqa: S603
    shutil.rmtree(files)


def opensearch_yml() -> str:
    """The image's own configuration, as one node that is its own cluster. One node needs no bootstrap checks."""
    command = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "cat", image("indexer")]
    shipped = subprocess.run(  # noqa: S603
        [*command, "/usr/share/wazuh-indexer/config/opensearch.yml"], check=True, text=True, stdout=subprocess.PIPE
    ).stdout
    lines, skip = [], False
    for line in shipped.splitlines():
        key = line.split(":", 1)[0].strip()
        if skip and line.startswith(("-", "#-")):
            continue
        skip = key == "cluster.initial_cluster_manager_nodes"
        if skip or key in ("node.name", "cluster.name", "node.max_local_storage_nodes", "bootstrap.memory_lock"):
            continue
        lines.append(line)
    lines += [
        'node.name: "lab"',
        'cluster.name: "ptp-lab"',
        "discovery.type: single-node",
        'node.max_local_storage_nodes: "1"',
        "bootstrap.memory_lock: false",
        "plugins.security.allow_default_init_securityindex: true",
    ]
    return "\n".join(lines) + "\n"


def up(port: int) -> None:
    if not KVM:
        print("no access to /dev/kvm: the virtual machine is emulated, so the lab starts more slowly", flush=True)
    memory = dict(line.split(":") for line in Path("/proc/meminfo").read_text().splitlines())
    free = sum(int(memory[k].split()[0]) for k in ("MemAvailable", "SwapFree"))
    if free // 1024 < NEEDED_MB:
        sys.exit(f"Only {free // 1024} MB of memory and swap are available; the lab needs about {NEEDED_MB} MB.")
    make_state(port)
    compose("up", "-d", "--build", "server", "indexer", "manager")
    platform = Platform()
    wait("the platform", platform.ready, 180)
    compose("exec", "-T", "server", "ptp", "create-admin", "lab", text=platform.password + "\n")
    platform.sign_in()
    register(platform)
    wait("the Wazuh indexer", lambda: platform.call("GET", "/wazuh/status").get("reachable"), 300)
    detection()
    compose("--profile", "host", "up", "-d", "--build", "host")
    wait("the lab agent", lambda: platform.call("GET", "/agents")[0]["last_seen_at"], 600 * SLOWER)
    connected()
    print("the lab is ready")


def connected() -> None:
    def active() -> bool:
        try:
            token = curl("manager", "POST", f"{MANAGER_API}/security/user/authenticate?raw=true", login("wazuh"))
            found = curl("manager", "GET", f"{MANAGER_API}/agents?name={HOST}&select=status", "", token=token)
        except subprocess.CalledProcessError:  # while the manager starts
            return False
        items = found.get("data", {}).get("affected_items", []) if isinstance(found, dict) else []
        return any(item.get("status") == "active" for item in items)

    wait("the Wazuh agent", active, 300 * SLOWER)


def login(user: str) -> str:
    key = {"admin": "PTP_LAB_INDEXER_PASSWORD", "wazuh": "PTP_LAB_API_PASSWORD"}[user]
    return f"{user}:{env()[key]}"


def detection() -> None:
    """The lab's one rule of its own, as Wazuh 5 wants it: in an integration, promoted draft -> test -> custom, run by
    a detector. Everything else is Wazuh's standard content, which ships with the indexer."""
    admin = login("admin")
    search = {"size": 200, "query": {"match_all": {}}}
    found = curl("indexer", "POST", f"{INDEXER}/_plugins/_security_analytics/detectors/_search", admin, search)
    if any(hit["_source"].get("name") == "ptp-lab" for hit in found.get("hits", {}).get("hits", [])):
        return  # set up by an earlier `up`
    content = json.loads((LAB / "manager" / "rule.json").read_text())
    made = curl(
        "indexer",
        "POST",
        f"{INDEXER}/_plugins/_content_manager/integrations",
        admin,
        {"resource": content["integration"]},
    )
    if made.get("status") != 201:
        sys.exit(f"The lab's integration was refused: {made}")
    rule = curl(
        "indexer",
        "POST",
        f"{INDEXER}/_plugins/_content_manager/rules",
        admin,
        {"integration": made["message"], "resource": content["rule"]},
    )
    if rule.get("status") != 201:
        sys.exit(f"The lab's rule was refused: {rule}")
    for space in ("draft", "test"):
        changes = curl("indexer", "GET", f"{INDEXER}/_plugins/_content_manager/promote?space={space}", admin)
        done = curl(
            "indexer", "POST", f"{INDEXER}/_plugins/_content_manager/promote", admin, {"space": space, **changes}
        )
        if done.get("status") != 200:
            sys.exit(f"Promoting the lab's rule from {space} failed: {done}")
    detector = {
        "type": "detector",
        "name": "ptp-lab",
        "detector_type": "ptp-lab",
        "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [
            {
                "detector_input": {
                    "description": "The lab's rule on the events of auditd",
                    "indices": ["wazuh-events-v5-system-activity"],
                    "custom_rules": [{"id": rule["message"]}],
                    "pre_packaged_rules": [],
                }
            }
        ],
        "triggers": [],
    }
    made = curl("indexer", "POST", f"{INDEXER}/_plugins/_security_analytics/detectors", admin, detector)
    if "_id" not in made:
        sys.exit(f"The lab's detector was refused: {made}")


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
    status = platform.call("GET", "/wazuh/status")
    if not status.get("reachable"):
        sys.exit(f"The platform cannot reach the Wazuh indexer: {status.get('detail')}")
    ids: dict[str, str] = {}
    for name in CASES:
        body = {"simulation_id": name, "agent_id": agent["id"], "mode": "execute", "authorization_id": permit["id"]}
        ids[name] = started = platform.call("POST", "/runs/agent", **body)["id"]
        wait(name, lambda run_id=started: platform.call("GET", f"/runs/{run_id}")["ended_at"], 120)
    print(f"giving the sensor and Wazuh {settle} s ...", flush=True)
    time.sleep(settle)
    for run_id in ids.values():
        platform.job(platform.call("POST", f"/runs/{run_id}/wazuh")["job"])
    out = {"at": now.isoformat(), "source": f"Wazuh indexer {status.get('version')}", "runs": {}}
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
    compose("--profile", "host", "down", "-v", "--remove-orphans")
    subprocess.run(["docker", "volume", "rm", "-f", FILES], check=True, capture_output=True)  # noqa: S603 S607
    shutil.rmtree(STATE)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["up", "run", "down"])
    parser.add_argument("--port", type=int, default=8111)
    parser.add_argument("--approval", default="", help="permit issued by a different administrator")
    parser.add_argument("--settle", type=int, default=20, help="seconds between the last test and the evaluation")
    args = parser.parse_args()
    if args.action == "up":
        up(args.port)
    elif args.action == "run":
        sys.exit(0 if run(args.settle, args.approval) else 1)
    else:
        down()


if __name__ == "__main__":
    main()
