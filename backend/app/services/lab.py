"""Lab targets, signed authorisations, agents and the agent protocol.

The server can only name a test and its digest. Commands exist on the agent alone.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.app.config import Settings
from backend.app.errors import Conflict, Forbidden, Invalid, NotFound
from backend.app.models import (
    Agent,
    AgentJob,
    Authorization,
    IngestToken,
    LabTarget,
    Run,
    SimulationVersion,
    User,
    new_id,
    now,
)
from backend.app.security import Signer, hash_token, new_token
from backend.app.services import audit
from backend.app.services.audit import SYSTEM, Actor
from backend.app.services.runs import ATTEMPTED, definition_of, evaluate_run, get, lab_target, new_run, step
from backend.app.services.work import evaluate_later
from engine import attack
from engine.events import host_key

HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9\-]{0,62})(\.[A-Za-z0-9][A-Za-z0-9\-]{0,62})*$")
JOB_LIFETIME = timedelta(minutes=15)
LATE_RESULTS = timedelta(days=7)  # the agent keeps a result just as long
CLOCK_TOLERANCE = timedelta(minutes=2)
MAX_AUTHORIZATION = timedelta(days=31)


# --- targets ------------------------------------------------------------------------------------


def add_target(db: Session, actor: Actor, hostname: str, platform: str, description: str, confirmed: bool) -> LabTarget:
    name = hostname.strip()
    if not HOSTNAME.match(name) or re.fullmatch(r"[0-9.]+", name):
        raise Invalid("Give a host name, not an address or a pattern")
    if not confirmed:
        raise Invalid("Confirm that the host belongs to an isolated lab and that you may test it")
    if any(host_key(t.hostname) == host_key(name) for t in db.scalars(select(LabTarget))):
        raise Conflict("This host is registered already")
    row = LabTarget(
        hostname=name, platform=platform, description=description, lab_confirmed=True, created_by=actor.name
    )
    db.add(row)
    db.flush()
    audit.record(db, actor, "target.create", "target", row.id, hostname=name, platform=platform)
    return row


def set_target_active(db: Session, actor: Actor, target_id: str, active: bool) -> LabTarget:
    row = db.get(LabTarget, target_id)
    if row is None:
        raise NotFound("No such target")
    row.active = active
    audit.record(db, actor, "target.activate" if active else "target.deactivate", "target", row.id)
    return row


# --- authorisations -----------------------------------------------------------------------------


def _authorization_text(auth_id: str, issued_by: str, statement: str, targets: list[str], techniques: list[str],
                        not_before: datetime, expires_at: datetime) -> str:  # fmt: skip
    body = {
        "id": auth_id,
        "issued_by": issued_by,
        "statement": statement,
        "targets": targets,
        "techniques": techniques,
        "not_before": not_before.isoformat(),
        "expires_at": expires_at.isoformat(),
    }
    return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def authorize(
    db: Session,
    signer: Signer,
    actor: Actor,
    statement: str,
    target_ids: list[str],
    techniques: list[str],
    not_before: datetime,
    expires_at: datetime,
) -> Authorization:
    targets = [db.get(LabTarget, i) for i in dict.fromkeys(target_ids)]
    if not targets or any(t is None or not t.active for t in targets):
        raise Invalid("Choose active lab targets")
    wanted = [t.strip().upper() for t in dict.fromkeys(techniques)]
    if not wanted or any(not attack.exists(attack.canonical(t)) for t in wanted):
        raise Invalid(f"Name techniques that exist in ATT&CK {attack.version()}")
    wanted = list(dict.fromkeys(attack.canonical(t) for t in wanted))
    if expires_at <= max(not_before, now()):
        raise Invalid("The authorisation would already be over")
    if expires_at - not_before > MAX_AUTHORIZATION:
        raise Invalid(f"An authorisation lasts at most {MAX_AUTHORIZATION.days} days")
    names = [t.hostname for t in targets if t]
    auth_id = new_id()
    text = _authorization_text(auth_id, actor.name, statement, names, wanted, not_before, expires_at)
    row = Authorization(
        id=auth_id,
        statement=statement,
        issued_by=actor.name,
        targets=names,
        techniques=wanted,
        not_before=not_before,
        expires_at=expires_at,
        payload=text,
        signature=signer.sign(text.encode()),
    )
    db.add(row)
    db.flush()
    audit.record(db, actor, "authorization.issue", "authorization", row.id, targets=names, techniques=wanted,
                 expires_at=expires_at.isoformat())  # fmt: skip
    return row


def revoke_authorization(db: Session, actor: Actor, auth_id: str) -> Authorization:
    row = db.get(Authorization, auth_id)
    if row is None:
        raise NotFound("No such authorisation")
    if row.revoked_at is None:
        row.revoked_at, row.revoked_by = now(), actor.name
        audit.record(db, actor, "authorization.revoke", "authorization", row.id)
    return row


def authorization_problem(
    db: Session, settings: Settings, run: Run, row: Authorization | None, signer: Signer, hostname: str, technique: str
) -> str | None:
    """Why this authorisation does not allow the execution, or None."""
    if row is None:
        return "There is no such authorisation"
    # The signed text counts, not the columns: whoever edits the table does not gain a permission.
    if not signer.verify(row.payload.encode(), row.signature):
        return "The signature of the authorisation is not valid"
    signed = json.loads(row.payload)
    # Authorize the immutable simulation version, never the editable display column.
    issuer = signed.get("issued_by")
    version = db.get(SimulationVersion, run.simulation_version_id)
    if not issuer or signed.get("id") != row.id or version is None:
        return "Missing or inconsistent approval identity"
    if issuer.casefold() in {run.created_by.casefold(), version.created_by.casefold()}:
        return "A different administrator must approve this execution"
    if row.revoked_at is not None:
        return "The authorisation was revoked"
    officer = db.scalar(select(User).where(User.username == issuer))
    if not officer or not officer.active or officer.role != "admin" or not settings.admits(issuer):
        return "The approver is no longer an active project administrator"
    initiator = db.scalar(select(User).where(User.username == run.created_by))
    if (
        not initiator
        or not initiator.active
        or initiator.role not in {"admin", "analyst"}
        or not settings.admits(run.created_by)
    ):
        return "The initiator is no longer authorised"
    if not datetime.fromisoformat(signed["not_before"]) <= now() < datetime.fromisoformat(signed["expires_at"]):
        return "The authorisation is not valid at this time"
    if host_key(hostname) not in {host_key(t) for t in signed["targets"]}:
        return f"The authorisation does not name {hostname}"
    if not any(technique == t or technique.startswith(t + ".") for t in signed["techniques"]):
        return f"The authorisation does not cover {technique}"
    return None


# --- agents and tokens --------------------------------------------------------------------------


def require_own_secret(settings: Settings) -> None:
    """An agent executes what is signed with the server's key, so nobody else may be able to compute that key."""
    if settings.guessable_secret:
        raise Forbidden(
            "Lab agents need a secret of your own: the present one is the published development secret or too simple. "
            "Run 'ptp init', or set PTP_SECRET_KEY to a random value of at least 32 characters, and start again.",
            code="development_secret",
        )


def add_agent(db: Session, settings: Settings, actor: Actor, name: str, target_id: str) -> tuple[Agent, str]:
    require_own_secret(settings)
    target = db.get(LabTarget, target_id)
    if target is None or not target.active:
        raise Invalid("Choose an active lab target")
    if db.scalar(select(Agent).where(Agent.name == name)):
        raise Conflict("An agent with this name exists already")
    token = new_token()
    row = Agent(name=name, target_id=target.id, target=target, token_hash=hash_token(token), created_by=actor.name)
    db.add(row)
    db.flush()
    audit.record(db, actor, "agent.create", "agent", row.id, name=name, hostname=target.hostname)
    return row, token


def revoke_agent(db: Session, actor: Actor, agent_id: str) -> Agent:
    row = db.get(Agent, agent_id)
    if row is None:
        raise NotFound("No such agent")
    if row.revoked_at is None:
        row.revoked_at = now()
        audit.record(db, actor, "agent.revoke", "agent", row.id)
    return row


def add_ingest_token(db: Session, actor: Actor, name: str) -> tuple[IngestToken, str]:
    if db.scalar(select(IngestToken).where(IngestToken.name == name)):
        raise Conflict("A token with this name exists already")
    token = new_token()
    row = IngestToken(name=name, token_hash=hash_token(token), created_by=actor.name)
    db.add(row)
    db.flush()
    audit.record(db, actor, "ingest_token.create", "ingest_token", row.id, name=name)
    return row, token


def revoke_ingest_token(db: Session, actor: Actor, token_id: str) -> IngestToken:
    row = db.get(IngestToken, token_id)
    if row is None:
        raise NotFound("No such token")
    if row.revoked_at is None:
        row.revoked_at = now()
        audit.record(db, actor, "ingest_token.revoke", "ingest_token", row.id)
    return row


# --- runs on an agent ---------------------------------------------------------------------------


def start_agent_run(
    db: Session,
    settings: Settings,
    signer: Signer,
    actor: Actor,
    sim_id: str,
    agent_id: str,
    mode: str,
    authorization_id: str | None,
) -> Run:
    """Queue a test. `dry_run` only checks the chain; `execute` needs a signed authorisation."""
    require_own_secret(settings)
    agent = db.get(Agent, agent_id)
    if agent is None or agent.revoked_at is not None:
        raise NotFound("No such active agent")
    run, definition = new_run(
        db, actor, sim_id, mode="agent", data_origin="lab", status="queued", host=agent.target.hostname,
        agent_id=agent.id, options={"agent_mode": mode},
    )  # fmt: skip
    if definition.lab_agent is None:
        raise Invalid("This simulation has no test for the lab agent; use a synthetic or manual run")
    target = lab_target(db, agent.target_id, definition.platform)
    if mode == "execute":
        if not target.lab_confirmed:
            raise Forbidden("The target is not confirmed as a lab host")
        chosen = db.get(Authorization, authorization_id) if authorization_id else None
        if problem := authorization_problem(db, settings, run, chosen, signer, target.hostname, definition.technique):
            raise Forbidden(problem, code="not_authorized")
        run.authorization_id = authorization_id
    db.add(
        AgentJob(
            agent_id=agent.id,
            run_id=run.id,
            test_id=definition.lab_agent.test_id,
            sha256=definition.lab_agent.sha256,
            mode=mode,
            status="queued",
            expires_at=now() + JOB_LIFETIME,
        )
    )
    step(db, run, "queue", f"{mode} of test '{definition.lab_agent.test_id}' for agent '{agent.name}'")
    audit.record(db, actor, "run.agent_queue", "run", run.id, simulation=sim_id, agent=agent.name, mode=mode,
                 authorization=authorization_id)  # fmt: skip
    return run


def poll(db: Session, settings: Settings, signer: Signer, agent: Agent, hello: dict[str, Any]) -> dict[str, str] | None:
    """Give the agent its next job as a signed envelope."""
    require_own_secret(settings)
    actor = _actor(agent)
    agent.last_seen_at, agent.version = now(), hello["version"]
    agent.reported_hostname, agent.execute_enabled = hello["hostname"], hello["execute_enabled"]
    agent.clock_skew_seconds = round((hello["agent_time"] - now()).total_seconds(), 3)
    if host_key(agent.reported_hostname) != host_key(agent.target.hostname):
        audit.record(
            db, actor, "agent.wrong_host", "agent", agent.id, outcome="refused", reported=agent.reported_hostname
        )
        db.commit()
        raise Forbidden("This token belongs to another host", code="wrong_host")
    protocol = hello.get("protocol") or 1
    state = AgentJob.status == "queued"
    if protocol >= 2:
        # The answer to the last poll was lost: without an acknowledgement this agent has executed nothing.
        state |= (AgentJob.status == "sent") & AgentJob.acknowledged_at.is_(None) & (AgentJob.protocol >= 2)
    query = select(AgentJob).where(AgentJob.agent_id == agent.id, state, AgentJob.expires_at > now())
    job = db.scalars(query.order_by(AgentJob.created_at).limit(1).with_for_update(skip_locked=True)).first()
    if job is None:
        return None
    run = get(db, job.run_id)
    auth: dict[str, Any] | None = None
    if job.mode == "execute":
        row = db.get(Authorization, run.authorization_id) if run.authorization_id else None
        # Checked again: it may have been revoked or have expired while the job was waiting.
        problem = authorization_problem(
            db, settings, run, row, signer, agent.target.hostname, definition_of(db, run).technique
        )
        if not agent.target.active:
            problem = "The lab target was deactivated"
        if problem or row is None:
            _fail(db, settings, run, job, "refused", f"Withheld by the server: {problem}.")
            audit.record(db, actor, "run.agent_withheld", "run", run.id, outcome="refused", reason=problem)
            return None
        auth = json.loads(row.payload)
    body = {
        "v": 1,
        "job_id": job.id,
        "agent_id": agent.id,
        "run_id": run.id,
        "test_id": job.test_id,
        "definition_sha256": job.sha256,
        "marker": run.marker,
        "mode": job.mode,
        "issued_at": now().isoformat(),
        "expires_at": job.expires_at.isoformat(),
        "authorization": auth,
    }
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
    again = job.status == "sent"
    job.status, run.status, job.protocol = "sent", "sent", protocol
    step(db, run, "send", f"Signed job handed to agent '{agent.name}'{' again' if again else ''}")
    audit.record(db, actor, "run.agent_send", "run", run.id, test=job.test_id, mode=job.mode)
    return {"payload": base64.b64encode(payload).decode(), "signature": signer.sign(payload)}


def acknowledge(db: Session, settings: Settings, signer: Signer, agent: Agent, job_id: str, instance: str) -> None:
    """The agent's last question before it executes. Repeating it is harmless; a second copy of the agent is refused."""
    job = db.scalar(select(AgentJob).where(AgentJob.id == job_id, AgentJob.agent_id == agent.id))
    if job is None:
        raise NotFound("No such job")
    run = get(db, job.run_id)
    if job.mode == "execute" and job.status == "sent" and job.acknowledged_at is None:
        row = db.get(Authorization, run.authorization_id) if run.authorization_id else None
        problem = authorization_problem(
            db, settings, run, row, signer, agent.target.hostname, definition_of(db, run).technique
        )
        if not agent.target.active:
            problem = "The lab target was deactivated"
        if problem:
            _fail(db, settings, run, job, "refused", f"Withdrawn by the server: {problem}.")
            audit.record(db, _actor(agent), "run.agent_withheld", "run", run.id, outcome="refused", reason=problem)
            db.commit()
            raise Conflict(problem, code="not_authorized")
    # One statement decides, so two copies of the agent cannot both get the job.
    claim = update(AgentJob).where(
        AgentJob.id == job.id,
        AgentJob.status == "sent",
        AgentJob.acknowledged_at.is_(None),
        AgentJob.expires_at > now(),
    )
    if db.execute(claim.values(acknowledged_at=now(), instance=instance).returning(AgentJob.id)).first():
        run.status = "running"
        step(db, run, "acknowledge", f"Agent '{agent.name}' has the job")
        return
    db.refresh(job)
    if job.status == "sent" and job.acknowledged_at is not None and job.instance == instance:
        return
    if job.status == "sent" and job.acknowledged_at is not None:
        raise Conflict("Another copy of this agent has the job", code="taken")
    raise Conflict("The job is over", code="job_over")


def _actor(agent: Agent) -> Actor:
    return Actor(f"agent:{agent.name}"[:100], agent.id)


def _fail(db: Session, settings: Settings, run: Run, job: AgentJob, status: str, reason: str) -> None:
    job.status, run.status, run.status_reason = "done", status, reason
    run.started_at = run.ended_at = now()
    step(db, run, "result", reason, "failed")
    evaluate_run(db, settings, run)


def _digest(result: dict[str, Any]) -> str:
    """The same result sent again has another sending time, and nothing else differs."""
    body = {k: (v.astimezone(UTC).isoformat() if isinstance(v, datetime) else v) for k, v in result.items()}
    body.pop("agent_time", None)
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def report(db: Session, settings: Settings, agent: Agent, job_id: str, result: dict[str, Any]) -> bool:
    """Take the agent's result. True when the very same one was stored before, which is a success for the agent.

    Its clock is corrected by the offset measured with this very request.
    """
    job = db.scalar(select(AgentJob).where(AgentJob.id == job_id, AgentJob.agent_id == agent.id).with_for_update())
    if job is None:
        raise NotFound("No such job")
    digest = _digest(result)
    run = get(db, job.run_id)
    if _known_result(job, digest):
        return True
    late = job.status == "expired" and run.status == "no_result" and now() < job.expires_at + LATE_RESULTS
    if job.status != "sent" and not late:
        raise Conflict("The job is not waiting for a result")
    skew = (result["agent_time"] - now()).total_seconds()
    status = result["status"]
    clock_error = round(skew, 3) if abs(skew) >= 1 else None
    shift = timedelta(seconds=skew if clock_error is not None else 0)
    start, end = result["started_at"] - shift, result["ended_at"] - shift
    if not job.created_at - timedelta(minutes=1) <= start <= end <= now() + timedelta(minutes=1):
        raise Invalid("The reported times lie outside the life of the job")
    if status in ATTEMPTED and start > job.expires_at + CLOCK_TOLERANCE:
        raise Invalid("The test was started after the job had expired")
    if status == "completed" and job.mode != "execute":
        raise Invalid("A dry-run job cannot have been executed")
    # One statement decides, so the same result sent twice at once is stored once.
    claim = update(AgentJob).where(AgentJob.id == job.id, AgentJob.status == job.status)
    if not db.execute(claim.values(status="done", result_digest=digest).returning(AgentJob.id)).first():
        db.refresh(job)
        if _known_result(job, digest):
            return True
        raise Conflict("The job is not waiting for a result")
    run.clock_skew_seconds = clock_error
    run.started_at, run.ended_at = start, end
    run.agent_pid, run.launcher_pid = result.get("pid") or None, result.get("launcher_pid") or None
    job.result = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in result.items()}
    # What the agent cannot say either stays unknown; it must not look like a test that did not run.
    run.status = "no_result" if status == "unknown" else status
    detail = result.get("detail") or ""
    texts = {
        "dry_run": f"Dry run: nothing was executed. {detail}",
        "refused": f"The agent refused ({result.get('reason') or 'no reason'}): {detail}",
        "timeout": f"The test was stopped: {detail}",
        "failed": f"The test failed: {detail}" if run.agent_pid else f"The program could not be started: {detail}",
        "unknown": f"The agent does not know how the test ended: {detail}",
        "completed": "",
    }
    run.status_reason = texts[status].strip()
    if late:
        step(db, run, "late_result", "The result arrived after the job had expired")
    step(db, run, "result", run.status_reason or f"Exit code {result.get('exit_code')}",
         "ok" if status in ("completed", "dry_run") else "failed")  # fmt: skip
    audit.record(db, _actor(agent), "run.agent_result", "run", run.id, status=status, reason=result.get("reason"),
                 late=late)  # fmt: skip
    if status in ATTEMPTED:  # never refused for a full queue: the result exists only once
        evaluate_later(db, SYSTEM, [run.id], "Judge a run of the lab agent", limited=False)
    else:
        evaluate_run(db, settings, run)  # without evidence there is nothing to load or compute
    return False


def _known_result(job: AgentJob, digest: str) -> bool:
    if job.status != "done" or job.result_digest is None:
        return False
    if job.result_digest != digest:
        raise Conflict("Another result of this job was accepted already", code="other_result")
    return True
