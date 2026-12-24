"""Long work outside of HTTP requests: judging runs, fetching from Wazuh, running campaigns.

A request stores a row in `jobs` in its own transaction and answers at once. One thread per server process works the
rows off, one after another. Every job can be repeated without harm, so a job that was interrupted by a restart or by
a locked database simply runs again.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from backend.app.config import Settings
from backend.app.db import Database
from backend.app.errors import AppError, NotFound, TooManyRequests
from backend.app.models import Job, now
from backend.app.services.audit import Actor

log = logging.getLogger("ptp.jobs")

OPEN = ("queued", "running")
MAX_WAITING = 100
MAX_ATTEMPTS = 3
KEEP = timedelta(days=30)
POLL_SECONDS = 5.0  # only for rows of another process; the own process is woken by the commit
GONE = "Something this job needs was deleted or changed while it was working."


class Stopped(Exception):
    """The server is shutting down; the job continues after the next start."""


def enqueue(
    db: Session,
    actor: Actor,
    kind: str,
    key: str,
    label: str,
    params: dict[str, Any],
    *,
    subject: str = "",
    total: int = 1,
    limited: bool = True,
) -> Job:
    """Store a job, or join one with the same key that has not started yet.

    Joining touches the row. So either the worker sees everything this transaction wrote, because it has to wait for
    the commit, or it was faster, the touch finds nothing and a new job is stored.
    """
    db.flush()
    if job := _join(db, key):
        return job
    waiting = db.scalar(select(func.count()).select_from(Job).where(Job.state == "queued")) or 0
    if limited and waiting >= MAX_WAITING:
        raise TooManyRequests(
            "The server still has a lot to work through. Try again in a minute.",
            code="busy",
            headers={"Retry-After": "60"},
        )
    job = Job(kind=kind, key=key, label=label[:300], params=params, subject=subject, total=total, created_by=actor.name)
    try:
        with db.begin_nested():
            db.add(job)
    except IntegrityError:  # another request stored the same job a moment ago
        if other := _join(db, key):
            return other
        raise
    db.info["jobs"] = True  # Database.session wakes the worker after the commit
    return job


def _join(db: Session, key: str) -> Job | None:
    waiting = (Job.key == key, Job.state == "queued")
    if db.execute(update(Job).where(*waiting).values(joined=Job.joined + 1).returning(Job.id)).first() is None:
        return None
    return db.scalars(select(Job).where(*waiting).execution_options(populate_existing=True)).one()


def get(db: Session, job_id: str) -> Job:
    job = db.get(Job, job_id)
    if job is None:
        raise NotFound("No such job")
    return job


def latest(db: Session, subject: str) -> Job | None:
    return db.scalars(select(Job).where(Job.subject == subject).order_by(Job.created_at.desc()).limit(1)).first()


def of_run(db: Session, run_id: str, campaign_id: str | None = None) -> Job | None:
    """The unfinished job that will judge this run, or its last own one."""
    for job in db.scalars(select(Job).where(Job.state.in_(OPEN)).order_by(Job.created_at)):
        if run_id in job.params.get("run_ids", ()) or (campaign_id and job.subject == campaign_id):
            return job
    return latest(db, run_id)


@dataclass(frozen=True, slots=True)
class Task:
    """What a handler gets. It opens its own short transactions."""

    id: str
    db: Database
    settings: Settings
    actor: Actor
    params: Mapping[str, Any]
    stopping: threading.Event

    def advance(self, done: int) -> None:
        with self.db.sessions.begin() as session:
            session.execute(update(Job).where(Job.id == self.id).values(done=done))
        if self.stopping.is_set():
            raise Stopped


Handler = Callable[[Task], dict[str, Any]]


class Worker:
    def __init__(self, db: Database, settings: Settings, handlers: Mapping[str, Handler]):
        self.db, self.settings, self.handlers = db, settings, handlers
        self.stopping = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.recover()
        self.stopping.clear()
        self.thread = threading.Thread(target=self._loop, name="ptp-jobs", daemon=True)
        self.thread.start()

    def stop(self, timeout: float = 15) -> None:
        """The step at hand is finished or, when it takes too long, lost with its transaction and repeated later."""
        self.stopping.set()
        self.db.wake.set()
        if self.thread:
            self.thread.join(timeout)

    def recover(self) -> None:
        """Jobs that a stopped server left behind."""
        with self.db.sessions.begin() as session:
            session.execute(delete(Job).where(Job.state.not_in(OPEN), Job.finished_at < now() - KEEP))
            for job in session.scalars(select(Job).where(Job.state == "running").order_by(Job.created_at)).all():
                same = select(Job.id).where(Job.key == job.key, Job.state == "queued")
                if session.scalar(same):
                    job.state, job.error, job.finished_at = "failed", "Interrupted; a later job does the same.", now()
                elif job.attempts >= MAX_ATTEMPTS:
                    job.state, job.finished_at = "failed", now()
                    job.error = f"Interrupted {job.attempts} times by a stop of the server."
                else:
                    job.state = "queued"
                session.flush()

    def _loop(self) -> None:
        while not self.stopping.is_set():
            self.db.wake.clear()
            try:
                worked = self.run_one()
            except Exception:
                log.exception("the job queue cannot be read")
                worked = False
            if not worked:
                self.db.wake.wait(POLL_SECONDS)

    def run_one(self) -> bool:
        """Take the oldest waiting job and finish it. False when there is none."""
        task, kind = self._claim()
        if task is None:
            return False
        state, result, error, again = "done", None, "", False
        try:
            result = self.handlers[kind](task)
        except Stopped:
            again = True
        except AppError as exc:
            state, error = "failed", exc.message
        except (IntegrityError, StaleDataError):
            log.warning("a job lost its subject", extra={"job": task.id, "kind": kind}, exc_info=True)
            state, error = "failed", GONE
        except OperationalError:
            log.warning("a job met a locked or lost database", extra={"job": task.id, "kind": kind}, exc_info=True)
            state, error, again = "failed", "The database was not available.", True
        except Exception:
            log.exception("a job failed", extra={"job": task.id, "kind": kind})
            state, error = "failed", "Something went wrong. See the server log."
        self._finish(task, state, result, error, again)
        return True

    def _claim(self) -> tuple[Task | None, str]:
        with self.db.sessions.begin() as session:
            job = session.scalars(
                select(Job)
                .where(Job.state == "queued")
                .order_by(Job.created_at, Job.id)
                .limit(1)
                .with_for_update(skip_locked=True)
            ).first()
            if job is None:
                return None, ""
            # On SQLite, where there are no row locks, this statement decides which worker gets the job.
            taken = session.execute(
                update(Job)
                .where(Job.id == job.id, Job.state == "queued")
                .values(state="running", attempts=Job.attempts + 1, started_at=now())
                .returning(Job.id)
            ).first()
            if taken is None:
                return None, ""
            actor = Actor(job.created_by)
            return Task(job.id, self.db, self.settings, actor, dict(job.params), self.stopping), job.kind

    def _finish(self, task: Task, state: str, result: dict[str, Any] | None, error: str, again: bool) -> None:
        with self.db.sessions.begin() as session:
            job = session.get(Job, task.id)
            if job is None:
                return
            same = select(Job.id).where(Job.key == job.key, Job.state == "queued")
            if again and (self.stopping.is_set() or job.attempts < MAX_ATTEMPTS) and not session.scalar(same):
                job.state = "queued"
                if self.stopping.is_set():
                    job.attempts -= 1  # an orderly stop is not a failed attempt
                return
            job.state, job.result, job.error, job.finished_at = state, result, error, now()
            if state == "done":
                job.done = job.total
