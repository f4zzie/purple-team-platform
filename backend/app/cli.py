"""Command line: ptp init | migrate | create-admin | unlock | reevaluate | seed-demo | import-atomics | serve"""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from pydantic import ValidationError
from sqlalchemy import select

from backend.app.config import ROOT, Settings, get_settings
from backend.app.db import Database
from backend.app.errors import AppError
from backend.app.main import schema_problem
from backend.app.models import Run
from backend.app.services import auth, catalog, demo, rules, runs
from backend.app.services.audit import Actor

CLI = Actor("cli")


def migrate(db: Database, revision: str = "head") -> None:
    config = AlembicConfig()
    config.set_main_option("script_location", str(ROOT / "backend" / "migrations"))
    with db.engine.connect() as connection:
        config.attributes["connection"] = connection
        if revision == "head":
            command.upgrade(config, revision)
        else:
            command.downgrade(config, revision)
        connection.commit()


def _init(_: argparse.Namespace) -> int:
    """Write .env with a random secret. An existing file is left alone."""
    path = Path(".env")
    if path.exists():
        print(".env exists already; nothing changed")
        return 0
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    text = text.replace("PTP_SECRET_KEY=\n", f"PTP_SECRET_KEY={secrets.token_urlsafe(48)}\n")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("Wrote .env with a new secret key")
    return 0


def _open(settings: Settings) -> Database:
    db = Database(settings.database_url)
    if problem := schema_problem(db):
        raise SystemExit(problem)
    return db


def _migrate(args: argparse.Namespace) -> int:
    db = Database(get_settings().database_url)
    if args.down:
        migrate(db, args.down)
        print(f"Database downgraded to {args.down}")
        return 0
    migrate(db)
    with db.sessions.begin() as session:
        counts = catalog.sync_builtin(session)
        added = rules.sync_builtin(session)
    print(
        f"Database is up to date. New or changed: {counts['simulations']} simulations, {added} rules, "
        f"{counts['atomics']} Atomic Red Team descriptions"
    )
    return 0


def _create_admin(args: argparse.Namespace) -> int:
    db = _open(get_settings())
    generated = args.generate
    if generated:
        password = secrets.token_urlsafe(18)
    elif sys.stdin.isatty():
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat: "):
            print("The passwords differ", file=sys.stderr)
            return 1
    else:
        password = sys.stdin.readline().rstrip("\n")
    with db.sessions.begin() as session:
        user = auth.create_user(session, CLI, args.username, password, args.role)
        name = user.username
    print(f"Created {args.role} '{name}'")
    if generated:
        print(f"Password (shown once): {password}")
    return 0


def _unlock(args: argparse.Namespace) -> int:
    with _open(get_settings()).sessions.begin() as session:
        count = auth.unlock(session, CLI, args.username)
    print(f"Ended {count} login wait(s) for '{args.username}'")
    return 0


def _reevaluate(_: argparse.Namespace) -> int:
    """Judge every finished run again. Each run is its own transaction, so the server can keep working."""
    settings = get_settings()
    db = _open(settings)
    with db.sessions() as session:
        ids = session.scalars(select(Run.id).where(Run.status.not_in(runs.ACTIVE)).order_by(Run.created_at)).all()
    changed: Counter[str] = Counter()
    failed = 0
    for run_id in ids:
        try:
            with db.sessions.begin() as session:
                run = runs.get(session, run_id)
                before = run.verdict
                runs.evaluate_run(session, settings, run)
                if run.verdict != before:
                    changed[f"{before} -> {run.verdict}"] += 1
        except AppError as exc:
            failed += 1
            print(f"Run {run_id}: {exc.message}", file=sys.stderr)
    print(f"Judged {len(ids) - failed} run(s) again; {changed.total()} verdict(s) changed, {failed} failed")
    for text, count in sorted(changed.items()):
        print(f"  {text}: {count}")
    return 1 if failed else 0


def _seed_demo(_: argparse.Namespace) -> int:
    settings = get_settings()
    db = _open(settings)
    with db.sessions.begin() as session:
        campaign = demo.seed(session, settings, CLI)
        if campaign is None:
            print("The demo campaign exists already")
            return 0
        verdicts = Counter(session.scalars(select(Run.verdict).where(Run.campaign_id == campaign.id)))
        print(f"Seeded '{campaign.name}' with synthetic data ({campaign.id})")
    for verdict, count in sorted(verdicts.items(), key=lambda i: str(i[0])):
        print(f"  {verdict}: {count}")
    return 0


def _import_atomics(args: argparse.Namespace) -> int:
    db = _open(get_settings())
    source = Path(args.file).read_text(encoding="utf-8") if args.file else ""
    with db.sessions.begin() as session:
        result = catalog.import_atomics(session, CLI, technique=args.technique or "", source=source)
    print(f"{result['added']} added, {result['updated']} updated")
    return 0


def _serve(_: argparse.Namespace) -> int:
    import uvicorn

    settings = get_settings()
    _open(settings).engine.dispose()
    uvicorn.run(
        "backend.app.main:create_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        log_config=None,
        server_header=False,
        proxy_headers=False,
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ptp", description="Purple Team Detection Validation Platform")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="write .env with a random secret key").set_defaults(run=_init)
    p = sub.add_parser("migrate", help="create or update the database and the built-in content")
    p.add_argument("--down", metavar="REVISION", help="downgrade instead; 'base' removes every table")
    p.set_defaults(run=_migrate)
    p = sub.add_parser("create-admin", help="create a user; the password is asked for or read from stdin")
    p.add_argument("username")
    p.add_argument("--role", choices=auth.ROLES, default="admin")
    p.add_argument("--generate", action="store_true", help="generate a password and print it once")
    p.set_defaults(run=_create_admin)
    p = sub.add_parser("unlock", help="end every login wait of a user name")
    p.add_argument("username")
    p.set_defaults(run=_unlock)
    sub.add_parser("reevaluate", help="judge all finished runs again from the stored evidence").set_defaults(
        run=_reevaluate
    )
    sub.add_parser("seed-demo", help="run the synthetic demo campaign").set_defaults(run=_seed_demo)
    p = sub.add_parser("import-atomics", help="import Atomic Red Team descriptions (never commands)")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--technique", help="download one technique from the pinned commit")
    group.add_argument("--file", help="read a local T*.yaml file of the pinned commit")
    p.set_defaults(run=_import_atomics)
    sub.add_parser("serve", help="start the web server").set_defaults(run=_serve)
    args = parser.parse_args(argv)
    try:
        return int(args.run(args))
    except AppError as exc:
        print(exc.message, file=sys.stderr)
        return 1
    except ValidationError as exc:
        for error in exc.errors(include_input=False):
            print(f"Configuration: {error['msg'].removeprefix('Value error, ')}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
