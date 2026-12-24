from __future__ import annotations

from alembic import context

from backend.app import models  # noqa: F401 - registers the tables
from backend.app.config import get_settings
from backend.app.db import Base, make_engine


def run() -> None:
    connection = context.config.attributes.get("connection")
    options = {"target_metadata": Base.metadata, "render_as_batch": True, "compare_type": True}
    if connection is not None:
        context.configure(connection=connection, **options)
        with context.begin_transaction():
            context.run_migrations()
        return
    engine = make_engine(context.config.get_main_option("sqlalchemy.url") or get_settings().database_url)
    with engine.connect() as opened:
        context.configure(connection=opened, **options)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    raise SystemExit("Offline SQL generation is not supported")
run()
