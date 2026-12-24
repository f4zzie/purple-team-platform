"""Record what happened to the program, and correct stored verdicts that claimed more than was known.

Until now an alert that was linked by host and time only, or that preceded its cause, was stored as DETECTED with
a flag, and a program that ran and failed was stored as NOT_EXECUTED. The evidence stays as it is; `ptp reevaluate`
judges all runs again from it.
"""

from __future__ import annotations

import json
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

DOUBT = {"WEAK_CORRELATION", "NEGATIVE_LATENCY"}
NOTE = "This verdict was lowered when the database was upgraded. Evaluate the run again for a full explanation."
# Worst first, as engine.verdicts.SEVERITY_ORDER was when this migration was written.
ORDER = (
    "NOT_EXECUTED", "INSUFFICIENT_EVIDENCE", "EXECUTION_FAILED", "TELEMETRY_MISSING", "TELEMETRY_PARTIAL",
    "MISSED_NO_RULE", "MISSED_RULE_FAILED", "MISSED_ALERT_NOT_RAISED", "POSSIBLY_DETECTED", "DETECTED_LATE",
    "DETECTED", "PREVENTED",
)  # fmt: skip


def _json(value: Any) -> Any:
    return json.loads(value) if isinstance(value, str) else value


def _update(table: sa.TableClause, key: Any, **values: Any) -> None:
    op.get_bind().execute(table.update().where(table.c.id == key).values(**values))


def upgrade() -> None:
    op.add_column("runs", sa.Column("execution", sa.String(length=20), nullable=True))
    op.add_column("runs", sa.Column("launcher_pid", sa.Integer(), nullable=True))
    json_type = sa.JSON().with_variant(sa.dialects.postgresql.JSONB(), "postgresql")
    runs = sa.table("runs", *(sa.column(c) for c in ("id", "status", "status_reason", "agent_pid", "verdict")),
                    sa.column("execution"))  # fmt: skip
    verdicts = sa.table(
        "verdicts", *(sa.column(c) for c in ("id", "run_id", "technique", "verdict", "reason", "summary")),
        sa.column("flags", json_type), sa.column("detail", json_type),
    )  # fmt: skip
    snapshots = sa.table(
        "coverage_snapshots", sa.column("id"), sa.column("summary", json_type), sa.column("techniques", json_type)
    )
    bind = op.get_bind()

    changed: dict[str, tuple[str, str, str]] = {}  # run id -> verdict, reason, summary for all its expectations
    for row in bind.execute(sa.select(runs).where(runs.c.verdict.is_not(None))).all():
        execution, status = "NOT_EXECUTED", row.status
        if row.status == "completed":
            execution = "EXECUTED"
        elif row.status in ("failed", "timeout") and row.agent_pid is not None:
            execution = "EXECUTION_FAILED"
            text = f"The simulation started but failed. {row.status_reason}"
            changed[row.id] = ("EXECUTION_FAILED", "ENDED_WITH_ERROR", text)
        elif row.status == "expired" and "sent no result" in (row.status_reason or ""):
            execution, status = "UNKNOWN", "no_result"
            text = f"It is not known whether the simulation ran, so nothing was evaluated. {row.status_reason}"
            changed[row.id] = ("INSUFFICIENT_EVIDENCE", "RESULT_MISSING", text)
        _update(runs, row.id, execution=execution, status=status)

    weak: set[tuple[str, str]] = set()
    found: dict[str, set[str]] = {}
    for row in bind.execute(sa.select(verdicts)).all():
        verdict, flags = row.verdict, _json(row.flags) or []
        values: dict[str, Any] = {}
        if row.run_id in changed:
            verdict, reason, summary = changed[row.run_id]
            values = {"verdict": verdict, "reason": reason, "summary": summary}
        elif verdict in ("DETECTED", "DETECTED_LATE") and DOUBT & set(flags):
            verdict = "POSSIBLY_DETECTED"
            reason = "ALERT_BEFORE_CAUSE" if "NEGATIVE_LATENCY" in flags else "WEAK_CORRELATION"
            values = {"verdict": verdict, "reason": reason}
            weak.add((row.run_id, row.technique))
        if values:
            detail = dict(_json(row.detail) or {})
            detail["notes"] = [*detail.get("notes", []), NOTE]
            _update(verdicts, row.id, **values, detail=detail)
        found.setdefault(row.run_id, set()).add(verdict)
    for run_id, names in found.items():
        _update(runs, run_id, verdict=next(v for v in ORDER if v in names))

    # A snapshot keeps no certainty of its own, but it names the runs it rests on.
    for row in bind.execute(sa.select(snapshots)).all():
        techniques, summary, hits = _json(row.techniques) or [], dict(_json(row.summary) or {}), 0
        for item in techniques:
            ids = item.get("run_ids") or []
            if item.get("state") == "validated_detected" and any((i, item.get("technique")) in weak for i in ids):
                item["state"], hits = "possibly_detected", hits + 1
        if hits:
            summary["validated_detected"] = summary.get("validated_detected", hits) - hits
            summary["possibly_detected"] = summary.get("possibly_detected", 0) + hits
            _update(snapshots, row.id, techniques=techniques, summary=summary)


def downgrade() -> None:
    """The older program does not know the new names, so they fall back to the nearest old ones."""
    for table in ("runs", "verdicts"):
        for new, old in (
            ("POSSIBLY_DETECTED", "DETECTED"),
            ("PREVENTED", "NOT_EXECUTED"),
            ("EXECUTION_FAILED", "NOT_EXECUTED"),
            ("INSUFFICIENT_EVIDENCE", "NOT_EXECUTED"),
        ):
            op.execute(sa.text(f"UPDATE {table} SET verdict = '{old}' WHERE verdict = '{new}'"))  # noqa: S608
    op.execute("UPDATE runs SET status = 'expired' WHERE status = 'no_result'")
    with op.batch_alter_table("runs") as batch:
        batch.drop_column("launcher_pid")
        batch.drop_column("execution")
