"""Storing and loading events and alerts."""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from backend.app.config import Settings
from backend.app.errors import AppError, Invalid, UpstreamFailed
from backend.app.models import AlertRow, EventRow, IngestBatch, Run, now
from backend.app.services import audit
from backend.app.services.audit import Actor
from engine import normalize
from engine.events import Alert, Event, host_key
from engine.normalize import ParseError, ParseResult
from integrations.http import OutboundError
from integrations.wazuh import WazuhClient, WazuhSettings

MARGIN = timedelta(minutes=30)
LATE_ALERTS = timedelta(hours=24)
MAX_ALERTS = 5_000


def storable(value: Any) -> Any:
    """PostgreSQL's JSONB refuses NUL characters, lone surrogates, NaN and Infinity; replace them visibly."""
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd").encode("utf-8", "replace").decode() if _odd(value) else value
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {storable(str(k)): storable(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [storable(v) for v in value]
    return value


def _odd(text: str) -> bool:
    return "\x00" in text or any(0xD800 <= ord(c) <= 0xDFFF for c in text)


def _known(db: Session, column: Any, ids: Sequence[str]) -> set[str]:
    found: set[str] = set()
    for start in range(0, len(ids), 500):
        found.update(db.scalars(select(column).where(column.in_(ids[start : start + 500]))))
    return found


def store(
    db: Session,
    actor: Actor,
    parsed: ParseResult,
    *,
    origin: str,
    channel: str,
    parser: str,
    label: str = "",
) -> IngestBatch:
    """Records that are already known (same id) are counted as duplicates and not stored twice."""
    events = {e.id: e for e in parsed.events}
    alerts = {a.id: a for a in parsed.alerts}
    old_events, old_alerts = _known(db, EventRow.id, list(events)), _known(db, AlertRow.id, list(alerts))
    new_events = [e for i, e in events.items() if i not in old_events]
    new_alerts = [a for i, a in alerts.items() if i not in old_alerts]
    batch = IngestBatch(
        channel=channel,
        label=label[:300],
        parser=parser,
        records=parsed.records,
        events=len(new_events),
        alerts=len(new_alerts),
        duplicates=len(parsed.events) - len(new_events) + len(parsed.alerts) - len(new_alerts),
        error_count=parsed.error_count,
        errors=[{"record": e.record, "message": storable(e.message[:500])} for e in parsed.errors],
        created_by=actor.name,
    )
    db.add(batch)
    db.flush()
    db.add_all(_event_row(e, origin, batch.id) for e in new_events)
    db.add_all(_alert_row(a, origin, batch.id) for a in new_alerts)
    db.flush()
    return batch


def _event_row(e: Event, origin: str, batch_id: str) -> EventRow:
    feeds = [*e.categories, *([e.service] if e.service else [])]
    return EventRow(
        id=e.id,
        data_origin=origin,
        timestamp=e.timestamp,
        host=storable(e.host)[:253],
        host_key=storable(host_key(e.host))[:253],
        source=e.source[:64],
        product=e.product[:32] if e.product else None,
        service=storable(e.service)[:100] if e.service else None,
        categories=list(e.categories),
        feeds="".join(f"|{storable(f)}" for f in feeds)[:299] + "|" if feeds else "",
        fields=storable(e.fields),
        ecs=storable(e.ecs),
        raw=storable(e.raw),
        parser=e.parser,
        parser_version=e.parser_version,
        batch_id=batch_id,
    )


def _alert_row(a: Alert, origin: str, batch_id: str) -> AlertRow:
    return AlertRow(
        id=a.id,
        data_origin=origin,
        timestamp=a.timestamp,
        host=storable(a.host)[:253],
        host_key=storable(host_key(a.host))[:253],
        source=a.source[:64],
        rule_ref=storable(a.rule_ref)[:160],
        rule_name=storable(a.rule_name)[:300],
        sigma_id=a.sigma_id[:36] if a.sigma_id else None,
        severity=a.severity,
        techniques=list(a.techniques),
        event_ids=list(a.event_ids),
        process_guid=storable(a.process_guid)[:100] if a.process_guid else None,
        pid=a.pid if a.pid is not None and 0 <= a.pid < 2**31 else None,
        image=storable(a.image),
        user=storable(a.user)[:300] if a.user else None,
        raw=storable(a.raw),
        batch_id=batch_id,
    )


def to_event(r: EventRow) -> Event:
    return Event(
        id=r.id,
        timestamp=r.timestamp,
        host=r.host,
        source=r.source,
        product=r.product,
        categories=tuple(r.categories),
        service=r.service,
        fields=r.fields,
        ecs=r.ecs,
        raw=r.raw,
        parser=r.parser,
        parser_version=r.parser_version,
    )


def to_alert(r: AlertRow) -> Alert:
    return Alert(
        id=r.id,
        timestamp=r.timestamp,
        host=r.host,
        source=r.source,
        rule_ref=r.rule_ref,
        rule_name=r.rule_name,
        severity=r.severity,
        techniques=tuple(r.techniques),
        sigma_id=r.sigma_id,
        event_ids=tuple(r.event_ids),
        process_guid=r.process_guid,
        pid=r.pid,
        image=r.image,
        user=r.user,
        raw=r.raw,
    )


def for_run(db: Session, settings: Settings, run: Run) -> tuple[list[Event], list[Alert]]:
    """Everything of the run's host that could matter: a margin for wrong clocks, a day for late alerts.

    Leaving events out silently could turn a detection into a false "missing", so a window that does not
    fit is an error and not a truncated result.
    """
    if run.started_at is None or run.ended_at is None:
        raise Invalid("The run has no time window yet")
    skew = timedelta(seconds=run.clock_skew_seconds or 0)
    base = (EventRow.data_origin == run.data_origin, EventRow.host_key == host_key(run.host))
    limit = settings.event_load_limit
    for margin in (MARGIN, timedelta(seconds=30)):
        start, end = run.started_at + skew - margin, run.ended_at + skew + margin
        rows = list(
            db.scalars(
                select(EventRow).where(*base, EventRow.timestamp >= start, EventRow.timestamp <= end).limit(limit + 1)
            )
        )
        if len(rows) <= limit:
            break
    else:
        raise Invalid(
            f"The host has more than {limit} events in the run window. Shorten the run or raise PTP_EVENT_LOAD_LIMIT.",
            code="window_too_large",
        )
    alerts = list(
        db.scalars(
            select(AlertRow)
            .where(
                AlertRow.data_origin == run.data_origin,
                AlertRow.host_key == host_key(run.host),
                AlertRow.timestamp >= run.started_at - MARGIN,
                AlertRow.timestamp <= run.ended_at + LATE_ALERTS,
            )
            .limit(MAX_ALERTS + 1)
        )
    )
    if len(alerts) > MAX_ALERTS:
        raise Invalid(f"The host has more than {MAX_ALERTS} alerts within a day of the run.", code="window_too_large")
    return [to_event(r) for r in rows], [to_alert(r) for r in alerts]


def last_seen(db: Session, run: Run, feeds: Iterable[tuple[str | None, str | None]]) -> dict[str, datetime]:
    """When each (category, service) feed last delivered something before the run."""
    out = {}
    for category, service in set(feeds):
        query = select(func.max(EventRow.timestamp)).where(
            EventRow.data_origin == run.data_origin,
            EventRow.host_key == host_key(run.host),
            EventRow.timestamp < run.started_at,
        )
        for part in (category, service):
            if part:
                query = query.where(EventRow.feeds.contains(f"|{part}|", autoescape=True))
        if found := db.scalar(query):
            out["/".join(p for p in (category, service) if p)] = found
    return out


def ingest(
    db: Session,
    actor: Actor,
    text: str,
    *,
    parser: str = "auto",
    mapping: Any = None,
    host: str | None = None,
    label: str = "",
    channel: str = "upload",
) -> tuple[IngestBatch, ParseResult]:
    """Parse and store telemetry from the lab."""
    try:
        chosen = normalize.detect(text) if parser == "auto" else parser
        parsed = normalize.parse(text, chosen, mapping=mapping, host=host)
    except ParseError as exc:
        raise Invalid(str(exc), code="telemetry_invalid") from exc
    batch = store(db, actor, parsed, origin="lab", channel=channel, parser=chosen, label=label)
    audit.record(
        db,
        actor,
        "telemetry.ingest",
        "batch",
        batch.id,
        channel=channel,
        parser=chosen,
        events=batch.events,
        alerts=batch.alerts,
        duplicates=batch.duplicates,
        rejected=batch.error_count,
    )
    return batch, parsed


def sources(db: Session) -> list[dict[str, Any]]:
    """Per origin, host and source: how much arrived and when it was last seen."""
    query = (
        select(
            EventRow.data_origin,
            EventRow.host,
            EventRow.source,
            EventRow.service,
            func.count(),
            func.min(EventRow.timestamp),
            func.max(EventRow.timestamp),
            func.max(EventRow.ingested_at),
        )
        .group_by(EventRow.data_origin, EventRow.host, EventRow.source, EventRow.service)
        .order_by(EventRow.data_origin, EventRow.host, EventRow.source, EventRow.service)
        .limit(500)
    )
    return [
        {
            "data_origin": origin,
            "host": host,
            "source": source,
            "service": service,
            "events": count,
            "first_event_at": first,
            "last_event_at": last,
            "last_ingest_at": ingested,
        }
        for origin, host, source, service, count, first, last, ingested in db.execute(query)
    ]


def text_filter(column_a: Any, column_b: Any, text: str) -> Any:
    return or_(column_a.icontains(text, autoescape=True), column_b.icontains(text, autoescape=True))


# --- Wazuh --------------------------------------------------------------------------------------


def wazuh_client(settings: Settings) -> WazuhClient:
    if not (settings.wazuh_indexer_url and settings.wazuh_indexer_user):
        raise AppError("Wazuh is not configured; set PTP_WAZUH_INDEXER_URL, _USER and _PASSWORD", code="not_configured")
    return WazuhClient(
        WazuhSettings(
            indexer_url=settings.wazuh_indexer_url,
            indexer_user=settings.wazuh_indexer_user,
            indexer_password=settings.wazuh_indexer_password.get_secret_value(),
            manager_url=settings.wazuh_manager_url or None,
            manager_user=settings.wazuh_manager_user or None,
            manager_password=settings.wazuh_manager_password.get_secret_value() or None,
            ca_file=settings.wazuh_ca_file or None,
        )
    )


def check_wazuh(settings: Settings, run: Run) -> None:
    """What can be refused before anything is fetched."""
    if run.data_origin != "lab" or run.started_at is None or run.ended_at is None:
        raise Invalid("Only finished lab runs can be filled from Wazuh")
    with wazuh_client(settings):
        pass


def fetch_wazuh(settings: Settings, run: Run) -> ParseResult:
    """The alerts and, if archived, the events of the run's host and window. Writes nothing."""
    if run.data_origin != "lab" or run.started_at is None or run.ended_at is None:
        raise Invalid("Only finished lab runs can be filled from Wazuh")
    start, end = run.started_at - timedelta(minutes=5), min(run.ended_at + timedelta(hours=1), now())
    try:
        with wazuh_client(settings) as client:
            archives, alerts = client.archives(run.host, start, end), client.alerts(run.host, start, end)
    except OutboundError as exc:
        raise UpstreamFailed(f"Wazuh: {exc}") from exc
    result = normalize.parse(json.dumps(alerts), "wazuh") if alerts else ParseResult()
    if archives:
        everything = normalize.parse(json.dumps(archives), "wazuh")
        result.records += everything.records
        result.events += everything.events
        result.errors += everything.errors
        result.error_count += everything.error_count
        # Only the alert index proves that an alert was raised. Archives name the rule in either case.
    return result


def store_wazuh(db: Session, actor: Actor, run_id: str, parsed: ParseResult) -> IngestBatch:
    batch = store(db, actor, parsed, origin="lab", channel="wazuh", parser="wazuh", label=f"Run {run_id}")
    audit.record(db, actor, "telemetry.wazuh_pull", "run", run_id, events=batch.events, alerts=batch.alerts)
    return batch
