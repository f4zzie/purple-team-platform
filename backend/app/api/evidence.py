"""Telemetry: upload, push, search and Wazuh."""

from __future__ import annotations

import json
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import Field
from sqlalchemy import select

from backend.app.api.common import AwareDatetime, Body, Filter, Limit, Offset, Uuid, page, pick
from backend.app.api.validation import ALERT, event_row, job_row
from backend.app.deps import Analyst, Config, CurrentIngestToken, Db, Viewer, client_ip
from backend.app.errors import Invalid, NotFound, UpstreamFailed
from backend.app.models import AlertRow, EventRow, IngestBatch, Run
from backend.app.services import runs, telemetry, work
from backend.app.services.audit import Actor
from engine.normalize import PARSERS, ParseResult
from integrations.http import OutboundError

router = APIRouter()
Parser = Literal["auto", "windows", "wazuh", "auditd", "generic"]
AnyOrigin = Literal["", "synthetic", "lab"]

_BATCH = (
    "id", "at", "channel", "label", "parser", "records", "events", "alerts", "duplicates", "error_count", "errors",
    "created_by",
)  # fmt: skip


class Upload(Body):
    content: str = Field(min_length=1)
    parser: Parser = "auto"
    mapping: dict[str, Any] | None = None
    host: str | None = Field(default=None, max_length=253)
    label: str = Field(default="", max_length=300)


@router.get("/telemetry/parsers")
def parsers(_: Viewer) -> dict[str, str]:
    return PARSERS


@router.post("/telemetry/upload")
def upload(body: Upload, actor: Analyst, db: Db) -> dict[str, Any]:
    batch, parsed = telemetry.ingest(
        db, actor, body.content, parser=body.parser, mapping=body.mapping, host=body.host, label=body.label
    )
    return _stored(db, actor, batch, parsed)


def _stored(db: Db, actor: Actor, batch: IngestBatch, parsed: ParseResult) -> dict[str, Any]:
    """The records are stored now. The runs they concern are judged again in the background."""
    ids = runs.affected_by(db, parsed)
    job = work.evaluate_later(db, actor, ids, "Judge again after new telemetry", limited=False) if ids else None
    return pick(batch, *_BATCH) | {"job": job_row(job)}


async def raw_body(request: Request) -> bytes:
    return await request.body()


@router.post("/telemetry/ingest")
def push(
    request: Request,
    token: CurrentIngestToken,
    db: Db,
    body: Annotated[bytes, Depends(raw_body)],
    parser: Parser = "auto",
    mapping: Annotated[str, Query(max_length=5000)] = "",
    host: Annotated[str | None, Query(max_length=253)] = None,
) -> dict[str, Any]:
    """The request body is the log itself: JSON, JSON lines, XML or audit lines."""
    try:
        text = body.decode("utf-8")
        parsed_mapping = json.loads(mapping) if mapping else None
    except UnicodeDecodeError as exc:
        raise Invalid("The body must be UTF-8 text", code="telemetry_invalid") from exc
    except (json.JSONDecodeError, RecursionError) as exc:
        raise Invalid("'mapping' is not valid JSON", code="telemetry_invalid") from exc
    actor = Actor(f"token:{token.name}"[:100], token.id, ip=client_ip(request))
    batch, parsed = telemetry.ingest(db, actor, text, parser=parser, mapping=parsed_mapping, host=host, channel="api")
    return _stored(db, actor, batch, parsed)


@router.get("/telemetry/batches")
def batches(_: Analyst, db: Db, limit: Limit = 50, offset: Offset = 0) -> dict[str, Any]:
    query = select(IngestBatch).where(IngestBatch.channel != "synthetic").order_by(IngestBatch.at.desc())
    rows, total = page(db, query, limit, offset)
    return {"items": [pick(r[0], *_BATCH) for r in rows], "total": total}


@router.get("/telemetry/sources")
def sources(_: Analyst, db: Db) -> list[dict[str, Any]]:
    return telemetry.sources(db)


@router.get("/events")
def events(
    actor: Viewer,
    db: Db,
    origin: AnyOrigin = "",
    host: Filter = "",
    feed: Filter = "",
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    query = select(EventRow).order_by(EventRow.timestamp.desc(), EventRow.id)
    if actor.role == "viewer":
        query = query.where(EventRow.data_origin == "synthetic")
    if origin:
        query = query.where(EventRow.data_origin == origin)
    if host:
        query = query.where(EventRow.host.icontains(host, autoescape=True))
    if feed:
        query = query.where(EventRow.feeds.contains(f"|{feed}|", autoescape=True))
    if since:
        query = query.where(EventRow.timestamp >= since)
    if until:
        query = query.where(EventRow.timestamp <= until)
    rows, total = page(db, query, limit, offset)
    return {"items": [event_row(r[0], reveal=actor.role != "viewer") for r in rows], "total": total}


@router.get("/events/{event_id}")
def event(event_id: Annotated[str, Field(max_length=40)], _: Analyst, db: Db) -> dict[str, Any]:
    row = db.get(EventRow, event_id)
    if row is None:
        raise NotFound("No such event")
    return event_row(row) | pick(row, "product", "fields", "ecs", "raw", "parser", "parser_version", "batch_id")


@router.get("/alerts")
def alerts(
    actor: Viewer,
    db: Db,
    origin: AnyOrigin = "",
    host: Filter = "",
    q: Filter = "",
    limit: Limit = 50,
    offset: Offset = 0,
) -> dict[str, Any]:
    query = select(AlertRow).order_by(AlertRow.timestamp.desc(), AlertRow.id)
    if actor.role == "viewer":
        query = query.where(AlertRow.data_origin == "synthetic")
    if origin:
        query = query.where(AlertRow.data_origin == origin)
    if host:
        query = query.where(AlertRow.host.icontains(host, autoescape=True))
    if q:
        query = query.where(telemetry.text_filter(AlertRow.rule_name, AlertRow.rule_ref, q))
    rows, total = page(db, query, limit, offset)
    return {"items": [pick(r[0], *ALERT) for r in rows], "total": total}


@router.get("/alerts/{alert_id}")
def alert(alert_id: Annotated[str, Field(max_length=40)], _: Analyst, db: Db) -> dict[str, Any]:
    row = db.get(AlertRow, alert_id)
    if row is None:
        raise NotFound("No such alert")
    return pick(row, *ALERT, "process_guid", "raw", "batch_id")


# --- Wazuh --------------------------------------------------------------------------------------


@router.get("/wazuh/status")
def wazuh_status(_: Analyst, settings: Config) -> dict[str, Any]:
    """Asks the indexer now. The address and the credentials are not part of the answer."""
    if not settings.wazuh_indexer_url:
        return {"configured": False, "reachable": False, "detail": "PTP_WAZUH_INDEXER_URL is not set"}
    try:
        with telemetry.wazuh_client(settings) as client:
            return {"configured": True, "reachable": True, "detail": "", **client.ping()}
    except OutboundError as exc:
        return {"configured": True, "reachable": False, "detail": str(exc)}


@router.get("/wazuh/agents")
def wazuh_agents(_: Analyst, settings: Config) -> list[dict[str, str]]:
    try:
        with telemetry.wazuh_client(settings) as client:
            return client.agents()
    except OutboundError as exc:
        raise UpstreamFailed(str(exc)) from exc


@router.post("/runs/{run_id}/wazuh", status_code=202)
def pull(run_id: Uuid, actor: Analyst, db: Db, settings: Config) -> dict[str, Any]:
    run: Run = runs.get(db, run_id)
    telemetry.check_wazuh(settings, run)
    return {"job": job_row(work.wazuh_later(db, actor, run))}
