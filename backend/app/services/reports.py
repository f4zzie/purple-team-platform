"""Reports as HTML, JSON and CSV. All three are rendered from one plain dictionary."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi.responses import Response
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app import __version__
from backend.app.models import AlertRow, EventRow, Run, RunAlert, RunEvent, Simulation, SuggestionRow, VerdictRow, now
from backend.app.services import campaigns, rules, runs, telemetry
from engine import attack
from engine.verdicts import CONCLUSIONS, Verdict

LABELS = {
    "PREVENTED": "Prevented",
    "DETECTED": "Detected",
    "DETECTED_LATE": "Detected late",
    "POSSIBLY_DETECTED": "Possibly detected (not confirmed)",
    "MISSED_NO_RULE": "Missed: no rule",
    "MISSED_RULE_FAILED": "Missed: rule failed",
    "MISSED_ALERT_NOT_RAISED": "Missed: alert not raised",
    "TELEMETRY_PARTIAL": "Telemetry partial",
    "TELEMETRY_MISSING": "Telemetry missing",
    "INSUFFICIENT_EVIDENCE": "Insufficient evidence",
    "EXECUTION_FAILED": "Ran, but failed",
    "NOT_EXECUTED": "Not executed",
}
EXECUTION = {
    "EXECUTED": "executed",
    "EXECUTION_FAILED": "started, but failed",
    "PREVENTED": "prevented by a security control",
    "NOT_EXECUTED": "not executed",
    "UNKNOWN": "unknown, the result was lost",
}
_TONE = {
    "PREVENTED": "good",
    "DETECTED": "good",
    "DETECTED_LATE": "warn",
    "POSSIBLY_DETECTED": "warn",
    "MISSED_NO_RULE": "bad",
    "MISSED_RULE_FAILED": "bad",
    "MISSED_ALERT_NOT_RAISED": "bad",
}
# The report is opened as its own document. It needs its inline style sheet and nothing else.
CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox allow-popups"


@dataclass(slots=True)
class Report:
    template: str
    filename: str
    data: dict[str, Any]
    header: list[str]
    rows: list[list[Any]]


def _time(value: Any) -> str:
    if value is None:
        return "-"
    moment = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _percent(value: float | None) -> str:
    return "not available" if value is None else f"{value * 100:.0f} %"


def _seconds(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f} s"


_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent.parent / "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_env.filters.update(time=_time, percent=_percent, seconds=_seconds)
_env.globals.update(labels=LABELS, execution=EXECUTION, tone=lambda v: _TONE.get(v, "none"))


def _base(title: str, origin: str) -> dict[str, Any]:
    return {
        "title": title,
        "data_origin": origin,
        "generated_at": now(),
        "platform_version": __version__,
        "attack_version": attack.version(),
    }


def run_report(db: Session, run_id: str) -> Report:
    run = runs.get(db, run_id)
    definition = runs.definition_of(db, run)
    verdicts = db.scalars(
        select(VerdictRow).where(VerdictRow.run_id == run_id).order_by(VerdictRow.expectation_id)
    ).all()
    used = {i for v in verdicts for i in v.detail["event_ids"]}
    events = [
        {
            "id": e.id,
            "timestamp": e.timestamp,
            "source": e.source,
            "categories": e.categories,
            "summary": rules.event_summary(telemetry.to_event(e)),
            "method": link.method,
            "confidence": link.confidence,
        }
        for e, link in db.execute(
            select(EventRow, RunEvent)
            .join(RunEvent, RunEvent.event_id == EventRow.id)
            .where(RunEvent.run_id == run_id)
            .order_by(EventRow.timestamp)
        )
        if e.id in used
    ]
    alerts = [
        {
            "id": a.id,
            "timestamp": a.timestamp,
            "rule_name": a.rule_name,
            "rule_ref": a.rule_ref,
            "severity": a.severity,
            "techniques": a.techniques,
            "role": role,
        }
        for a, role in db.execute(
            select(AlertRow, RunAlert.role)
            .join(RunAlert, RunAlert.alert_id == AlertRow.id)
            .where(RunAlert.run_id == run_id)
            .order_by(AlertRow.timestamp)
        )
    ]
    data = _base(f"Run report: {definition.name}", run.data_origin) | {
        "run": {
            "id": run.id,
            "host": run.host,
            "mode": run.mode,
            "status": run.status,
            "status_reason": run.status_reason,
            "execution": run.execution,
            "marker": run.marker,
            "started_at": run.started_at,
            "ended_at": run.ended_at,
            "clock_skew_seconds": run.clock_skew_seconds,
            "options": run.options,
            "created_by": run.created_by,
        },
        "simulation": {
            "id": definition.id,
            "name": definition.name,
            "technique": definition.technique,
            "technique_name": attack.name(definition.technique),
            "description": definition.description,
        },
        "verdicts": [_verdict(v) | v.detail for v in verdicts],
        "findings": run.findings,
        "events": events,
        "alerts": alerts,
        "suggestions": _suggestions(db, [run.id]),
    }
    return Report("run.html.j2", f"run-{run.id}", data, *_verdict_table([(run, v) for v in verdicts]))


def _verdict(v: VerdictRow) -> dict[str, Any]:
    names = (
        "run_id", "simulation_id", "technique", "expectation_id", "description", "verdict", "reason", "summary",
        "latency_seconds", "max_latency_seconds", "quality_score", "flags",
    )  # fmt: skip
    return {n: getattr(v, n) for n in names} | {
        "technique_name": attack.name(v.technique),
        "conclusion": CONCLUSIONS[Verdict(v.verdict)].value,
    }


def _suggestions(db: Session, run_ids: list[str]) -> list[dict[str, Any]]:
    query = (
        select(SuggestionRow, Simulation.name)
        .join(Run, Run.id == SuggestionRow.run_id)
        .join(Simulation, Simulation.id == Run.simulation_id)
        .where(SuggestionRow.run_id.in_(run_ids))
        .order_by(Run.started_at, SuggestionRow.position)
    )
    names = ("kind", "technique", "title", "rationale", "content", "status", "validation", "event_ids", "decided_by")
    return [{n: getattr(s, n) for n in names} | {"simulation": name} for s, name in db.execute(query)]


def _verdict_table(pairs: list[tuple[Run, VerdictRow]]) -> tuple[list[str], list[list[Any]]]:
    header = [
        "data_origin", "run_id", "simulation", "technique", "technique_name", "host", "started_at", "expectation",
        "execution", "conclusion", "verdict", "reason", "summary", "latency_seconds", "max_latency_seconds",
        "quality_score", "flags",
    ]  # fmt: skip
    rows = [
        [
            run.data_origin, run.id, v.simulation_id, v.technique, attack.name(v.technique), run.host,
            run.started_at.isoformat() if run.started_at else "", v.expectation_id, run.execution or "",
            CONCLUSIONS[Verdict(v.verdict)].value, v.verdict, v.reason, v.summary,
            v.latency_seconds, v.max_latency_seconds, v.quality_score, " ".join(v.flags),
        ]
        for run, v in pairs
    ]  # fmt: skip
    return header, rows


def campaign_report(db: Session, campaign_id: str) -> Report:
    campaign = campaigns.get(db, campaign_id)
    pairs = campaigns.verdict_rows(db, campaign_id)
    ids = list(dict.fromkeys(run.id for run, _ in pairs))
    names = {
        s.id: s.name
        for s in db.scalars(select(Simulation).where(Simulation.id.in_({r.simulation_id for r, _ in pairs})))
    }
    data = _base(f"Campaign report: {campaign.name}", campaign.data_origin) | {
        "campaign": {
            "id": campaign.id,
            "name": campaign.name,
            "description": campaign.description,
            "created_at": campaign.created_at,
            "created_by": campaign.created_by,
            "seed": campaign.seed,
            "runs": len(ids),
            "planned_runs": len(campaign.items),
        },
        "metrics": campaigns.metrics([v for _, v in pairs]),
        "verdicts": [
            _verdict(v) | {"host": run.host, "simulation": names.get(run.simulation_id, run.simulation_id)}
            for run, v in pairs
        ],
        "suggestions": _suggestions(db, ids),
    }
    return Report("campaign.html.j2", f"campaign-{campaign.id}", data, *_verdict_table(pairs))


def comparison_report(db: Session, before_id: str, after_id: str) -> Report:
    result = campaigns.compare(db, before_id, after_id)
    origin = campaigns.get(db, after_id).data_origin
    data = _base(f"Comparison: {result['before']['name']} and {result['after']['name']}", origin) | {
        "comparison": result
    }
    for item in result["items"]:
        item["technique_name"] = attack.name(item["technique"])
    header = [
        "data_origin", "simulation", "technique", "expectation", "change", "before_verdict", "after_verdict",
        "before_latency_seconds", "after_latency_seconds", "before_quality", "after_quality", "before_run", "after_run",
    ]  # fmt: skip
    rows = []
    for item in result["items"]:
        a, b = item["before"] or {}, item["after"] or {}
        rows.append(
            [
                origin, item["simulation_id"], item["technique"], item["expectation_id"], item["change"],
                a.get("verdict"), b.get("verdict"), a.get("latency_seconds"), b.get("latency_seconds"),
                a.get("quality_score"), b.get("quality_score"), a.get("run_id"), b.get("run_id"),
            ]
        )  # fmt: skip
    return Report("comparison.html.j2", f"comparison-{before_id[:8]}-{after_id[:8]}", data, header, rows)


# --- output -------------------------------------------------------------------------------------


def csv_cell(value: Any) -> Any:
    """A leading apostrophe stops spreadsheets from running text as a formula."""
    if value is None:
        return ""
    if isinstance(value, str) and value.lstrip(" ")[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + value
    return value


def to_csv(report: Report) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(report.header)
    writer.writerows([csv_cell(c) for c in row] for row in report.rows)
    return out.getvalue()


def to_json(report: Report) -> str:
    return json.dumps(report.data, ensure_ascii=False, indent=2, default=lambda v: v.isoformat())


def to_html(report: Report) -> str:
    return _env.get_template(report.template).render(report.data)


def render(report: Report, fmt: str, download: bool) -> Response:
    render_, media = {
        "html": (to_html, "text/html; charset=utf-8"),
        "json": (to_json, "application/json"),
        "csv": (to_csv, "text/csv; charset=utf-8"),
    }[fmt]
    # File names are built from ids only, never from text that users enter.
    kind = "attachment" if download or fmt == "csv" else "inline"
    headers = {"Content-Disposition": f'{kind}; filename="{report.filename}.{fmt}"'}
    if fmt == "html":
        headers["Content-Security-Policy"] = CSP
    return Response(render_(report), media_type=media, headers=headers)
