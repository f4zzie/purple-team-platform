"""Normalised event and alert models shared by every engine module."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SEVERITIES = ("informational", "low", "medium", "high", "critical")
MARKER_RE = re.compile(r"ptp-[0-9a-f]{12}")


@dataclass(slots=True)
class Event:
    """One telemetry record.

    `fields` holds the source's own field names (which Sigma rules use); `ecs` holds the ECS-like
    view used by the platform; `raw` is the untouched record.
    """

    id: str
    timestamp: datetime
    host: str
    source: str
    product: str | None
    categories: tuple[str, ...]
    service: str | None
    fields: dict[str, Any]
    ecs: dict[str, Any] = field(default_factory=dict)
    raw: Any = None
    parser: str = ""
    parser_version: str = ""

    @property
    def process_guid(self) -> str | None:
        return _text(self.ecs.get("process.entity_id"))

    @property
    def parent_guid(self) -> str | None:
        return _text(self.ecs.get("process.parent.entity_id"))

    @property
    def pid(self) -> int | None:
        value = self.ecs.get("process.pid")
        return value if isinstance(value, int) else None

    @property
    def user(self) -> str | None:
        return _text(self.ecs.get("user.name"))


@dataclass(slots=True)
class Alert:
    """One alert raised by a SIEM (or by the synthetic SIEM)."""

    id: str
    timestamp: datetime
    host: str
    source: str
    rule_ref: str
    rule_name: str
    severity: str
    techniques: tuple[str, ...] = ()
    sigma_id: str | None = None
    event_ids: tuple[str, ...] = ()
    process_guid: str | None = None
    pid: int | None = None
    image: str | None = None
    user: str | None = None
    raw: Any = None

    @property
    def entity(self) -> str | None:
        """What the alert is about; used to recognise duplicates."""
        if self.process_guid:
            return f"process:{self.process_guid.lower()}"
        if self.pid is not None:
            return f"pid:{self.pid}"
        if self.event_ids:
            return f"event:{self.event_ids[0]}"
        if self.image or self.user:
            return f"image:{(self.image or '').lower()}|user:{(self.user or '').lower()}"
        return None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def iter_scalars(value: Any, depth: int = 0) -> Iterator[Any]:
    """Every scalar inside a nested structure."""
    if depth > 20:
        return
    if isinstance(value, dict):
        for item in value.values():
            yield from iter_scalars(item, depth + 1)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from iter_scalars(item, depth + 1)
    elif value is not None:
        yield value


def markers_in(value: Any) -> set[str]:
    """Run markers (`ptp-` + 12 hex digits) that occur anywhere in the value."""
    found: set[str] = set()
    for scalar in iter_scalars(value):
        if isinstance(scalar, str) and "ptp-" in scalar.lower():
            found.update(MARKER_RE.findall(scalar.lower()))
    return found


def host_key(name: str | None) -> str:
    """Host names compare without case and without the DNS suffix; IP addresses compare whole."""
    text = (name or "").strip().lower().rstrip(".")
    if re.fullmatch(r"[0-9.]+|[0-9a-f:]*:[0-9a-f:.]*", text):
        return text
    return text.split(".")[0]


def parse_time(value: Any) -> datetime:
    """Parse the timestamp notations used by the supported sources into aware UTC datetimes.

    A value without an offset is taken as UTC, which is what Sysmon's UtcTime means.
    """
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, bool) or value is None:
        raise ValueError(f"not a timestamp: {value!r}")
    if isinstance(value, int | float):
        seconds = value / 1000 if abs(value) > 1e11 else value
        try:
            return datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"timestamp out of range: {value!r}") from exc
    text = str(value).strip()
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", text):
        return parse_time(float(text))
    # datetime.fromisoformat accepts at most microseconds; Windows writes 100 ns ticks.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"not a timestamp: {value!r}") from exc
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
