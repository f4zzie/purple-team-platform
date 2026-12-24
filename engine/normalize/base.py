"""Shared pieces of the telemetry parsers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from engine.events import Alert, Event, host_key

MAX_RECORDS = 50_000
MAX_DEPTH = 40
MAX_ERRORS = 50


class ParseError(ValueError):
    """The whole input is unusable."""


@dataclass(slots=True)
class RecordError:
    record: int
    message: str


@dataclass(slots=True)
class ParseResult:
    events: list[Event] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    errors: list[RecordError] = field(default_factory=list)
    error_count: int = 0
    records: int = 0

    def fail(self, record: int, message: str) -> None:
        """Count every rejected record; keep the first messages."""
        self.error_count += 1
        if len(self.errors) < MAX_ERRORS:
            self.errors.append(RecordError(record, message))


def fingerprint(*parts: Any) -> str:
    text = "\x1f".join(p if isinstance(p, str) else json.dumps(p, sort_keys=True, default=str) for p in parts)
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]


def windows_event_id(host: str, channel: str, record_id: Any, when: datetime, raw: Any) -> str:
    """The same Windows event gets the same id whichever transport delivered it."""
    if record_id not in (None, "", 0, "0"):
        return "ev-" + fingerprint(host_key(host), channel.lower(), str(record_id), str(int(when.timestamp())))
    return "ev-" + fingerprint(host_key(host), channel.lower(), raw)


def iter_json(text: str) -> Iterator[tuple[int, Any, str | None]]:
    """Yield (record number, value, error) from a JSON array, one JSON object or JSON lines."""
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        raise ParseError("The input is empty")
    whole: Any = None
    is_whole = False
    try:
        whole = json.loads(stripped)
        is_whole = True
    except (json.JSONDecodeError, RecursionError):
        if stripped[0] == "[":
            raise ParseError("The input starts like a JSON array but is not valid JSON") from None
    if is_whole:
        records = whole if isinstance(whole, list) else _unwrap(whole)
        if len(records) > MAX_RECORDS:
            raise ParseError(f"More than {MAX_RECORDS} records in one input")
        for number, record in enumerate(records, 1):
            yield number, record, None
        return
    if not any(_is_object(line) for line in stripped.split("\n", 5)[:5]):
        yield from _iter_concatenated(stripped)
        return
    number = 0
    # Not splitlines(): that also breaks at characters like U+2028, which may stand inside a JSON text.
    for line in stripped.split("\n"):
        line = line.strip()
        if not line:
            continue
        number += 1
        if number > MAX_RECORDS:
            raise ParseError(f"More than {MAX_RECORDS} records in one input")
        try:
            yield number, json.loads(line), None
        except (json.JSONDecodeError, RecursionError) as exc:
            yield number, None, f"not valid JSON: {exc}"


def _is_object(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except (json.JSONDecodeError, RecursionError):
        return False


def _iter_concatenated(text: str) -> Iterator[tuple[int, Any, str | None]]:
    """Pretty-printed objects one after another, as evtx_dump writes them.

    There is no way to find the next record after damage, so the rest is reported as one error.
    """
    decoder = json.JSONDecoder()
    pos, number = 0, 0
    while pos < len(text):
        number += 1
        if number > MAX_RECORDS:
            raise ParseError(f"More than {MAX_RECORDS} records in one input")
        try:
            value, pos = decoder.raw_decode(text, pos)
        except (json.JSONDecodeError, RecursionError) as exc:
            if number == 1:
                raise ParseError(f"The input is not valid JSON: {exc}") from None
            yield number, None, f"not valid JSON from here on: {exc}"
            return
        yield number, value, None
        while pos < len(text) and text[pos] in " \t\r\n,":
            pos += 1


def _unwrap(value: Any) -> list[Any]:
    """Accept an OpenSearch response as well as a single record."""
    if isinstance(value, dict) and isinstance(value.get("hits"), dict):
        hits = value["hits"].get("hits")
        if isinstance(hits, list):
            return [h.get("_source") if isinstance(h, dict) else h for h in hits]
    return [value]


def check_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValueError(f"nested deeper than {MAX_DEPTH} levels")
    if isinstance(value, dict):
        for item in value.values():
            check_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            check_depth(item, depth + 1)


def dig(value: Any, path: str) -> Any:
    """Look up a dotted path; a literal dotted key wins over nesting."""
    if isinstance(value, dict):
        if path in value:
            return value[path]
        head, _, rest = path.partition(".")
        if rest and head in value:
            return dig(value[head], rest)
    return None


def to_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def clean(mapping: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in mapping.items() if v not in (None, "", [], {})}


def basename(path: Any) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    return path.replace("\\", "/").rstrip("/").split("/")[-1] or None
