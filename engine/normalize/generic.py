"""Any JSON source, described by a mapping."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from engine import attack
from engine.events import SEVERITIES, Alert, Event, parse_time
from engine.normalize.base import ParseError, ParseResult, check_depth, clean, dig, fingerprint, iter_json

VERSION = "1.0"
_KEYS = {"timestamp", "host", "product", "category", "service", "fields", "ecs", "alert"}
_ALERT_KEYS = {"rule_id", "rule_name", "severity", "techniques", "sigma_id"}


@dataclass(slots=True)
class Mapping:
    """`timestamp`, `host` and `fields` are dotted paths into the record.

    `fields` maps Sigma field names to paths; without it, the record's own top-level keys are used.
    With `alert`, each record is an alert that carries its event.
    """

    timestamp: str = "@timestamp"
    host: str = "host.name"
    product: str | None = None
    category: str | None = None
    service: str | None = None
    fields: dict[str, str] = field(default_factory=dict)
    ecs: dict[str, str] = field(default_factory=dict)
    alert: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: Any) -> Mapping:
        if not isinstance(value, dict):
            raise ParseError("The mapping must be an object")
        if unknown := set(value) - _KEYS:
            raise ParseError(f"Unknown mapping keys: {', '.join(sorted(map(str, unknown)))}")
        for key in ("timestamp", "host", "product", "category", "service"):
            if key in value and not isinstance(value[key], str):
                raise ParseError(f"Mapping '{key}' must be text")
        for key in ("fields", "ecs", "alert"):
            sub = value.get(key, {})
            if not isinstance(sub, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in sub.items()):
                raise ParseError(f"Mapping '{key}' must map names to paths")
        alert = value.get("alert", {})
        if unknown := set(alert) - _ALERT_KEYS:
            raise ParseError(f"Unknown alert mapping keys: {', '.join(sorted(unknown))}")
        if alert and "rule_id" not in alert:
            raise ParseError("An alert mapping needs 'rule_id'")
        lowered = {k: v.lower() for k, v in value.items() if k in ("product", "category", "service")}
        return cls(**{**value, **lowered})


def parse(text: str, mapping: Mapping) -> ParseResult:
    result = ParseResult()
    for number, value, error in iter_json(text):
        result.records += 1
        if error:
            result.fail(number, error)
            continue
        try:
            check_depth(value)
            event = _event(value, mapping)
            alert = _alert(value, mapping, event)
        except ValueError as exc:
            result.fail(number, str(exc))
            continue
        result.events.append(event)
        if alert is not None:
            result.alerts.append(alert)
    return result


def _event(value: Any, mapping: Mapping) -> Event:
    if not isinstance(value, dict):
        raise ValueError("record is not a JSON object")
    host = dig(value, mapping.host)
    if not isinstance(host, str) or not host.strip():
        raise ValueError(f"no host at '{mapping.host}'")
    stamp = dig(value, mapping.timestamp)
    if stamp is None:
        raise ValueError(f"no timestamp at '{mapping.timestamp}'")
    fields = dict(value)
    for name, path in mapping.fields.items():
        found = dig(value, path)
        if found is not None:
            fields[name] = found
    ecs = {name: dig(value, path) for name, path in mapping.ecs.items()}
    return Event(
        id="ev-" + fingerprint("generic", host, value),
        timestamp=parse_time(stamp),
        host=host.strip(),
        source="generic",
        product=mapping.product,
        categories=(mapping.category,) if mapping.category else (),
        service=mapping.service,
        fields=fields,
        ecs=clean({"host.name": host.strip(), **ecs}),
        raw=value,
        parser="generic",
        parser_version=VERSION,
    )


def _alert(value: Any, mapping: Mapping, event: Event) -> Alert | None:
    if not mapping.alert:
        return None
    rule_id = dig(value, mapping.alert["rule_id"])
    if rule_id is None:
        raise ValueError(f"no alert rule id at '{mapping.alert['rule_id']}'")
    level = str(dig(value, mapping.alert.get("severity", "")) or "medium").lower()
    if level not in SEVERITIES:
        raise ValueError(f"unknown severity '{level}'; expected one of {', '.join(SEVERITIES)}")
    tags = dig(value, mapping.alert.get("techniques", "")) or []
    tags = tags if isinstance(tags, list) else [tags]
    sigma_id = dig(value, mapping.alert.get("sigma_id", ""))
    return Alert(
        id="al-" + fingerprint("generic", str(rule_id), event.id),
        timestamp=event.timestamp,
        host=event.host,
        source="generic",
        rule_ref=f"generic:{rule_id}",
        rule_name=str(dig(value, mapping.alert.get("rule_name", "")) or rule_id),
        severity=level,
        techniques=tuple(dict.fromkeys(attack.canonical(str(t)) for t in tags)),
        sigma_id=str(sigma_id) if sigma_id else None,
        event_ids=(event.id,),
        process_guid=event.process_guid,
        pid=event.pid,
        image=event.ecs.get("process.executable"),
        user=event.user,
        raw=value,
    )
