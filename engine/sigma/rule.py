"""Parse a Sigma rule into an evaluable object, or reject it with a precise reason."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from engine import attack, safeyaml
from engine.events import SEVERITIES, iter_scalars
from engine.sigma import condition as cond
from engine.sigma.errors import SigmaError, UnsupportedSigma
from engine.sigma.strings import StringValue, compile_regex, parse_string, regex_search

MAX_RULE_BYTES = 512 * 1024
MAX_VALUES = 20_000

LEVELS = SEVERITIES
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")

_STRING_MODS = {"contains", "startswith", "endswith", "windash", "wide", "utf16le", "utf16be", "utf16",
                "base64", "base64offset", "cased"}  # fmt: skip
_REGEX_FLAGS = {"i": "ignorecase", "ignorecase": "ignorecase", "m": "multiline", "multiline": "multiline",
                "s": "dotall", "dotall": "dotall"}  # fmt: skip
_COMPARE: dict[str, Callable[[float, float], bool]] = {
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
}
_UNSUPPORTED = {
    "expand": "placeholders (|expand) need an environment-specific value list",
    "minute": "timestamp-part modifiers",
    "hour": "timestamp-part modifiers",
    "day": "timestamp-part modifiers",
    "week": "timestamp-part modifiers",
    "month": "timestamp-part modifiers",
    "year": "timestamp-part modifiers",
}

Predicate = Callable[[Any], bool]


@dataclass(frozen=True, slots=True)
class Value:
    """One expected value and its predicate over a single (scalar) event value."""

    display: str
    test: Predicate
    kind: str  # string | number | bool | null | regex | cidr | compare | exists | fieldref
    ref: str | None = None
    ref_mode: tuple[bool, bool] = (False, False)  # fieldref: startswith, endswith
    cased: bool = False


@dataclass(frozen=True, slots=True)
class Item:
    """`Field|modifiers: values`. `field_name` is None for keywords."""

    field_name: str | None
    modifiers: tuple[str, ...]
    values: tuple[Value, ...]
    all_values: bool = False
    negated: bool = False

    @property
    def key(self) -> str:
        return "|".join([self.field_name or "", *self.modifiers]) if self.modifiers else self.field_name or "keyword"


@dataclass(frozen=True, slots=True)
class Selection:
    """Alternatives (OR) of item groups (AND)."""

    name: str
    groups: tuple[tuple[Item, ...], ...]


@dataclass(frozen=True, slots=True)
class LogSource:
    product: str | None = None
    category: str | None = None
    service: str | None = None

    def __str__(self) -> str:
        return "/".join(p or "*" for p in (self.product, self.category, self.service))


@dataclass(frozen=True, slots=True)
class SigmaRule:
    id: str
    title: str
    status: str
    level: str
    description: str
    author: str
    logsource: LogSource
    tags: tuple[str, ...]
    techniques: tuple[str, ...]
    selections: dict[str, Selection]
    conditions: tuple[cond.Node, ...]
    condition_texts: tuple[str, ...]
    references: tuple[str, ...] = ()
    falsepositives: tuple[str, ...] = ()
    license: str = ""
    digest: str = ""
    warnings: tuple[str, ...] = field(default=())

    @property
    def field_names(self) -> tuple[str, ...]:
        names = {
            item.field_name
            for selection in self.selections.values()
            for group in selection.groups
            for item in group
            if item.field_name
        }
        return tuple(sorted(names))


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def parse_rule(text: str) -> SigmaRule:
    """Parse and compile. Raises SigmaError (invalid) or UnsupportedSigma (valid, not implemented)."""
    try:
        doc = safeyaml.load(text, max_bytes=MAX_RULE_BYTES)
    except safeyaml.YamlError as exc:
        raise SigmaError(str(exc)) from exc
    if not isinstance(doc, dict):
        raise SigmaError("A Sigma rule must be a YAML mapping")
    for key, what in (
        ("correlation", "Correlation rules"),
        ("action", "Rule collections ('action:')"),
        ("filter", "Global filters"),
    ):
        if key in doc:
            raise UnsupportedSigma(f"{what} are not supported")
    title = doc.get("title")
    if not isinstance(title, str) or not title.strip():
        raise SigmaError("'title' is required")
    warnings: list[str] = []
    rule_id = _rule_id(doc.get("id"))
    level = str(doc.get("level") or "medium").lower()
    if "level" not in doc:
        warnings.append("No level given; treated as medium")
    if level not in LEVELS:
        raise SigmaError(f"Unknown level '{level}'")
    status = str(doc.get("status") or "experimental").lower()
    if status not in STATUSES:
        raise SigmaError(f"Unknown status '{status}'")
    selections, texts = _parse_detection(doc.get("detection"))
    conditions = tuple(cond.parse_condition(t, list(selections)) for t in texts)
    used = set().union(*(cond.referenced(c) for c in conditions))
    if unused := [n for n in selections if n not in used]:
        warnings.append(f"Selections not used by the condition: {', '.join(unused)}")
    tags = tuple(str(t) for t in _as_list(doc.get("tags"), "tags"))
    techniques: list[str] = []
    for tag in tags:
        match = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag.lower())
        if match:
            original = match[1].upper()
            current = attack.canonical(original)
            if current != original:
                warnings.append(f"{original} was replaced by {current} in ATT&CK {attack.version()}")
            if not attack.exists(current):
                warnings.append(f"{original} is not in ATT&CK {attack.version()}")
            if current not in techniques:
                techniques.append(current)
    if not techniques:
        warnings.append("No ATT&CK technique tag; the rule cannot count towards coverage")
    return SigmaRule(
        id=rule_id,
        title=title.strip(),
        status=status,
        level=level,
        description=str(doc.get("description") or "").strip(),
        author=str(doc.get("author") or ""),
        logsource=_logsource(doc.get("logsource")),
        tags=tags,
        techniques=tuple(techniques),
        selections=selections,
        conditions=conditions,
        condition_texts=tuple(texts),
        references=tuple(str(r) for r in _as_list(doc.get("references"), "references")),
        falsepositives=tuple(str(r) for r in _as_list(doc.get("falsepositives"), "falsepositives")),
        license=str(doc.get("license") or ""),
        digest=digest(text),
        warnings=tuple(warnings),
    )


def parse_detection_map(detection: dict[str, Any]) -> tuple[dict[str, Selection], tuple[cond.Node, ...]]:
    """Compile a bare detection section; simulations use it to describe expected telemetry."""
    selections, texts = _parse_detection(detection)
    return selections, tuple(cond.parse_condition(t, list(selections)) for t in texts)


def _rule_id(value: Any) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except ValueError as exc:
        raise SigmaError("'id' must be a UUID") from exc


def _as_list(value: Any, name: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        if any(isinstance(v, dict | list) for v in value):
            raise SigmaError(f"'{name}' must be a list of plain values")
        return value
    if isinstance(value, dict):
        raise SigmaError(f"'{name}' must be a list")
    return [value]


def _logsource(value: Any) -> LogSource:
    if not isinstance(value, dict):
        raise SigmaError("'logsource' is required and must be a mapping")
    parts = {}
    for key in ("product", "category", "service"):
        item = value.get(key)
        if item is not None and not isinstance(item, str):
            raise SigmaError(f"logsource.{key} must be text")
        parts[key] = item.lower() if item else None
    if not any(parts.values()):
        raise SigmaError("'logsource' needs at least one of product, category or service")
    return LogSource(**parts)


def _parse_detection(detection: Any) -> tuple[dict[str, Selection], list[str]]:
    if not isinstance(detection, dict):
        raise SigmaError("'detection' is required and must be a mapping")
    if "timeframe" in detection:
        raise UnsupportedSigma("'timeframe' belongs to aggregation rules, which are not supported")
    raw = detection.get("condition")
    given = raw if isinstance(raw, list) else [raw]
    texts = [t for t in given if isinstance(t, str) and t.strip()]
    if not texts or len(texts) != len(given):
        raise SigmaError("'detection.condition' is required and must be text or a list of texts")
    selections = {}
    for name, body in detection.items():
        if name == "condition":
            continue
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.\-]+", name):
            raise SigmaError(f"Invalid selection name '{name}'")
        selections[name] = _selection(name, body)
    if not selections:
        raise SigmaError("'detection' defines no selection")
    if sum(len(i.values) for s in selections.values() for g in s.groups for i in g) > MAX_VALUES:
        raise SigmaError(f"Rule holds more than {MAX_VALUES} values")
    return selections, texts


def _selection(name: str, body: Any) -> Selection:
    if isinstance(body, dict):
        return Selection(name, (_group(name, body),))
    if isinstance(body, list):
        if not body:
            raise SigmaError(f"Selection '{name}' is empty")
        groups: list[tuple[Item, ...]] = []
        for element in body:
            if isinstance(element, dict):
                groups.append(_group(name, element))
            elif isinstance(element, list):
                raise SigmaError(f"Selection '{name}' contains a nested list")
            else:
                groups.append((_item(None, [], [element]),))
        return Selection(name, tuple(groups))
    if body is None:
        raise SigmaError(f"Selection '{name}' is empty")
    return Selection(name, ((_item(None, [], [body]),),))


def _group(name: str, mapping: dict[Any, Any]) -> tuple[Item, ...]:
    if not mapping:
        raise SigmaError(f"Selection '{name}' is empty")
    items = []
    for key, value in mapping.items():
        if not isinstance(key, str):
            raise SigmaError(f"Field name '{key}' in selection '{name}' must be text")
        field_name, *modifiers = key.split("|")
        values = value if isinstance(value, list) else [value]
        if not values:
            raise SigmaError(f"'{key}' in selection '{name}' has an empty value list")
        if any(isinstance(v, dict | list) for v in values):
            raise SigmaError(f"'{key}' in selection '{name}' must hold plain values")
        items.append(_item(field_name or None, modifiers, values))
    return tuple(items)


def _item(field_name: str | None, modifiers: list[str], raw: list[Any]) -> Item:
    for mod in modifiers:
        if mod in _UNSUPPORTED:
            raise UnsupportedSigma(f"Modifier '|{mod}' is not supported: {_UNSUPPORTED[mod]}")
        if mod not in _STRING_MODS | set(_COMPARE) | set(_REGEX_FLAGS) | {
            "all",
            "neq",
            "re",
            "cidr",
            "exists",
            "fieldref",
        }:
            raise SigmaError(f"Unknown modifier '|{mod}'")
    if len(set(modifiers)) != len(modifiers):
        raise SigmaError(f"Modifier repeated in '{'|'.join([field_name or '', *modifiers])}'")
    chain = [m for m in modifiers if m not in ("all", "neq")]
    values = [v for r in raw for v in _values(field_name, chain, r)]
    return Item(field_name, tuple(modifiers), tuple(values), "all" in modifiers, "neq" in modifiers)


def _values(field_name: str | None, chain: list[str], raw: Any) -> list[Value]:
    if isinstance(raw, datetime | date):
        raw = raw.isoformat()
    label = "|".join([field_name or "", *chain])
    if "exists" in chain:
        if chain != ["exists"] or not isinstance(raw, bool) or field_name is None:
            raise SigmaError("'|exists' stands alone, on a field, with true or false")
        return [Value(str(raw).lower(), lambda _: raw, "exists")]
    if "re" in chain:
        return [_regex_value(chain, raw, label)]
    if any(m in _REGEX_FLAGS for m in chain):
        raise SigmaError(f"Regex flag without '|re' in '{label}'")
    if "cidr" in chain:
        return [_cidr_value(chain, raw, label)]
    if compare := [m for m in chain if m in _COMPARE]:
        if chain != compare or len(compare) != 1:
            raise SigmaError(f"Comparison modifiers cannot be combined in '{label}'")
        if isinstance(raw, bool) or not isinstance(raw, int | float):
            raise SigmaError(f"'{label}' needs a number")
        op, bound = _COMPARE[compare[0]], float(raw)

        def compare_test(value: Any) -> bool:
            number = to_number(value)
            return number is not None and op(number, bound)

        return [Value(f"{compare[0]} {raw}", compare_test, "compare")]
    if "fieldref" in chain:
        return [_fieldref_value(field_name, chain, raw, label)]
    if raw is None:
        if chain:
            raise SigmaError(f"'{label}' cannot be combined with null")
        if field_name is None:
            raise SigmaError("null needs a field")
        return [Value("null", lambda value: value is None, "null")]
    if isinstance(raw, bool | int | float):
        if chain:
            raise SigmaError(f"'{label}' needs text; quote the value {raw!r}")
        return [_plain_value(raw)]
    if not isinstance(raw, str):
        raise SigmaError(f"Unsupported value type {type(raw).__name__} in '{label}'")
    if field_name is None and not {"contains", "startswith", "endswith"} & set(chain):
        chain = [*chain, "contains"]  # a keyword may occur anywhere in the log entry
    return _string_values(chain, raw)


def _plain_value(raw: bool | int | float) -> Value:
    if isinstance(raw, bool):
        expected = str(raw).lower()
        return Value(expected, lambda value: scalar_text(value).lower() == expected, "bool")

    def equals(value: Any) -> bool:
        number = to_number(value)
        return number is not None and number == raw

    return Value(str(raw), equals, "number")


def _string_values(chain: list[str], raw: str) -> list[Value]:
    current = [StringValue(parse_string(raw))]
    for index, mod in enumerate(chain):
        if mod == "contains":
            current = [v.contains() for v in current]
        elif mod == "startswith":
            current = [v.startswith() for v in current]
        elif mod == "endswith":
            current = [v.endswith() for v in current]
        elif mod == "cased":
            current = [v.case_sensitive() for v in current]
        elif mod == "windash":
            current = [v.windash() for v in current]
        elif mod in ("wide", "utf16le"):
            current = [v.wide("utf-16le") for v in current]
        elif mod == "utf16be":
            current = [v.wide("utf-16be") for v in current]
        elif mod == "utf16":
            if not {"base64", "base64offset"} & set(chain[index + 1 :]):
                raise UnsupportedSigma("'|utf16' is only supported in front of a base64 modifier")
            current = [v.wide("utf-16le", bom=True) for v in current]
        elif mod == "base64":
            current = [v.base64() for v in current]
        elif mod == "base64offset":
            current = [o for v in current for o in v.base64offset()]
    if len(current) == 1:
        test = current[0].compile()
        return [Value(current[0].display(), lambda value: test(scalar_text(value)), "string")]
    tests = [v.compile() for v in current]
    # The offsets are alternatives of one value, also under |all.
    return [
        Value(
            " or ".join(v.display() for v in current),
            lambda value: any(t(scalar_text(value)) for t in tests),
            "string",
        )
    ]


def _regex_value(chain: list[str], raw: Any, label: str) -> Value:
    if chain[0] != "re" or any(m not in _REGEX_FLAGS for m in chain[1:]):
        raise SigmaError(f"'|re' may only be followed by the flags i, m and s in '{label}'")
    if not isinstance(raw, str):
        raise SigmaError(f"'{label}' needs a quoted regular expression")
    flags = {_REGEX_FLAGS[m]: True for m in chain[1:]}
    try:
        pattern = compile_regex(raw, **flags)
    except SigmaError as exc:
        raise UnsupportedSigma(f"{exc} (look-around and back-references are not supported)") from exc
    return Value(f"/{raw}/", lambda value: regex_search(pattern, scalar_text(value)), "regex")


def _cidr_value(chain: list[str], raw: Any, label: str) -> Value:
    if chain != ["cidr"]:
        raise SigmaError(f"'|cidr' cannot be combined in '{label}'")
    try:
        network = ipaddress.ip_network(str(raw), strict=True)
    except ValueError as exc:
        raise SigmaError(f"'{raw}' is not a network in CIDR notation: {exc}") from exc

    def inside(value: Any) -> bool:
        try:
            address = ipaddress.ip_address(scalar_text(value).strip().split("%")[0])
        except ValueError:
            return False
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped and network.version == 4:
            address = address.ipv4_mapped
        return address.version == network.version and address in network

    return Value(str(network), inside, "cidr")


def _fieldref_value(field_name: str | None, chain: list[str], raw: Any, label: str) -> Value:
    if field_name is None or not isinstance(raw, str) or not raw:
        raise SigmaError(f"'{label}' needs a field on both sides")
    rest = [m for m in chain if m != "fieldref"]
    if any(m not in ("startswith", "endswith", "contains", "cased") for m in rest):
        raise UnsupportedSigma(f"'{label}': fieldref combines only with startswith, endswith, contains and cased")
    if any(isinstance(p, str) is False for p in parse_string(raw)):
        raise SigmaError("A field reference must not contain wildcards")
    starts = "startswith" in rest or "contains" in rest
    ends = "endswith" in rest or "contains" in rest
    return Value(f"field {raw}", lambda _: False, "fieldref", raw, (starts, ends), "cased" in rest)


def to_number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float):
        return float(value)
    text = str(value).strip()
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", text):
        return float(int(text, 16))
    return float(text) if re.fullmatch(r"[+-]?\d{1,300}(\.\d{1,300})?", text, re.ASCII) else None


def scalar_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else str(value)


def keyword_texts(fields: dict[str, Any]) -> list[str]:
    return [scalar_text(v) for v in iter_scalars(fields)]
