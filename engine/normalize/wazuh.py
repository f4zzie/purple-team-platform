"""Wazuh `alerts.json` / `archives.json` lines and indexer documents, of Wazuh 4.x and 5.x.

An alert record carries the event that caused it, so one record yields an Alert and an Event. The
event id is computed from the Windows record number, which makes it identical to the id the same event
gets when it is also ingested from winlogbeat.

Wazuh 5.x writes events and findings in the Wazuh Common Schema (`wazuh.agent`, `wazuh.integration`,
`wazuh.rule`, `@timestamp`). A finding is a copy of its event with the rule added, and both carry the event's
`wazuh.event.id`, so they become the same Event. Audit records are read again from `event.original`, exactly as
4.x's `full_log`, so both versions give the same fields, the kernel's time and the refusals of AppArmor.
"""

from __future__ import annotations

import re
from typing import Any

from engine import attack
from engine.events import Alert, Event, parse_time
from engine.normalize import auditd, windows
from engine.normalize.base import (
    ParseResult,
    basename,
    check_depth,
    clean,
    dig,
    fingerprint,
    iter_json,
    to_int,
)

VERSION = "1.2"

# Wazuh writes alerts from this level on (log_alert_level). Archives also show rules below it, which raised nothing.
ALERT_LEVEL = 3
# Records in which the kernel or a policy daemon says that something was refused.
_REFUSALS = ("AVC", "USER_AVC", "FANOTIFY")


def severity(level: int) -> str:
    """Wazuh's own dashboard bands: 0-6 low, 7-11 medium, 12-14 high, 15+ critical; 0-3 is noise."""
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    return "low" if level >= 4 else "informational"


# The severities of a Wazuh 5.x rule are already the platform's own.
_LEVELS = ("informational", "low", "medium", "high", "critical")


def is_wazuh(value: Any) -> bool:
    return is_common_schema(value) or (
        isinstance(value, dict)
        and isinstance(value.get("agent"), dict)
        and (isinstance(value.get("rule"), dict) or "full_log" in value or "decoder" in value)
    )


def is_common_schema(value: Any) -> bool:
    """A Wazuh 5.x event or finding."""
    return (
        isinstance(value, dict)
        and isinstance(value.get("wazuh"), dict)
        and isinstance(value["wazuh"].get("agent"), dict)
        and "@timestamp" in value
    )


def parse(text: str) -> ParseResult:
    result = ParseResult()
    for number, value, error in iter_json(text):
        result.records += 1
        if error:
            result.fail(number, error)
            continue
        try:
            check_depth(value)
            event, alert = normalise(value)
        except ValueError as exc:
            result.fail(number, str(exc))
            continue
        result.events.append(event)
        if alert is not None:
            result.alerts.append(alert)
    return result


def unescape(value: Any) -> Any:
    r"""Undo the extra escaping level Wazuh leaves in Windows event data.

    `C:\\Windows` (two characters each) becomes `C:\Windows`. It is applied only when every
    backslash in the text is part of an escape pair, so unescaped values stay as they are.
    """
    if not isinstance(value, str) or "\\" not in value:
        return value
    if re.fullmatch(r'(?:[^\\]|\\[\\"])*', value) is None:
        return value
    return re.sub(r'\\([\\"])', r"\1", value)


def normalise(value: Any) -> tuple[Event, Alert | None]:
    if not is_wazuh(value):
        raise ValueError("record is not a Wazuh alert or archive entry (no 'agent' with 'rule' or 'full_log')")
    if is_common_schema(value):
        return _common(value)
    when = parse_time(value.get("timestamp") or value.get("@timestamp"))
    agent = value["agent"]
    agent_name = str(agent.get("name") or "")
    raw_data = value.get("data")
    data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
    win = data.get("win")
    if isinstance(win, dict) and isinstance(win.get("system"), dict):
        event = _windows_event(win, value, agent_name)
    elif isinstance(data.get("audit"), dict):
        event = _audit_event(data["audit"], value, agent_name, when)
    else:
        event = _other_event(data, value, agent_name, when)
    return event, _alert(value, event, when)


def _windows_event(win: dict[str, Any], value: dict[str, Any], agent_name: str) -> Event:
    system = win["system"]
    event_id = to_int(system.get("eventID"))
    if event_id is None:
        raise ValueError("data.win.system.eventID is missing")
    body = win.get("eventdata")
    data = {k[:1].upper() + k[1:]: unescape(v) for k, v in body.items()} if isinstance(body, dict) else {}
    record = windows.Record(
        event_id=event_id,
        channel=str(system.get("channel") or ""),
        provider=str(system.get("providerName") or ""),
        computer=str(system.get("computer") or agent_name),
        timestamp=parse_time(system.get("systemTime") or value.get("timestamp")),
        record_id=system.get("eventRecordID"),
        data=data,
        level=system.get("level"),
    )
    event = windows.normalise(record, value, source="wazuh")
    event.parser, event.parser_version = "wazuh", VERSION
    return event


def _common(value: dict[str, Any]) -> tuple[Event, Alert | None]:
    """A Wazuh 5.x document of the indexer's events or findings."""
    when = parse_time(value["@timestamp"])
    host = str(dig(value, "wazuh.agent.name") or dig(value, "host.name") or "")
    original = dig(value, "event.original")
    if isinstance(original, str) and original.startswith("type=") and " msg=audit(" in original:
        audit = {"cwd": dig(value, "process.working_directory")}
        event = _audit_event(audit, value, host, when, full_log=original)
    else:
        event = _common_other(value, host, when)
    return event, _finding(value, event, when)


def _common_other(value: dict[str, Any], host: str, when: Any) -> Event:
    """Any other source: the schema's own fields, which are named as in ECS."""
    flat = {k: v for k, v in _flatten(value).items() if not k.startswith(("wazuh.", "event.original"))}
    integration = str(dig(value, "wazuh.integration.name") or "")
    os_type = str(dig(value, "wazuh.agent.host.os.type") or "").lower()
    return _event(
        value,
        host,
        when,
        product=os_type if os_type in ("linux", "windows", "macos") else None,
        service=integration or None,
        categories=(),
        fields=clean(flat | {"message": dig(value, "event.original"), "integration": integration}),
        ecs=clean(flat | {"message": dig(value, "message") or dig(value, "event.original")}),
    )


def _flatten(value: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(value, dict):
        for key, inner in value.items():
            out |= _flatten(inner, f"{prefix}{key}.")
    elif prefix:
        out[prefix[:-1]] = value
    return out


def _finding(value: dict[str, Any], event: Event, when: Any) -> Alert | None:
    rule = dig(value, "wazuh.rule")
    if not isinstance(rule, dict) or rule.get("id") is None:
        return None
    ids: list[Any] = []
    for kind in ("technique", "subtechnique"):
        found = dig(rule, f"mitre.{kind}.id")
        ids += found if isinstance(found, list) else [found] if found else []
    techniques = tuple(dict.fromkeys(attack.canonical(str(t)) for t in ids))
    level = str(rule.get("level") or "").lower()
    return Alert(
        id="al-" + fingerprint("wazuh", str(rule["id"]), event.id, when.isoformat()),
        timestamp=when,
        host=event.host,
        source="wazuh",
        rule_ref=f"wazuh:{rule['id']}",
        rule_name=str(rule.get("title") or f"Wazuh rule {rule['id']}"),
        severity=level if level in _LEVELS else "low",
        techniques=techniques,
        event_ids=(event.id,),
        process_guid=event.process_guid,
        pid=event.pid,
        image=event.ecs.get("process.executable"),
        user=event.user,
        raw=value,
    )


def _audit_event(
    audit: dict[str, Any], value: dict[str, Any], agent_name: str, when: Any, *, full_log: str | None = None
) -> Event:
    execve = audit.get("execve")
    args = execve if isinstance(execve, dict) else {}
    ordered = [str(args[k]) for k in sorted(args, key=lambda k: to_int(k[1:]) or 0) if re.fullmatch(r"a\d+", k)]
    fields: dict[str, Any] = {k: v for k, v in audit.items() if not isinstance(v, dict | list)}
    fields |= args
    # Wazuh passes on only some fields, and not those of a refusal. The original records are in full_log.
    login = audit
    records = auditd.split_event(str(value.get("full_log") if full_log is None else full_log))
    for kind, seconds, found in records:
        when = parse_time(seconds)  # Wazuh's own time is that of the analysis, often seconds later
        if kind == "SYSCALL":
            fields = fields | found
            login = found
        elif kind == "EXECVE":
            ordered = [str(found[f"a{i}"]) for i in range(to_int(found.get("argc")) or 0) if f"a{i}" in found]
            fields |= found
    for kind, _, found in records:  # last, so that nothing hides what was refused
        if kind in _REFUSALS:
            fields |= found | {"type": kind}
    exe = login.get("exe")
    return _event(
        value,
        agent_name,
        when,
        product="linux",
        service="auditd",
        categories=("process_creation",) if ordered else (),
        fields=fields,
        ecs={
            "process.executable": exe,
            "process.name": basename(exe),
            "process.command_line": " ".join(ordered) or audit.get("command"),
            "process.pid": to_int(login.get("pid")),
            "process.parent.pid": to_int(login.get("ppid")),
            "process.working_directory": audit.get("cwd"),
            "user.id": auditd.user_of(login),
        },
    )


def _other_event(data: dict[str, Any], value: dict[str, Any], agent_name: str, when: Any) -> Event:
    decoder = str(dig(value, "decoder.name") or "")
    location = str(value.get("location") or "")
    service = {"sshd": "sshd", "sudo": "sudo", "pam": "auth", "su": "auth"}.get(decoder)
    fields = dict(data) | {"message": value.get("full_log"), "decoder": decoder}
    return _event(
        value,
        agent_name,
        when,
        product="linux" if service or location.startswith("/var/log") else None,
        service=service,
        categories=(),
        fields=clean(fields),
        ecs={
            "message": value.get("full_log"),
            "source.ip": data.get("srcip"),
            "user.name": data.get("dstuser") or data.get("srcuser"),
        },
    )


def _event(
    value: dict[str, Any],
    host: str,
    when: Any,
    *,
    product: str | None,
    service: str | None,
    categories: tuple[str, ...],
    fields: dict[str, Any],
    ecs: dict[str, Any],
) -> Event:
    if not host:
        raise ValueError("agent.name is missing")
    return Event(
        id="ev-" + fingerprint("wazuh", host, *_identity(value)),
        timestamp=when,
        host=host,
        source="wazuh",
        product=product,
        categories=categories,
        service=service,
        fields=fields,
        ecs=clean({"host.name": host, **ecs}),
        raw=value,
        parser="wazuh",
        parser_version=VERSION,
    )


def _identity(value: dict[str, Any]) -> tuple[Any, ...]:
    """What the alert and the archive record of one event have in common.

    Wazuh's `id` is not among it: it is a position in the alert file. Archive records that raised no alert share
    the id of their neighbours, and the two records of one event can have different ones. Wazuh 5.x gives each
    event an id of its own, which its findings repeat.
    """
    if is_common_schema(value) and (event_id := dig(value, "wazuh.event.id")):
        return ("wazuh-5", str(event_id))
    content = value.get("full_log") or value.get("data") or {k: v for k, v in value.items() if k != "id"}
    return str(value.get("timestamp") or value.get("@timestamp")), str(value.get("location") or ""), content


def _alert(value: dict[str, Any], event: Event, when: Any) -> Alert | None:
    rule = value.get("rule")
    if not isinstance(rule, dict) or rule.get("id") is None:
        return None
    level = to_int(rule.get("level")) or 0
    if level < ALERT_LEVEL:
        return None
    mitre = rule.get("mitre")
    ids = mitre.get("id") if isinstance(mitre, dict) else None
    ids = ids if isinstance(ids, list) else [ids] if ids else []
    techniques = tuple(dict.fromkeys(attack.canonical(str(t)) for t in ids))
    user = event.user
    return Alert(
        id="al-" + fingerprint("wazuh", str(rule["id"]), event.id, when.isoformat()),
        timestamp=when,
        host=event.host,
        source="wazuh",
        rule_ref=f"wazuh:{rule['id']}",
        rule_name=str(rule.get("description") or f"Wazuh rule {rule['id']}"),
        severity=severity(level),
        techniques=techniques,
        event_ids=(event.id,),
        process_guid=event.process_guid,
        pid=event.pid,
        image=event.ecs.get("process.executable"),
        user=user,
        raw=value,
    )
