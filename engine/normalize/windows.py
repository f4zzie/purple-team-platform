"""Windows event records: Sysmon, Security, System, PowerShell and the other channels Sigma knows.

Three transports carry the same record: winlogbeat JSON, `evtx_dump` JSON and event XML (also
written by Sysmon for Linux). All are reduced to `Record` and normalised once.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import ParseError as XmlSyntaxError
from defusedxml.ElementTree import fromstring

from engine.events import Event, parse_time
from engine.normalize.base import (
    MAX_RECORDS,
    ParseError,
    ParseResult,
    basename,
    check_depth,
    clean,
    dig,
    iter_json,
    to_int,
    windows_event_id,
)

VERSION = "1.0"

SYSMON_CATEGORIES: dict[int, tuple[str, ...]] = {
    1: ("process_creation",),
    2: ("file_change",),
    3: ("network_connection",),
    4: ("sysmon_status",),
    5: ("process_termination",),
    6: ("driver_load",),
    7: ("image_load",),
    8: ("create_remote_thread",),
    9: ("raw_access_thread",),
    10: ("process_access",),
    11: ("file_event",),
    12: ("registry_event", "registry_add", "registry_delete"),
    13: ("registry_event", "registry_set"),
    14: ("registry_event", "registry_rename"),
    15: ("create_stream_hash",),
    16: ("sysmon_status",),
    17: ("pipe_created",),
    18: ("pipe_created",),
    19: ("wmi_event",),
    20: ("wmi_event",),
    21: ("wmi_event",),
    22: ("dns_query",),
    23: ("file_delete",),
    24: ("clipboard_capture",),
    25: ("process_tampering",),
    26: ("file_delete",),
    27: ("file_block",),
    28: ("file_block",),
    29: ("file_executable_detected",),
    255: ("sysmon_error",),
}

_SERVICES = {
    "security": "security",
    "system": "system",
    "application": "application",
    "microsoft-windows-sysmon/operational": "sysmon",
    "linux-sysmon/operational": "sysmon",
    "microsoft-windows-powershell/operational": "powershell",
    "powershellcore/operational": "powershell",
    "windows powershell": "powershell-classic",
    "microsoft-windows-windows defender/operational": "windefend",
    "microsoft-windows-taskscheduler/operational": "taskscheduler",
    "microsoft-windows-wmi-activity/operational": "wmi",
    "microsoft-windows-dns-client/operational": "dns-client",
    "microsoft-windows-dns client events/operational": "dns-client",
    "dns server": "dns-server",
    "microsoft-windows-ntlm/operational": "ntlm",
    "microsoft-windows-bits-client/operational": "bits-client",
    "microsoft-windows-codeintegrity/operational": "codeintegrity-operational",
    "microsoft-windows-windows firewall with advanced security/firewall": "firewall-as",
    "microsoft-windows-applocker/exe and dll": "applocker",
    "microsoft-windows-applocker/msi and script": "applocker",
    "microsoft-windows-applocker/packaged app-deployment": "applocker",
    "microsoft-windows-applocker/packaged app-execution": "applocker",
    "microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager",
    "microsoft-windows-smbclient/security": "smbclient-security",
    "microsoft-windows-smbclient/connectivity": "smbclient-connectivity",
    "microsoft-windows-appmodel-runtime/admin": "appmodel-runtime",
    "microsoft-windows-appxdeploymentserver/operational": "appxdeployment-server",
    "microsoft-windows-appxpackaging/operational": "appxpackaging-om",
    "microsoft-windows-lsa/operational": "lsa-server",
    "microsoft-windows-driverframeworks-usermode/operational": "driver-framework",
    "microsoft-windows-security-mitigations/kernel mode": "security-mitigations",
    "microsoft-windows-security-mitigations/user mode": "security-mitigations",
    "microsoft-windows-diagnosis-scripted/operational": "diagnosis-scripted",
    "microsoft-windows-shell-core/operational": "shell-core",
    "microsoft-windows-capi2/operational": "capi2",
    "openssh/operational": "openssh",
}

_BUILTIN_CATEGORIES: dict[tuple[str, int], tuple[str, ...]] = {
    ("security", 4688): ("process_creation",),
    ("security", 5156): ("network_connection",),
    ("powershell", 4103): ("ps_module",),
    ("powershell", 4104): ("ps_script",),
    ("powershell-classic", 400): ("ps_classic_start",),
    ("powershell-classic", 600): ("ps_classic_provider_start",),
    ("powershell-classic", 800): ("ps_classic_script",),
}


@dataclass(slots=True)
class Record:
    event_id: int
    channel: str
    provider: str
    computer: str
    timestamp: datetime
    record_id: Any
    data: dict[str, Any]
    level: Any = None
    writer_pid: int | None = None  # System/Execution@ProcessID: the process that wrote the record


def is_windows_record(value: Any) -> bool:
    return isinstance(value, dict) and (
        isinstance(value.get("winlog"), dict)
        or (isinstance(value.get("Event"), dict) and isinstance(value["Event"].get("System"), dict))
    )


def parse(text: str) -> ParseResult:
    """Parse event XML or JSON (winlogbeat or evtx_dump layout)."""
    head = text.lstrip("\ufeff \t\r\n")[:1]
    if not head:
        raise ParseError("The input is empty")
    return _parse_xml(text) if head == "<" else _parse_json(text)


def _parse_json(text: str) -> ParseResult:
    result = ParseResult()
    for number, value, error in iter_json(text):
        result.records += 1
        if error:
            result.fail(number, error)
            continue
        try:
            check_depth(value)
            result.events.append(normalise(from_json(value), value))
        except ValueError as exc:
            result.fail(number, str(exc))
    return result


def from_json(value: Any) -> Record:
    if not isinstance(value, dict):
        raise ValueError("record is not a JSON object")
    if isinstance(value.get("winlog"), dict):
        return _from_winlogbeat(value)
    event = value.get("Event")
    if isinstance(event, dict) and isinstance(event.get("System"), dict):
        return _from_evtx_dump(event)
    raise ValueError("record is neither winlogbeat nor evtx_dump JSON (no 'winlog' or 'Event.System')")


def _from_winlogbeat(value: dict[str, Any]) -> Record:
    log = value["winlog"]
    event_id = to_int(log.get("event_id")) or to_int(dig(value, "event.code"))
    if event_id is None:
        raise ValueError("winlog.event_id is missing")
    data = log.get("event_data") if isinstance(log.get("event_data"), dict) else {}
    user_data = log.get("user_data") if isinstance(log.get("user_data"), dict) else {}
    computer = log.get("computer_name") or dig(value, "host.name") or dig(value, "agent.hostname")
    return Record(
        event_id=event_id,
        channel=str(log.get("channel") or ""),
        provider=str(log.get("provider_name") or ""),
        computer=_host(computer),
        timestamp=parse_time(value.get("@timestamp")),
        record_id=log.get("record_id"),
        data={**user_data, **data},
        level=dig(value, "log.level"),
        writer_pid=to_int(dig(log, "process.pid")),
    )


def _attr(node: Any, name: str) -> Any:
    if isinstance(node, dict):
        attributes = node.get("#attributes")
        if isinstance(attributes, dict):
            return attributes.get(name)
    return None


def _scalar(node: Any) -> Any:
    return node.get("#text") if isinstance(node, dict) else node


def _from_evtx_dump(event: dict[str, Any]) -> Record:
    system = event["System"]
    event_id = to_int(_scalar(system.get("EventID")))
    if event_id is None:
        raise ValueError("System.EventID is missing")
    data: dict[str, Any] = {}
    body = event.get("EventData")
    if isinstance(body, dict):
        for key, value in body.items():
            if key == "#attributes":
                continue
            if key == "Data" and isinstance(value, dict):
                value = value.get("#text")
            data[key] = value
    user_data = event.get("UserData")
    if isinstance(user_data, dict):
        for key, value in user_data.items():
            if key != "#attributes" and isinstance(value, dict):
                data.update({k: v for k, v in value.items() if k != "#attributes"})
    return Record(
        event_id=event_id,
        channel=str(system.get("Channel") or ""),
        provider=str(_attr(system.get("Provider"), "Name") or ""),
        computer=_host(system.get("Computer")),
        timestamp=parse_time(_attr(system.get("TimeCreated"), "SystemTime")),
        record_id=system.get("EventRecordID"),
        data=data,
        level=system.get("Level"),
        writer_pid=to_int(_attr(system.get("Execution"), "ProcessID")),
    )


def _host(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("the record names no computer")
    return value.strip()


# --- XML ----------------------------------------------------------------------------------------

_EVENT_START = re.compile(r"<Event[\s>]")


def _event_blocks(text: str) -> Iterator[str]:
    """Linear scan; a lazy regular expression would be quadratic on unterminated input."""
    pos = 0
    while (start := _EVENT_START.search(text, pos)) is not None:
        end = text.find("</Event>", start.start())
        if end < 0:
            return
        pos = end + len("</Event>")
        yield text[start.start() : pos]


def _parse_xml(text: str) -> ParseResult:
    """Each `<Event>` is parsed on its own, so one damaged record does not lose the file."""
    if re.search(r"<!(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ParseError("XML with a DTD or entities is not accepted")
    result = ParseResult()
    for number, block in enumerate(_event_blocks(text), 1):
        if number > MAX_RECORDS:
            raise ParseError(f"More than {MAX_RECORDS} records in one input")
        result.records += 1
        try:
            root = fromstring(block, forbid_dtd=True)
            result.events.append(normalise(_from_xml(root), {"xml": block}))
        except (XmlSyntaxError, DefusedXmlException) as exc:
            result.fail(number, f"not valid XML: {exc}")
        except ValueError as exc:
            result.fail(number, str(exc))
    if not result.records:
        raise ParseError("The XML contains no <Event> element")
    return result


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(node: Element, name: str) -> Element | None:
    return next((c for c in node if _local(c.tag) == name), None)


def _from_xml(root: Element) -> Record:
    system = _child(root, "System")
    if system is None:
        raise ValueError("the event has no <System> element")

    def text(name: str) -> str | None:
        node = _child(system, name)
        return node.text if node is not None else None

    event_id = to_int(text("EventID"))
    if event_id is None:
        raise ValueError("System/EventID is missing")
    data: dict[str, Any] = {}
    body = _child(root, "EventData")
    unnamed: list[str] = []
    for node in body if body is not None else ():
        name = node.get("Name")
        if name:
            data[name] = node.text or ""
        elif _local(node.tag) == "Data" and node.text:
            unnamed.append(node.text)
    if unnamed:
        data["Data"] = unnamed if len(unnamed) > 1 else unnamed[0]
    user_data = _child(root, "UserData")
    for wrapper in user_data if user_data is not None else ():
        for node in wrapper:
            data[_local(node.tag)] = node.text or ""
    provider, created = _child(system, "Provider"), _child(system, "TimeCreated")
    execution = _child(system, "Execution")
    return Record(
        event_id=event_id,
        channel=text("Channel") or "",
        provider=(provider.get("Name") if provider is not None else None) or "",
        computer=_host(text("Computer")),
        timestamp=parse_time(created.get("SystemTime") if created is not None else None),
        record_id=text("EventRecordID"),
        data=data,
        level=text("Level"),
        writer_pid=to_int(execution.get("ProcessID")) if execution is not None else None,
    )


# --- normalisation ------------------------------------------------------------------------------


def normalise(record: Record, raw: Any, *, source: str | None = None) -> Event:
    linux = record.provider.lower() == "linux-sysmon" or record.channel.lower().startswith("linux-sysmon")
    service = _SERVICES.get(record.channel.lower())
    if service is None and record.provider.lower() in ("microsoft-windows-sysmon", "linux-sysmon"):
        service = "sysmon"
    if service == "sysmon":
        categories = SYSMON_CATEGORIES.get(record.event_id, ())
    else:
        categories = _BUILTIN_CATEGORIES.get((service or "", record.event_id), ())
    fields = dict(record.data)
    for name, value in record.data.items():
        if " " in name:  # Defender writes "Threat Name"; Sigma rules say ThreatName
            fields.setdefault(name.replace(" ", ""), value)
    fields.setdefault("EventID", record.event_id)
    fields.setdefault("Channel", record.channel)
    fields.setdefault("Provider_Name", record.provider)
    fields.setdefault("Computer", record.computer)
    if record.level is not None:
        fields.setdefault("Level", record.level)
    return Event(
        id=windows_event_id(record.computer, record.channel, record.record_id, record.timestamp, raw),
        timestamp=record.timestamp,
        host=record.computer,
        source=source
        or (f"{'linux-' if linux else ''}sysmon" if service == "sysmon" else f"windows-{service or 'other'}"),
        product="linux" if linux else "windows",
        categories=categories,
        service=service,
        fields=fields,
        ecs=_ecs(record, service, categories),
        raw=raw,
        parser="windows",
        parser_version=VERSION,
    )


def _ecs(record: Record, service: str | None, categories: tuple[str, ...]) -> dict[str, Any]:
    d = record.data
    out: dict[str, Any] = {
        "event.code": str(record.event_id),
        "event.provider": record.provider,
        "host.name": record.computer,
    }
    if service == "security":
        out |= _security_ecs(record.event_id, d)
    else:
        access = record.event_id in (8, 10) and service == "sysmon"
        prefix = "Source" if access else ""
        image = d.get(f"{prefix}Image")
        out |= {
            "process.entity_id": d.get(f"{prefix}ProcessGuid") or d.get(f"{prefix}ProcessGUID"),
            "process.pid": to_int(d.get(f"{prefix}ProcessId")),
            "process.executable": image,
            "process.name": basename(image),
            "process.command_line": d.get("CommandLine"),
            "process.working_directory": d.get("CurrentDirectory"),
            "process.pe.original_file_name": d.get("OriginalFileName"),
            "process.parent.entity_id": d.get("ParentProcessGuid"),
            "process.parent.pid": to_int(d.get("ParentProcessId")),
            "process.parent.executable": d.get("ParentImage"),
            "process.parent.command_line": d.get("ParentCommandLine"),
            "user.name": d.get("User") or d.get("SourceUser"),
            "file.path": d.get("TargetFilename") or d.get("ImageLoaded"),
            "registry.path": d.get("TargetObject"),
            "registry.data.strings": d.get("Details"),
            "source.ip": d.get("SourceIp"),
            "source.port": to_int(d.get("SourcePort")),
            "destination.ip": d.get("DestinationIp"),
            "destination.port": to_int(d.get("DestinationPort")),
            "destination.domain": d.get("DestinationHostname"),
            "dns.question.name": d.get("QueryName"),
            "target.process.executable": d.get("TargetImage"),
            "target.process.entity_id": d.get("TargetProcessGuid") or d.get("TargetProcessGUID"),
            "powershell.script_block_text": d.get("ScriptBlockText"),
            "service.name": d.get("ServiceName"),
        }
        if service == "powershell":
            # PowerShell writes its own events, so the writer is the process of interest.
            out["process.pid"] = record.writer_pid
    return clean(out)


def _security_ecs(event_id: int, d: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "user.name": d.get("SubjectUserName"),
        "user.target.name": d.get("TargetUserName"),
        "source.ip": d.get("IpAddress"),
        "service.name": d.get("ServiceName"),
    }
    if event_id == 4688:
        out |= {
            "process.pid": to_int(d.get("NewProcessId")),
            "process.executable": d.get("NewProcessName"),
            "process.name": basename(d.get("NewProcessName")),
            "process.command_line": d.get("CommandLine"),
            "process.parent.pid": to_int(d.get("ProcessId")),
            "process.parent.executable": d.get("ParentProcessName"),
        }
    elif d.get("ProcessId"):
        out |= {"process.pid": to_int(d.get("ProcessId")), "process.executable": d.get("ProcessName")}
    return out
