"""How a Sigma field name finds its value in an event.

Order: the source's own field name, then an alias for sources that name the same thing differently
(Security 4688 versus Sysmon 1), then the ECS name. The route is reported in explanations.
"""

from __future__ import annotations

from typing import Any

from engine.events import Event

_MISSING = object()

# (service, category) -> Sigma field -> native field
_ALIASES: dict[tuple[str, str], dict[str, str]] = {
    ("security", "process_creation"): {
        "Image": "NewProcessName",
        "ParentImage": "ParentProcessName",
        "ProcessId": "NewProcessId",
        "ParentProcessId": "ProcessId",
        "User": "SubjectUserName",
        "LogonId": "SubjectLogonId",
        "IntegrityLevel": "MandatoryLabel",
    },
}

# Sigma field -> ECS field, for sources without Windows-style field names.
_ECS: dict[str, str] = {
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "ProcessId": "process.pid",
    "ProcessGuid": "process.entity_id",
    "CurrentDirectory": "process.working_directory",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "ParentProcessId": "process.parent.pid",
    "User": "user.name",
    "TargetFilename": "file.path",
    "DestinationIp": "destination.ip",
    "DestinationPort": "destination.port",
    "DestinationHostname": "destination.domain",
    "SourceIp": "source.ip",
    "SourcePort": "source.port",
    "QueryName": "dns.question.name",
    "TargetObject": "registry.path",
}


def resolve(event: Event, name: str) -> tuple[bool, Any, str]:
    """Return (found, value, source field name)."""
    value = event.fields.get(name, _MISSING)
    if value is not _MISSING:
        alias = _alias(event, name)
        if alias is None:
            return True, value, name
    alias = _alias(event, name)
    if alias is not None and alias in event.fields:
        return True, event.fields[alias], alias
    if value is not _MISSING:
        return True, value, name
    if name in event.ecs:
        return True, event.ecs[name], name
    ecs = _ECS.get(name)
    if ecs is not None and event.ecs.get(ecs) is not None:
        return True, event.ecs[ecs], ecs
    if "." in name:
        found, value = _walk(event.fields, name)
        if found:
            return True, value, name
    return False, None, name


def _alias(event: Event, name: str) -> str | None:
    if event.service is None:
        return None
    for category in event.categories:
        table = _ALIASES.get((event.service, category))
        if table and name in table:
            return table[name]
    return None


def _walk(fields: dict[str, Any], dotted: str) -> tuple[bool, Any]:
    node: Any = fields
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node
