"""Telemetry parsers. Every parser returns normalised events, alerts and per-record errors."""

from __future__ import annotations

from typing import Any

from engine.normalize import auditd, generic, wazuh, windows
from engine.normalize.base import ParseError, ParseResult, RecordError, iter_json

PARSERS = {
    "auto": "Detect Windows/Sysmon, Wazuh or auditd input",
    "windows": "Windows and Sysmon events: winlogbeat JSON, evtx_dump JSON or event XML",
    "wazuh": "Wazuh alerts.json, archives.json or indexer documents",
    "auditd": "Raw Linux audit log lines",
    "generic": "Any JSON, with a mapping",
}


def parse(text: str, parser: str = "auto", *, mapping: Any = None, host: str | None = None) -> ParseResult:
    if parser == "auto":
        parser = detect(text)
    if parser == "windows":
        return windows.parse(text)
    if parser == "wazuh":
        return wazuh.parse(text)
    if parser == "auditd":
        return auditd.parse(text, host=host)
    if parser == "generic":
        return generic.parse(text, generic.Mapping.from_dict(mapping or {}))
    raise ParseError(f"Unknown parser '{parser}'")


def detect(text: str) -> str:
    head = text.lstrip("\ufeff \t\r\n")
    if not head:
        raise ParseError("The input is empty")
    if head[0] == "<":
        return "windows"
    if head.startswith(("type=", "node=")):
        return "auditd"
    for _, value, _ in iter_json(text):
        if windows.is_windows_record(value):
            return "windows"
        if wazuh.is_wazuh(value):
            return "wazuh"
        if value is not None:
            break
    raise ParseError("The format was not recognised. Choose a parser; 'generic' needs a field mapping.")


__all__ = ["PARSERS", "ParseError", "ParseResult", "RecordError", "detect", "parse"]
