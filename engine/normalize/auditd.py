"""Raw Linux audit log lines (`type=EXECVE msg=audit(1700000000.123:42): argc=2 a0="id" ...`).

Records of one audit event share a serial number. Each line stays one event, because Sigma's auditd
rules address single records, but every record gets the process context of its SYSCALL sibling.
"""

from __future__ import annotations

import re
from typing import Any

from engine.events import Event, parse_time
from engine.normalize.base import MAX_RECORDS, ParseError, ParseResult, basename, clean, fingerprint, to_int

VERSION = "1.2"

_HEAD = re.compile(r"^(?:node=(?P<node>\S+) )?type=(?P<type>\S+) msg=audit\((?P<time>\d+\.\d+):(?P<serial>\d+)\):\s*")
_PAIR = re.compile(r"""([A-Za-z0-9_\-]+)=("[^"]*"|'[^']*'|\S*)""")
_JOINT = re.compile(r"\s+(?=type=\S+ msg=audit\()")
_AVC = re.compile(r"avc:\s+(denied|granted)\s+\{([^{}]*)\}")
_HEX = re.compile(r"(?:[0-9A-F]{2})+")


def parse(text: str, *, host: str | None = None) -> ParseResult:
    result = ParseResult()
    rows: list[tuple[int, dict[str, Any], str, str, str]] = []
    context: dict[tuple[str, str], dict[str, Any]] = {}
    # Not splitlines(): auditd's usual format "enriched" puts the character U+001D between a record and the names
    # that belong to its numbers, and splitlines() breaks there.
    for number, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if not line or line == "----":
            continue
        result.records += 1
        if result.records > MAX_RECORDS:
            raise ParseError(f"More than {MAX_RECORDS} records in one input")
        head = _HEAD.match(line)
        if head is None:
            result.fail(number, "not an audit record")
            continue
        name = head["node"] or host
        if not name:
            raise ParseError("Audit records without 'node=' need the host name as an upload option")
        fields = _pairs(line[head.end() :], head["type"])
        fields["type"] = head["type"]
        rows.append((number, fields, name, head["time"], head["serial"]))
        shared = context.setdefault((name, head["serial"]), {})
        if head["type"] == "SYSCALL":
            shared.update({k: fields[k] for k in ("exe", "pid", "ppid", "auid", "uid", "comm", "key") if k in fields})
        elif head["type"] == "CWD":
            shared["cwd"] = fields.get("cwd")
    for number, fields, name, stamp, serial in rows:
        shared = context[(name, serial)]
        args = [str(fields[f"a{i}"]) for i in range(to_int(fields.get("argc")) or 0) if f"a{i}" in fields]
        is_exec = fields["type"] == "EXECVE"
        exe = shared.get("exe")
        ecs = {
            "host.name": name,
            "event.code": fields["type"],
            "event.id": serial,
            "process.executable": exe,
            "process.name": basename(exe),
            "process.command_line": " ".join(args) if is_exec else None,
            "process.pid": to_int(shared.get("pid", fields.get("pid"))),
            "process.parent.pid": to_int(shared.get("ppid", fields.get("ppid"))),
            "process.working_directory": shared.get("cwd"),
            "user.id": user_of(shared),
            "file.path": fields.get("name") if fields["type"] == "PATH" else None,
        }
        result.events.append(
            Event(
                id="ev-" + fingerprint("auditd", name, stamp, serial, str(number), fields),
                timestamp=parse_time(float(stamp)),
                host=name,
                source="auditd",
                product="linux",
                categories=("process_creation",) if is_exec else (),
                service="auditd",
                fields=fields,
                ecs=clean(ecs),
                raw={"line": fields, "serial": serial},
                parser="auditd",
                parser_version=VERSION,
            )
        )
    if not result.records:
        raise ParseError("The input is empty")
    return result


def user_of(fields: dict[str, Any]) -> Any:
    """The login user stays the same through sudo and su. Services have none; then it is the effective account."""
    login = fields.get("auid")
    return fields.get("uid") if login in (None, "", "-1", "4294967295") else login


def split_event(text: str) -> list[tuple[str, float, dict[str, Any]]]:
    """The records of one event that a shipper has joined into one line, as (type, time, fields)."""
    out = []
    for part in _JOINT.split(text):
        if head := _HEAD.match(part):
            out.append((head["type"], float(head["time"]), _pairs(part[head.end() :], head["type"])))
    return out


def _pairs(body: str, record_type: str) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in _PAIR.findall(body):
        if value[:1] in "\"'" and len(value) >= 2:
            fields[key] = value[1:-1]
        elif _is_encoded(key, value, record_type):
            fields[key] = bytes.fromhex(value).decode("utf-8", "replace").replace("\x00", " ")
        else:
            fields[key] = value
    if avc := _AVC.search(body):  # SELinux writes its decision outside the key=value scheme
        fields["avc"], fields["perms"] = avc[1], avc[2].strip()
    return fields


def _is_encoded(key: str, value: str, record_type: str) -> bool:
    """auditd writes text with spaces or quotes as bare hex; only text fields may be decoded."""
    text_field = key in ("proctitle", "exe", "comm", "cwd", "name", "cmd") or (
        record_type == "EXECVE" and re.fullmatch(r"a\d+", key) is not None
    )
    return text_field and len(value) >= 2 and _HEX.fullmatch(value) is not None
