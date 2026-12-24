"""Records in which a security control says that it blocked something.

A test that ends with an error was not necessarily blocked: the program may be missing, may lack a permission
or may simply fail. "Prevented" is therefore only said when a control on the host recorded it *and* the record
belongs to the run's own process. Controls in audit mode ("would have been blocked") do not count.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from engine.correlation import CONFIRMING, Correlation, RunWindow, attribution_of
from engine.events import Event, host_key
from engine.normalize.base import to_int

_DEFENDER_IDLE = ("allow", "no action", "not applicable", "unknown")
_EXECUTE = {"execute", "execute_no_trans", "entrypoint", "transition"}


@dataclass(frozen=True, slots=True)
class Block:
    """`stops_program`: the control refused to start or killed a program, not just one access to an object."""

    event_id: str
    control: str
    detail: str
    stops_program: bool
    confidence: float = 0.0
    method: str = ""

    @property
    def confirmed(self) -> bool:
        return self.stops_program and self.confidence >= CONFIRMING

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "control": self.control,
            "detail": self.detail,
            "stops_program": self.stops_program,
            "method": self.method,
            "confidence": self.confidence,
            "confirmed": self.confirmed,
        }


def _windows(event: Event) -> tuple[str, str, bool] | None:
    f, code = event.fields, to_int(event.fields.get("EventID"))
    subject = str(
        f.get("Image") or f.get("ProcessName") or f.get("FullFilePath") or f.get("FilePath") or f.get("Path") or ""
    )
    if event.service == "windefend":
        action = str(f.get("ActionName") or "").strip().lower()
        if code == 1117 and action and action not in _DEFENDER_IDLE:
            return "Microsoft Defender Antivirus", f"{action}: {f.get('ThreatName') or subject}", True
        if code == 1121:
            return "Defender attack surface reduction", f"rule {f.get('ID') or '?'} blocked {subject}", True
        if code == 1123:
            return "Defender controlled folder access", f"write by {subject} blocked", False
    if event.service == "applocker" and code in (8004, 8007, 8022, 8025):
        return "AppLocker", f"{subject} was prevented from running", True
    if event.service == "codeintegrity-operational" and code == 3077:
        return "Windows Defender Application Control", f"{f.get('FileName') or subject} did not meet the policy", True
    if event.service == "sysmon" and code in (27, 28):
        what = "creation of an executable" if code == 27 else "shredding of a file"
        return "Sysmon file blocking", f"{what} blocked: {f.get('TargetFilename') or subject}", code == 27
    return None


def _linux(event: Event) -> tuple[str, str, bool] | None:
    f, kind = event.fields, str(event.fields.get("type") or "")
    name = str(f.get("name") or f.get("path") or f.get("comm") or "?")
    if kind == "FANOTIFY" and str(f.get("resp")) == "2":
        return "fanotify policy (fapolicyd)", "access to a program was denied", True
    if f.get("apparmor") == "DENIED":
        operation = str(f.get("operation") or "?")
        return "AppArmor", f"{operation} of {name} denied by profile {f.get('profile') or '?'}", operation == "exec"
    if f.get("avc") == "denied" and str(f.get("permissive") or "0") != "1":
        wanted = str(f.get("perms") or "")
        return "SELinux", f"{wanted or 'access'} on {name} denied", bool(_EXECUTE & set(wanted.split()))
    return None


def _ecs(event: Event) -> tuple[str, str, bool] | None:
    """For other products: a mapping that sets ECS `event.type: denied` says that the action was refused."""
    kinds = event.ecs.get("event.type")
    if "denied" not in (kinds if isinstance(kinds, list) else [kinds]):
        return None
    category = event.ecs.get("event.category")
    stops = bool({"process", "malware"} & set(category if isinstance(category, list) else [category]))
    control = str(event.ecs.get("event.provider") or event.source)
    return control, str(event.ecs.get("message") or event.ecs.get("event.action") or "action denied"), stops


def find_blocks(window: RunWindow, events: Sequence[Event], corr: Correlation) -> list[Block]:
    """Every block record of the host around the run, with the certainty of its link to the run."""
    out = []
    for event in events:
        if event.id in corr.foreign or event.id not in corr.events or host_key(event.host) != host_key(window.host):
            continue
        found = _windows(event) if event.product == "windows" or event.service == "sysmon" else None
        found = found or (_linux(event) if event.product == "linux" else None) or _ecs(event)
        if found is None:
            continue
        link = attribution_of(event, window, corr)
        out.append(Block(event.id, *found, confidence=link.confidence, method=link.method))
    return sorted(out, key=lambda b: (not b.confirmed, not b.stops_program, -b.confidence))
