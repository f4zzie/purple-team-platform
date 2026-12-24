"""Attribute events and alerts to a run, and record how sure the attribution is.

Methods, strongest first:

* `marker` (1.0): the run's marker occurs in the record.
* `agent_pid` (0.95): the process the lab agent reported.
* `process_ancestry` (0.9 by GUID, 0.8 by PID): the record belongs to a descendant of an anchored process.
* `host_window` (0.5): right host, inside the run window, nothing more.

When a run has anchors (marker or agent PID), `host_window` is no longer good enough for evidence that is
bound to a process: activity of an unrelated process must not be mistaken for the test.

Links below `CONFIRMING` (host and time, or only the same program name) never confirm a detection. They are
shown as possible.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from engine.events import Alert, Event, host_key, markers_in

WINDOW_TOLERANCE = timedelta(seconds=5)

CONFIDENCE = {
    "marker": 1.0,
    "agent_pid": 0.95,
    "process_ancestry": 0.9,
    "process_ancestry_pid": 0.8,
    "host_window": 0.5,
}
CONFIRMING = 0.8


@dataclass(slots=True)
class RunWindow:
    host: str
    started_at: datetime
    ended_at: datetime
    marker: str
    agent_pid: int | None = None
    # The agent's own process: the parent of everything it starts, also of a program that was refused.
    launcher_pid: int | None = None
    # Host clock minus platform clock, when it was measured. Event times are corrected with it.
    clock_skew_seconds: float | None = None

    def corrected(self, when: datetime) -> datetime:
        return when - timedelta(seconds=self.clock_skew_seconds or 0.0)

    def contains(self, when: datetime) -> bool:
        return self.started_at - WINDOW_TOLERANCE <= when <= self.ended_at + WINDOW_TOLERANCE


@dataclass(slots=True)
class Attribution:
    method: str
    confidence: float
    outside_window: bool = False

    def to_dict(self) -> dict[str, object]:
        return {"method": self.method, "confidence": self.confidence, "outside_window": self.outside_window}


@dataclass(slots=True)
class Correlation:
    events: dict[str, Attribution] = field(default_factory=dict)
    foreign: set[str] = field(default_factory=set)  # records that carry another run's marker
    anchored: bool = False
    process_keys: set[str] = field(default_factory=set)
    foreign_keys: set[str] = field(default_factory=set)
    in_window: set[str] = field(default_factory=set)  # every event of the host inside the window

    def strong(self, event_id: str) -> bool:
        found = self.events.get(event_id)
        return found is not None and found.method != "host_window"


def process_keys(event: Event) -> set[str]:
    keys = set()
    if event.process_guid:
        keys.add(f"guid:{event.process_guid.lower()}")
    elif event.pid is not None:
        keys.add(f"pid:{event.pid}")
    return keys


def _parent_keys(event: Event) -> set[str]:
    if event.parent_guid:
        return {f"guid:{event.parent_guid.lower()}"}
    ppid = event.ecs.get("process.parent.pid")
    return {f"pid:{ppid}"} if isinstance(ppid, int) and not event.process_guid else set()


def _is_creation(event: Event) -> bool:
    return "process_creation" in event.categories


def _descendants(anchors: set[str], creations: Sequence[Event]) -> set[str]:
    """All process keys reachable from the anchors through observed process creations."""
    children: dict[str, set[str]] = {}
    for event in creations:
        for parent in _parent_keys(event):
            children.setdefault(parent, set()).update(process_keys(event))
    seen = set(anchors)
    queue = list(anchors)
    while queue:
        for child in children.get(queue.pop(), ()):
            if child not in seen:
                seen.add(child)
                queue.append(child)
    return seen


def _with_pids(keys: set[str], creations: Sequence[Event], inside: dict[str, bool]) -> set[str]:
    """Add the PIDs of processes known by GUID, for sources that only record a PID."""
    pids = {f"pid:{e.pid}" for e in creations if e.pid is not None and inside[e.id] and process_keys(e) & keys}
    return _descendants(keys | pids, creations)


def correlate(window: RunWindow, events: Iterable[Event]) -> Correlation:
    result = Correlation()
    host = host_key(window.host)
    local = [e for e in events if host_key(e.host) == host]
    markers = {e.id: markers_in(e.fields) | markers_in(e.ecs) for e in local}
    inside = {e.id: window.contains(window.corrected(e.timestamp)) for e in local}
    result.in_window = {i for i, ok in inside.items() if ok}

    anchors: set[str] = set()
    foreign_anchors: set[str] = set()
    for event in local:
        found = markers[event.id]
        if window.marker in found:
            result.events[event.id] = Attribution("marker", CONFIDENCE["marker"], not inside[event.id])
            anchors |= process_keys(event)
        elif found:
            result.foreign.add(event.id)
            foreign_anchors |= process_keys(event)
        elif window.agent_pid is not None and inside[event.id] and event.pid == window.agent_pid:
            result.events[event.id] = Attribution("agent_pid", CONFIDENCE["agent_pid"])
            anchors |= process_keys(event)
    result.anchored = bool(result.events)

    # PIDs are reused, so PID links are only trusted inside the window; GUID links always are.
    creations = [e for e in local if _is_creation(e) and (e.process_guid or inside[e.id])]
    result.process_keys = _with_pids(_descendants(anchors, creations), creations, inside)
    result.foreign_keys = _descendants(foreign_anchors - result.process_keys, creations) - result.process_keys

    for event in local:
        if event.id in result.events or event.id in result.foreign:
            continue
        keys = process_keys(event)
        if keys & result.process_keys and (event.process_guid or inside[event.id]):
            method = "process_ancestry"
            sure = CONFIDENCE[method if event.process_guid else "process_ancestry_pid"]
            result.events[event.id] = Attribution(method, sure, not inside[event.id])
        elif keys & result.foreign_keys:
            result.foreign.add(event.id)
        elif inside[event.id]:
            result.events[event.id] = Attribution("host_window", CONFIDENCE["host_window"])
    return result


def attribution_of(event: Event, window: RunWindow, corr: Correlation) -> Attribution:
    """Like the stored attribution, but a child of the agent counts too: a refused program has no PID to report."""
    found = corr.events[event.id]
    launched = window.launcher_pid is not None and event.ecs.get("process.parent.pid") == window.launcher_pid
    if launched and not corr.strong(event.id) and event.id in corr.in_window:
        return Attribution("agent_child", CONFIDENCE["process_ancestry_pid"])
    return found


@dataclass(slots=True)
class AlertFit:
    """`fits` is None when the alert names no entity, so only host and time speak for it."""

    fits: bool | None
    method: str
    confidence: float

    @property
    def confirms(self) -> bool:
        return self.fits is True and self.confidence >= CONFIRMING


class CausalIndex:
    """What alerts are compared with, prepared once per set of causal events instead of once per alert."""

    def __init__(self, causal: Sequence[Event], corr: Correlation):
        self.ids: dict[str, float] = {}
        self.keys: dict[str, float] = {}
        self.images: set[str] = set()
        self.strong_pids: set[int] = set()
        for event in causal:
            attribution = corr.events.get(event.id)
            sure = attribution.confidence if attribution else CONFIDENCE["host_window"]
            self.ids[event.id] = sure
            for key in process_keys(event):
                self.keys[key] = max(sure, self.keys.get(key, 0.0))
            self.images.add(str(event.ecs.get("process.executable", "")).lower())
            if event.pid is not None and corr.strong(event.id):
                self.strong_pids.add(event.pid)


def fit_alert(alert: Alert, window: RunWindow, corr: Correlation, causal: Sequence[Event] | CausalIndex) -> AlertFit:
    """Does this alert concern the run's own activity (or the given causal events)?

    An alert is never tied more firmly to the run than the event or process that links the two.
    """
    if host_key(alert.host) != host_key(window.host):
        return AlertFit(False, "other_host", 1.0)
    found = markers_in(alert.raw)
    if window.marker in found:
        return AlertFit(True, "marker", CONFIDENCE["marker"])
    if found or any(i in corr.foreign for i in alert.event_ids):
        return AlertFit(False, "other_run", 1.0)
    index = causal if isinstance(causal, CausalIndex) else CausalIndex(causal, corr)
    linked = [index.ids[i] for i in alert.event_ids if i in index.ids]
    linked += [corr.events[i].confidence for i in alert.event_ids if corr.strong(i)]
    if linked and max(linked) >= CONFIRMING:
        return AlertFit(True, "event", max(linked))
    keys = set()
    if alert.process_guid:
        keys.add(f"guid:{alert.process_guid.lower()}")
    elif alert.pid is not None:
        keys.add(f"pid:{alert.pid}")
    if keys:
        in_time = window.started_at - WINDOW_TOLERANCE <= alert.timestamp
        if alert.process_guid or in_time:
            sure = 0.9 if alert.process_guid else 0.8
            if keys & corr.process_keys:
                return AlertFit(True, "process", sure)
            if linked:
                return AlertFit(True, "event", max(linked))
            if known := [index.keys[k] for k in keys if k in index.keys]:
                return AlertFit(True, "process", min(sure, max(known)))
        # The same process may be known by PID in one source and by GUID in the other.
        if alert.pid is not None and alert.pid in index.strong_pids:
            return AlertFit(True, "process", 0.8)
        if not linked:
            return AlertFit(False, "other_process", 0.9)
    if linked:
        return AlertFit(True, "event", max(linked))
    if alert.image:
        if alert.image.lower() in index.images:
            return AlertFit(True, "image", 0.6)
        return AlertFit(False, "other_image", 0.6)
    if alert.event_ids and any(i in corr.in_window for i in alert.event_ids):
        return AlertFit(False, "other_event", 0.7)
    return AlertFit(None, "host_window", CONFIDENCE["host_window"])
