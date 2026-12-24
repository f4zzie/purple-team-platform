"""Turn a simulation's synthetic steps into records, with deliberate failure modes."""

from __future__ import annotations

import random
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from engine.events import SEVERITIES, Alert, Event
from engine.normalize import windows
from engine.normalize.base import fingerprint
from engine.scenarios.baseline import benign_records, network
from engine.scenarios.records import Process, RecordFactory
from engine.sigma import SigmaRule, matches
from engine.simulations.model import SimulationDefinition, SyntheticStep

SOURCE = "synthetic"
DEFAULT_HOST = {"windows": "WIN-LAB-01", "linux": "LNX-LAB-01", "macos": "MAC-LAB-01"}
DEFAULT_USER = {"windows": "LAB\\jdoe", "linux": "root", "macos": "root"}


@dataclass(frozen=True, slots=True)
class FailureModes:
    """What goes wrong on purpose. Defaults describe a healthy pipeline."""

    drop_feeds: tuple[str, ...] = ()  # event categories or services that never arrive; "*" for all
    rename_binary: bool = False
    alert_delay_seconds: float = 0.0
    duplicate_alerts: int = 0
    suppress_alerts: bool = False
    stray_alert: bool = False
    noise: int = 12
    clock_skew_seconds: float = 0.0
    fail_execution: bool = False  # the program does not start
    program_error: bool = False  # the program starts and ends with an error before it does anything
    blocked: bool = False  # as before, and a control records that it was the cause
    bare_alerts: bool = False  # the SIEM drops every field that names a process, user or event

    def __post_init__(self) -> None:
        if not 0 <= self.noise <= 500 or not 0 <= self.duplicate_alerts <= 20:
            raise ValueError("noise must be 0-500 and duplicate_alerts 0-20")
        if not 0 <= self.alert_delay_seconds <= 86_400 or abs(self.clock_skew_seconds) > 86_400:
            raise ValueError("delays and skew are limited to one day")


@dataclass(slots=True)
class SyntheticRun:
    events: list[Event]
    alerts: list[Alert]
    ended_at: datetime
    failure: str | None = None


def run(
    definition: SimulationDefinition,
    *,
    host: str,
    marker: str,
    started_at: datetime,
    seed: int,
    modes: FailureModes,
    enabled_rules: list[SigmaRule],
) -> SyntheticRun:
    """Generate the telemetry of one run and let the synthetic SIEM raise alerts from the enabled rules."""
    spec = definition.synthetic
    if spec is None:
        raise ValueError(f"'{definition.id}' has no synthetic steps")
    if modes.blocked and definition.platform != "windows":
        raise ValueError("a blocked run can only be generated for Windows")
    if modes.fail_execution:
        return SyntheticRun([], [], started_at, "Injected failure: the test process could not be started.")
    # Seeded with the simulation id too, so two simulations in one campaign do not share process ids.
    rng = random.Random(f"{seed}:{definition.id}")  # noqa: S311 - reproducible test data, not a secret
    # Identity also depends on the marker: two runs with one seed behave alike but are different processes.
    ids = random.Random(f"{seed}:{definition.id}:{marker}")  # noqa: S311 - as above
    user = spec.user or DEFAULT_USER[definition.platform]
    factory = RecordFactory(rng, host, definition.platform, user, modes.clock_skew_seconds, ids)
    timed = _Timeline(definition, factory, marker, started_at, modes)
    records = timed.build()
    failure = None
    if modes.program_error or modes.blocked:
        failure = "Injected failure: the test process ended with exit status 1."
        timed.last = started_at + timedelta(seconds=1)
        records = [records[0], *([timed.block_record()] if modes.blocked else [])]
    ended_at = timed.last + timedelta(seconds=2)
    records += benign_records(factory, started_at, (ended_at - started_at).total_seconds(), modes.noise)
    events = [windows.normalise(windows.from_json(r), r, source=SOURCE) for r in records]
    events = [e for e in events if not _dropped(e, modes.drop_feeds)]
    events.sort(key=lambda e: (e.timestamp, e.id))
    alerts = [] if modes.suppress_alerts else _raise_alerts(events, enabled_rules, modes, rng)
    if modes.stray_alert:
        alerts.append(_stray(host, started_at, ids))
    return SyntheticRun(events, alerts, ended_at, failure)


def _dropped(event: Event, feeds: tuple[str, ...]) -> bool:
    return "*" in feeds or event.service in feeds or any(c in feeds for c in event.categories)


class _Timeline:
    def __init__(
        self,
        definition: SimulationDefinition,
        factory: RecordFactory,
        marker: str,
        started_at: datetime,
        modes: FailureModes,
    ):
        assert definition.synthetic is not None  # noqa: S101 - checked by run()
        self.definition, self.spec = definition, definition.synthetic
        self.factory, self.marker, self.start, self.modes = factory, marker, started_at, modes
        self.last = started_at
        self.processes: dict[str, Process] = {}
        self.new_name = (
            f"{factory.rng.choice(('update', 'helper', 'sync', 'report'))}{factory.rng.randrange(10, 99)}.exe"
        )

    def build(self) -> list[dict[str, Any]]:
        when = self.start + timedelta(milliseconds=200)
        if self.definition.platform == "windows":
            parent = Process(
                self.factory.guid(), 712, "C:\\Windows\\System32\\services.exe", "services.exe", "NT AUTHORITY\\SYSTEM"
            )
            image = "C:\\Program Files\\PurpleTeam\\ptp-agent.exe"
        else:
            parent = Process(self.factory.guid(), 1, "/usr/lib/systemd/systemd", "/sbin/init", "root")
            image = "/opt/purple-team/ptp-agent"
        line = f"ptp-agent --test {self.definition.id} --marker {self.marker}"
        record, runner = self.factory.process(
            when, image, line, parent, original="ptp-agent.exe" if parent.pid != 1 else None
        )
        self.processes[""] = runner
        records = [record]
        for step in self.spec.steps:
            for index in range(step.repeat):
                at = self.start + timedelta(seconds=1 + step.offset + index * step.interval)
                at += timedelta(milliseconds=self.factory.rng.randrange(0, 90))
                records.append(self._step(step, at, index))
                self.last = max(self.last, at)
        return records

    def block_record(self) -> dict[str, Any]:
        """Defender's attack surface reduction refuses the first program that the test runner starts."""
        runner = self.processes[""]
        first = next((s for s in self.spec.steps if s.image), None)
        return self.factory.record(
            self.start + timedelta(milliseconds=600),
            1121,
            {
                "Product Name": "Microsoft Defender Antivirus",
                "ID": "d1e49aac-8f56-4280-b9ba-993a6d77406c",
                "Path": first.image if first else runner.image,
                "Process Name": runner.image,
                "Parent Commandline": runner.command_line,
            },
            channel="Microsoft-Windows-Windows Defender/Operational",
            provider="Microsoft-Windows-Windows Defender",
        )

    def _step(self, step: SyntheticStep, when: datetime, index: int) -> dict[str, Any]:
        f = self.factory
        data = {k: self._fill(str(v), index) for k, v in step.data.items()}
        if step.event == "process":
            image, line = step.image or "", self._fill(step.command_line or "", index)
            original = step.original_file_name
            if self.modes.rename_binary and step.renamable:
                image, line = self._rename(image, line)
            record, proc = f.process(
                when,
                image,
                line,
                self.processes[step.parent or ""],
                original=original,
                integrity=self.spec.integrity,
            )
            record["winlog"]["event_data"].update(data)
            if step.ref:
                self.processes[step.ref] = proc
            return record
        proc = self.processes[step.process or ""]
        if step.event == "windows_event":
            if not step.channel or not step.event_id:
                raise ValueError("a windows_event step needs channel and event_id")
            provider = step.provider or "Microsoft-Windows-Security-Auditing"
            return f.record(when, step.event_id, data, channel=step.channel, provider=provider)
        if step.event == "powershell_script":
            body = {"MessageNumber": 1, "MessageTotal": 1, "ScriptBlockId": f.guid().strip("{}"), "Path": ""}
            record = f.record(
                when,
                4104,
                body | data,
                channel="Microsoft-Windows-PowerShell/Operational",
                provider="Microsoft-Windows-PowerShell",
            )
            record["winlog"]["process"] = {"pid": proc.pid}
            return record
        if step.event == "network":
            address, port = data.pop("DestinationIp", "192.0.2.10"), int(data.pop("DestinationPort", "443"))
            record = network(f, when, proc, address, port, data.pop("DestinationHostname", ""))
            record["winlog"]["event_data"].update(data)
            return record
        if step.event == "process_access":
            body = {
                "SourceProcessGUID": proc.guid,
                "SourceProcessId": proc.pid,
                "SourceThreadId": f.rng.randrange(1000, 9000),
                "SourceImage": proc.image,
                "TargetProcessGUID": f.guid(),
                "TargetProcessId": f.pid(),
                "SourceUser": proc.user,
                "TargetUser": "NT AUTHORITY\\SYSTEM",
            }
            return f.sysmon(when, 10, body | data)
        event_id, extra = {
            "registry_set": (13, {"EventType": "SetValue"}),
            "registry_add": (12, {"EventType": "CreateKey"}),
            "file": (11, {"CreationUtcTime": when.strftime("%Y-%m-%d %H:%M:%S.000")}),
            "file_delete": (23, {"IsExecutable": "false", "Archived": "true"}),
            "dns": (22, {"QueryStatus": "0", "QueryResults": "192.0.2.10;"}),
            "image_load": (7, {"Signed": "true", "SignatureStatus": "Valid"}),
        }[step.event]
        return f.sysmon(when, event_id, f.actor(proc) | extra | data)

    def _fill(self, text: str, index: int) -> str:
        """`{marker}`, `{n}` (repetition) and `{hex}` (random label) are the only placeholders."""
        text = text.replace("{marker}", self.marker).replace("{n}", str(index + 1))
        if "{hex}" in text:
            text = text.replace("{hex}", f"{self.factory.rng.getrandbits(160):040x}")
        return text

    def _rename(self, image: str, line: str) -> tuple[str, str]:
        """The classic evasion: same program, other name. The PE header still tells the truth."""
        name = image.replace("\\", "/").rsplit("/", 1)[-1]
        stem = re.escape(name.rsplit(".", 1)[0])
        renamed = "C:\\Users\\Public\\" + self.new_name
        pattern = rf'^("?)(?:[^"\s]*\\)?{stem}(?:\.exe)?("?)(?=\s|$)'
        new_line = re.sub(pattern, lambda m: f"{m[1]}{renamed}{m[2]}", line, count=1, flags=re.IGNORECASE)
        return renamed, new_line


def _raise_alerts(events: list[Event], rules: list[SigmaRule], modes: FailureModes, rng: random.Random) -> list[Alert]:
    """One alert per rule and process, like a SIEM that groups by entity; plus injected duplicates."""
    alerts = []
    for rule in sorted(rules, key=lambda r: r.id):
        seen: set[str] = set()
        for event in events:
            if not matches(rule, event):
                continue
            entity = event.process_guid or event.id
            if entity in seen:
                continue
            seen.add(entity)
            true_time = event.timestamp - timedelta(seconds=modes.clock_skew_seconds)
            when = true_time + timedelta(seconds=round(rng.uniform(2, 20), 3) + modes.alert_delay_seconds)
            for copy in range(1 + modes.duplicate_alerts):
                alerts.append(_alert(rule, event, when + timedelta(seconds=copy * 7), modes.bare_alerts))
    return alerts


def _alert(rule: SigmaRule, event: Event, when: datetime, bare: bool = False) -> Alert:
    entity: dict[str, Any] = {
        "event_ids": (event.id,),
        "process_guid": event.process_guid,
        "pid": event.pid,
        "image": event.ecs.get("process.executable"),
        "user": event.user,
    }
    raw: dict[str, Any] = {"tags": ["synthetic"], "rule": {"id": rule.id, "title": rule.title}}
    return Alert(
        id="al-" + fingerprint(SOURCE, rule.id, event.id, when.isoformat()),
        timestamp=when,
        host=event.host,
        source=SOURCE,
        rule_ref=f"sigma:{rule.id}",
        rule_name=rule.title,
        severity=rule.level if rule.level in SEVERITIES else "medium",
        techniques=rule.techniques,
        sigma_id=rule.id,
        raw=raw if bare else raw | {"event_id": event.id},
        **({} if bare else entity),
    )


def _stray(host: str, started_at: datetime, ids: random.Random) -> Alert:
    """An alert about something else on the same host during the run."""
    when = started_at + timedelta(seconds=2)
    process = f"{{{ids.getrandbits(128):032x}}}"
    return Alert(
        id="al-" + fingerprint(SOURCE, "stray", host, when.isoformat(), process),
        timestamp=when,
        host=host,
        source=SOURCE,
        rule_ref="synthetic:network-scan",
        rule_name="Port sweep from workstation",
        severity="medium",
        techniques=("T1046",),
        process_guid=process,
        image="C:\\Program Files\\Inventory\\scanner.exe",
        raw={"tags": ["synthetic"], "note": "injected unrelated alert"},
    )
