"""Builds winlogbeat-shaped Sysmon and Windows records. Everything here is invented and labelled so."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

SYSMON = "Microsoft-Windows-Sysmon"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
LINUX_SYSMON = "Linux-Sysmon"
LINUX_CHANNEL = "Linux-Sysmon/Operational"


@dataclass(slots=True)
class Process:
    guid: str
    pid: int
    image: str
    command_line: str
    user: str


class RecordFactory:
    """All randomness comes from seeded generators, so a run can be repeated exactly.

    `rng` decides what happens and when. `ids` yields what a real system never repeats: process GUIDs,
    PIDs, record numbers and logon ids. A caller that simulates several runs must give each its own `ids`;
    otherwise the second run's records look like a repeated delivery of the first run's.
    """

    def __init__(
        self,
        rng: random.Random,
        host: str,
        platform: str,
        user: str,
        skew_seconds: float = 0.0,
        ids: random.Random | None = None,
    ):
        self.rng, self.host, self.platform, self.user = rng, host, platform, user
        self.ids = ids or rng
        self.skew = timedelta(seconds=skew_seconds)
        self.record_id = self.ids.randrange(100_000, 900_000)
        self.logon_id = hex(self.ids.randrange(0x10000, 0xFFFFF))
        self.logon_guid = self.guid()

    def guid(self) -> str:
        raw = f"{self.ids.getrandbits(128):032x}"
        return f"{{{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:]}}}"

    def pid(self) -> int:
        return self.ids.randrange(1000, 32_000) & ~3 if self.platform == "windows" else self.ids.randrange(1000, 60_000)

    def record(
        self, when: datetime, event_id: int, data: dict[str, Any], *, channel: str, provider: str
    ) -> dict[str, Any]:
        self.record_id += self.ids.randrange(1, 4)
        stamp = when + self.skew
        return {
            "@timestamp": stamp.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "host": {"name": self.host},
            "tags": ["synthetic"],
            "winlog": {
                "channel": channel,
                "provider_name": provider,
                "event_id": str(event_id),
                "record_id": self.record_id,
                "computer_name": self.host,
                "event_data": {k: str(v) for k, v in data.items() if v is not None},
            },
        }

    def sysmon(self, when: datetime, event_id: int, data: dict[str, Any]) -> dict[str, Any]:
        linux = self.platform == "linux"
        body = {"RuleName": "-", "UtcTime": (when + self.skew).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3], **data}
        return self.record(
            when,
            event_id,
            body,
            channel=LINUX_CHANNEL if linux else SYSMON_CHANNEL,
            provider=LINUX_SYSMON if linux else SYSMON,
        )

    def process(
        self,
        when: datetime,
        image: str,
        command_line: str,
        parent: Process,
        *,
        original: str | None = None,
        user: str | None = None,
        integrity: str = "Medium",
    ) -> tuple[dict[str, Any], Process]:
        user = user or self.user
        proc = Process(self.guid(), self.pid(), image, command_line, user)
        windows = self.platform == "windows"
        name = image.replace("\\", "/").rsplit("/", 1)[-1]
        data = {
            "ProcessGuid": proc.guid,
            "ProcessId": proc.pid,
            "Image": image,
            "FileVersion": "10.0.19041.3636 (WinBuild.160101.0800)" if windows else "-",
            "Description": "-",
            "Product": "Microsoft\u00ae Windows\u00ae Operating System" if windows else "-",
            "Company": "Microsoft Corporation" if windows else "-",
            "OriginalFileName": original or (name if windows else "-"),
            "CommandLine": command_line,
            "CurrentDirectory": "C:\\Windows\\System32\\" if windows else "/root",
            "User": user,
            "LogonGuid": self.logon_guid,
            "LogonId": self.logon_id,
            "TerminalSessionId": 1 if windows else 3,
            "IntegrityLevel": integrity if windows else "no level",
            "Hashes": f"SHA256={hashlib.sha256((original or name).lower().encode()).hexdigest().upper()}",
            "ParentProcessGuid": parent.guid,
            "ParentProcessId": parent.pid,
            "ParentImage": parent.image,
            "ParentCommandLine": parent.command_line,
            "ParentUser": parent.user,
        }
        return self.sysmon(when, 1, data), proc

    def actor(self, proc: Process) -> dict[str, Any]:
        return {"ProcessGuid": proc.guid, "ProcessId": proc.pid, "Image": proc.image, "User": proc.user}
