"""Simulation definitions: what is done, which telemetry it must leave, which detection must follow."""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from engine import attack, safeyaml
from engine.events import SEVERITIES
from engine.sigma.errors import SigmaError
from engine.sigma.rule import parse_detection_map

Slug = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9\-]{2,79}$")]
Key = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_\-]{0,39}$")]
TechniqueId = Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
Platform = Literal["windows", "linux", "macos"]


class DefinitionError(ValueError):
    """The definition is not valid; the message says where."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class TelemetryExpectation(_Model):
    id: Key
    description: str = Field(min_length=3, max_length=300)
    category: str | None = Field(default=None, max_length=60)
    service: str | None = Field(default=None, max_length=60)
    match: dict[str, Any] = Field(
        description="A Sigma detection section; without 'condition', all selections must match"
    )
    min_count: int = Field(default=1, ge=1, le=1000)
    required: bool = True
    process_bound: bool = Field(
        default=True, description="False when another process writes the event, such as services.exe"
    )

    @model_validator(mode="after")
    def _check(self) -> TelemetryExpectation:
        if not self.category and not self.service:
            raise ValueError("give a category or a service")
        try:
            parse_detection_map(self.detection())
        except SigmaError as exc:
            raise ValueError(f"match: {exc}") from exc
        return self

    def detection(self) -> dict[str, Any]:
        return self.match if "condition" in self.match else {**self.match, "condition": "all of them"}


class DetectionExpectation(_Model):
    id: Key
    description: str = Field(min_length=3, max_length=300)
    rules: list[str] = Field(default_factory=list, max_length=50, description="Sigma ids or 'wazuh:<id>'")
    techniques: list[TechniqueId] = Field(default_factory=list, max_length=10)
    telemetry: list[Key] = Field(default_factory=list, description="Causal telemetry; empty means all required")
    max_latency_seconds: int = Field(default=300, ge=1, le=86_400)
    severity: str = "medium"

    @field_validator("rules")
    @classmethod
    def _rules(cls, value: list[str]) -> list[str]:
        for ref in value:
            if not re.fullmatch(r"[0-9a-fA-F\-]{36}|(wazuh|generic):[\w.\-]{1,100}", ref):
                raise ValueError(f"'{ref}' is neither a Sigma rule id nor 'wazuh:<rule id>' / 'generic:<rule id>'")
        return [r.lower() if ":" not in r else r for r in value]

    @field_validator("severity")
    @classmethod
    def _severity(cls, value: str) -> str:
        if value not in SEVERITIES:
            raise ValueError(f"must be one of {', '.join(SEVERITIES)}")
        return value

    @model_validator(mode="after")
    def _check(self) -> DetectionExpectation:
        if not self.rules and not self.techniques:
            raise ValueError("name at least one rule or technique that should detect the behaviour")
        return self


class SyntheticStep(_Model):
    event: Literal[
        "process",
        "registry_set",
        "registry_add",
        "file",
        "file_delete",
        "network",
        "dns",
        "image_load",
        "process_access",
        "powershell_script",
        "windows_event",
    ]
    ref: Key | None = None
    process: Key | None = Field(default=None, description="The step whose process causes this event")
    parent: Key | None = None
    image: str | None = Field(default=None, max_length=500)
    original_file_name: str | None = Field(default=None, max_length=200)
    command_line: str | None = Field(default=None, max_length=4000)
    renamable: bool = False
    offset: float = Field(default=0.0, ge=0, le=3600)
    repeat: int = Field(default=1, ge=1, le=100)
    interval: float = Field(default=0.5, ge=0, le=600)
    channel: str | None = Field(default=None, max_length=200)
    provider: str | None = Field(default=None, max_length=200)
    event_id: int | None = Field(default=None, ge=1, le=65_535)
    data: dict[str, str | int] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check(self) -> SyntheticStep:
        if self.event == "process" and not (self.image and self.command_line):
            raise ValueError("a process step needs image and command_line")
        if self.event == "windows_event" and not (self.channel and self.event_id):
            raise ValueError("a windows_event step needs channel and event_id")
        return self


class SyntheticSpec(_Model):
    user: str | None = Field(default=None, max_length=100)
    integrity: Literal["Medium", "High", "System"] = "Medium"
    steps: list[SyntheticStep] = Field(min_length=1, max_length=60)

    @model_validator(mode="after")
    def _references(self) -> SyntheticSpec:
        known: set[str] = set()
        for index, step in enumerate(self.steps):
            for name in (step.process, step.parent):
                if name and name not in known:
                    raise ValueError(f"step {index + 1} refers to '{name}', which no earlier process step defines")
            if step.ref:
                if step.event != "process":
                    raise ValueError(f"step {index + 1}: only process steps can be referenced")
                if step.ref in known:
                    raise ValueError(f"step {index + 1}: duplicate ref '{step.ref}'")
                known.add(step.ref)
        return self


class LabAgentSpec(_Model):
    """Points at a test that is installed on the agent. It never contains a command."""

    test_id: Slug
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class SimulationDefinition(_Model):
    id: Slug
    name: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=3, max_length=4000)
    technique: TechniqueId
    related_techniques: list[TechniqueId] = Field(default_factory=list, max_length=20)
    platform: Platform
    references: list[str] = Field(default_factory=list, max_length=20)
    expected_telemetry: list[TelemetryExpectation] = Field(min_length=1, max_length=20)
    expected_detections: list[DetectionExpectation] = Field(min_length=1, max_length=20)
    synthetic: SyntheticSpec | None = None
    lab_agent: LabAgentSpec | None = None

    @field_validator("technique")
    @classmethod
    def _technique(cls, value: str) -> str:
        current = attack.canonical(value)
        if current != value:
            raise ValueError(f"{value} was replaced by {current} in ATT&CK {attack.version()}")
        if not attack.exists(value):
            raise ValueError(f"{value} is not in ATT&CK {attack.version()}")
        return value

    @field_validator("references")
    @classmethod
    def _references(cls, value: list[str]) -> list[str]:
        for url in value:
            if not re.fullmatch(r"https?://[^\s\"'<>]{3,500}", url):
                raise ValueError(f"'{url[:80]}' is not an http(s) URL")
        return value

    @model_validator(mode="after")
    def _links(self) -> SimulationDefinition:
        telemetry = [t.id for t in self.expected_telemetry]
        detections = [d.id for d in self.expected_detections]
        for kind, ids in (("expected_telemetry", telemetry), ("expected_detections", detections)):
            if len(set(ids)) != len(ids):
                raise ValueError(f"{kind} ids must be unique")
        if not any(t.required for t in self.expected_telemetry):
            raise ValueError("at least one telemetry expectation must be required")
        for detection in self.expected_detections:
            if missing := set(detection.telemetry) - set(telemetry):
                raise ValueError(f"detection '{detection.id}' refers to unknown telemetry {sorted(missing)}")
        return self

    @property
    def tactics(self) -> list[str]:
        return attack.tactics_of(self.technique)

    def causal(self, detection: DetectionExpectation) -> list[TelemetryExpectation]:
        """Telemetry the detection depends on."""
        if detection.telemetry:
            return [t for t in self.expected_telemetry if t.id in detection.telemetry]
        return [t for t in self.expected_telemetry if t.required]


def parse_definition(text: str) -> SimulationDefinition:
    try:
        value = safeyaml.load(text)
    except safeyaml.YamlError as exc:
        raise DefinitionError(str(exc)) from exc
    if not isinstance(value, dict):
        raise DefinitionError("A simulation definition must be a YAML mapping")
    return validate_definition(value)


def validate_definition(value: dict[str, Any]) -> SimulationDefinition:
    try:
        return SimulationDefinition.model_validate(value)
    except ValidationError as exc:
        lines = []
        for error in exc.errors()[:10]:
            where = ".".join(str(p) for p in error["loc"]) or "definition"
            lines.append(f"{where}: {error['msg'].removeprefix('Value error, ')}")
        raise DefinitionError("; ".join(lines)) from exc
