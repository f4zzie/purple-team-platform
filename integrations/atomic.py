"""Atomic Red Team: import test descriptions, never commands.

A test's command is replaced by its SHA-256 and a link to the pinned source. The platform therefore has
nothing it could run, and a reader who needs the command finds the exact version upstream.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import uuid
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from engine import attack, safeyaml
from integrations.http import SafeClient

COMMIT = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
HOST = "raw.githubusercontent.com"
_INDEX = Path(__file__).parent / "data" / "atomic-index.json.gz"
_MAX_BYTES = 2 * 1024 * 1024


class AtomicError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class AtomicTest:
    guid: str
    name: str
    description: str
    technique: str  # current ATT&CK id
    source_technique: str  # id used by Atomic Red Team
    platforms: tuple[str, ...]
    executor: str
    elevation_required: bool
    has_cleanup: bool
    arguments: tuple[str, ...]
    command_sha256: str
    source_url: str
    commit: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def source_url(technique: str, commit: str) -> str:
    return f"https://github.com/redcanaryco/atomic-red-team/blob/{commit}/atomics/{technique}/{technique}.yaml"


def parse_atomics(text: str, commit: str = COMMIT) -> list[AtomicTest]:
    """Parse one `T*.yaml` file of the Atomic Red Team repository."""
    try:
        doc = safeyaml.load(text, max_bytes=_MAX_BYTES)
    except safeyaml.YamlError as exc:
        raise AtomicError(str(exc)) from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("atomic_tests"), list):
        raise AtomicError("This is not an Atomic Red Team file (no 'atomic_tests')")
    technique = str(doc.get("attack_technique", ""))
    if not re.fullmatch(r"T\d{4}(\.\d{3})?", technique):
        raise AtomicError("'attack_technique' is missing or malformed")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise AtomicError("The commit must be a full Git hash")
    return [_test(t, technique, commit) for t in doc["atomic_tests"]]


def _test(test: Any, technique: str, commit: str) -> AtomicTest:
    if not isinstance(test, dict) or not isinstance(test.get("name"), str):
        raise AtomicError("A test has no name")
    try:
        guid = str(uuid.UUID(str(test.get("auto_generated_guid"))))
    except ValueError as exc:
        raise AtomicError(f"Test '{test['name'][:80]}' has no valid auto_generated_guid") from exc
    raw_executor = test.get("executor")
    executor: dict[str, Any] = raw_executor if isinstance(raw_executor, dict) else {}
    command = executor.get("command") or executor.get("steps") or ""
    platforms = test.get("supported_platforms")
    arguments = test.get("input_arguments")
    return AtomicTest(
        guid=guid,
        name=test["name"].strip()[:300],
        description=re.sub(r"\s+", " ", str(test.get("description") or "")).strip()[:600],
        technique=attack.canonical(technique),
        source_technique=technique,
        platforms=tuple(str(p) for p in platforms) if isinstance(platforms, list) else (),
        executor=str(executor.get("name") or "unknown")[:40],
        elevation_required=executor.get("elevation_required") is True,
        has_cleanup=bool(executor.get("cleanup_command")),
        arguments=tuple(str(a) for a in arguments) if isinstance(arguments, dict) else (),
        command_sha256=hashlib.sha256(str(command).encode()).hexdigest(),
        source_url=source_url(technique, commit),
        commit=commit,
    )


def fetch_atomics(technique: str, http: SafeClient | None = None, commit: str = COMMIT) -> list[AtomicTest]:
    """Download one technique from the pinned commit."""
    if not re.fullmatch(r"T\d{4}(\.\d{3})?", technique):
        raise AtomicError("Expected a technique id such as T1082")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise AtomicError("The commit must be a full Git hash")
    url = f"https://{HOST}/redcanaryco/atomic-red-team/{commit}/atomics/{technique}/{technique}.yaml"
    with http or SafeClient([HOST], max_bytes=_MAX_BYTES) as client:
        return parse_atomics(client.request("GET", url).decode("utf-8", "replace"), commit)


@lru_cache(maxsize=1)
def bundled() -> tuple[AtomicTest, ...]:
    """The index shipped with the platform, built from COMMIT by scripts/build_atomic_index.py."""
    with gzip.open(_INDEX, "rt", encoding="utf-8") as fh:
        rows = json.load(fh)
    return tuple(
        AtomicTest(**{**r, "platforms": tuple(r["platforms"]), "arguments": tuple(r["arguments"])}) for r in rows
    )
