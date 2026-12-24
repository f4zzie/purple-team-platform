"""ATT&CK reference data, generated from MITRE's STIX release by scripts/build_attack_bundle.py."""

from __future__ import annotations

import gzip
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

_BUNDLE = Path(__file__).parent / "data" / "attack-enterprise.json.gz"

# Tactic short names used before ATT&CK 19 split "Defense Evasion".
_OLD_TACTICS = {"defense-evasion": "stealth"}


@lru_cache(maxsize=1)
def bundle() -> dict[str, Any]:
    with gzip.open(_BUNDLE, "rt", encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
    return data


def version() -> str:
    return str(bundle()["version"])


def canonical(technique: str) -> str:
    """The current id of a technique; revoked ids lead to their replacement."""
    tid = technique.strip().upper()
    return str(bundle()["replaced"].get(tid, tid))


def exists(technique: str) -> bool:
    return technique in bundle()["techniques"]


def name(technique: str) -> str:
    entry = bundle()["techniques"].get(technique)
    return str(entry["name"]) if entry else technique


def tactics_of(technique: str) -> list[str]:
    entry = bundle()["techniques"].get(technique)
    return list(entry["tactics"]) if entry else []


def canonical_tactic(short_name: str) -> str:
    return _OLD_TACTICS.get(short_name, short_name)


def parent(technique: str) -> str:
    return technique.split(".")[0]


def relation(expected: str, actual: str) -> str:
    """How an alert's or rule's technique relates to the expected one.

    exact: same id. child: `actual` is a sub-technique of `expected`. parent: `actual` is the parent
    of the expected sub-technique. Siblings are different behaviours and count as none.
    """
    expected, actual = canonical(expected), canonical(actual)
    if expected == actual:
        return "exact"
    if "." not in expected and parent(actual) == expected:
        return "child"
    if "." in expected and actual == parent(expected):
        return "parent"
    return "none"


def best_relation(expected: list[str] | tuple[str, ...], actual: list[str] | tuple[str, ...]) -> str:
    found = {relation(e, a) for e in expected for a in actual}
    return next((r for r in ("exact", "child", "parent") if r in found), "none")
