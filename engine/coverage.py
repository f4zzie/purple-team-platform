"""ATT&CK coverage from two facts: which rules are enabled, and what the latest validations showed."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from engine import attack
from engine.verdicts import FOUND, GAP, MISSED, NO_STATEMENT, Verdict

STATES = {
    "no_rule": ("No rule", "No enabled rule carries this technique and nothing was tested."),
    "rule_only": ("Rule only", "Enabled rules exist, but no run has tested them."),
    "telemetry_gap": ("Telemetry gap", "The latest run could not be judged because telemetry was missing."),
    "validated_failing": ("Tested, missed", "At least one latest run was not detected."),
    "possibly_detected": (
        "Tested, unconfirmed",
        "An alert may belong to a latest run, but only weak evidence links them. This is not coverage.",
    ),
    "validated_prevented": ("Tested, prevented", "A control blocked a latest run; the others were detected."),
    "validated_detected": ("Tested, detected", "Every latest run has a confirmed detection."),
}
_COLORS = {
    "rule_only": "#9ec5f4",
    "telemetry_gap": "#b8b5ae",
    "validated_failing": "#d03b3b",
    "possibly_detected": "#e8b93a",
    "validated_prevented": "#2f6fb5",
    "validated_detected": "#0ca30c",
}
_SCORES = {
    "no_rule": 0,
    "rule_only": 25,
    "telemetry_gap": 10,
    "validated_failing": 50,
    "possibly_detected": 40,
    "validated_prevented": 90,
    "validated_detected": 100,
}


@dataclass(frozen=True, slots=True)
class LatestVerdict:
    """The newest verdict of one expectation of one simulation."""

    technique: str
    simulation_id: str
    expectation_id: str
    run_id: str
    verdict: Verdict


@dataclass(slots=True)
class TechniqueCoverage:
    technique: str
    state: str
    rules_enabled: int = 0
    rules_total: int = 0
    verdicts: Counter[str] = field(default_factory=Counter)
    run_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique,
            "state": self.state,
            "rules_enabled": self.rules_enabled,
            "rules_total": self.rules_total,
            "verdicts": dict(self.verdicts),
            "run_ids": self.run_ids[:20],
        }


def state_of(rules_enabled: int, verdicts: Iterable[Verdict]) -> str:
    """The least favourable finding wins, because one detected variant does not excuse a missed one."""
    judged = [v for v in verdicts if v not in NO_STATEMENT]
    if any(v in MISSED for v in judged):
        return "validated_failing"
    if any(v in GAP for v in judged):
        return "telemetry_gap"
    if Verdict.POSSIBLY_DETECTED in judged:
        return "possibly_detected"
    if Verdict.PREVENTED in judged:
        return "validated_prevented"
    if any(v in FOUND for v in judged):
        return "validated_detected"
    return "rule_only" if rules_enabled else "no_rule"


def compute(
    rules: Iterable[tuple[Iterable[str], bool]], latest: Iterable[LatestVerdict]
) -> dict[str, TechniqueCoverage]:
    """Coverage of every technique that has a rule or a verdict; all others are `no_rule`."""
    out: dict[str, TechniqueCoverage] = {}
    found: dict[str, list[Verdict]] = {}

    def entry(technique: str) -> TechniqueCoverage:
        return out.setdefault(technique, TechniqueCoverage(technique, "no_rule"))

    for techniques, enabled in rules:
        for technique in {attack.canonical(t) for t in techniques}:
            if attack.exists(technique):
                entry(technique).rules_total += 1
                entry(technique).rules_enabled += int(enabled)
    for item in latest:
        technique = attack.canonical(item.technique)
        entry(technique).verdicts[item.verdict.value] += 1
        if item.run_id not in entry(technique).run_ids:
            entry(technique).run_ids.append(item.run_id)
        found.setdefault(technique, []).append(item.verdict)
    for technique, coverage in out.items():
        coverage.state = state_of(coverage.rules_enabled, found.get(technique, []))
    return out


def summary(coverage: Mapping[str, TechniqueCoverage]) -> dict[str, int]:
    counts = Counter(c.state for c in coverage.values())
    total = len(attack.bundle()["techniques"])
    counts["no_rule"] = total - sum(n for s, n in counts.items() if s != "no_rule")
    return {state: counts.get(state, 0) for state in STATES}


def navigator_layer(coverage: Mapping[str, TechniqueCoverage], name: str, description: str) -> dict[str, Any]:
    """An ATT&CK Navigator layer (layer format 4.5)."""
    techniques = []
    for tid, item in sorted(coverage.items()):
        if item.state == "no_rule":
            continue
        verdicts = ", ".join(f"{k}: {v}" for k, v in sorted(item.verdicts.items()))
        techniques.append(
            {
                "techniqueID": tid,
                "score": _SCORES[item.state],
                "color": _COLORS[item.state],
                "comment": f"{STATES[item.state][0]}. Enabled rules: {item.rules_enabled}."
                + (f" Verdicts: {verdicts}." if verdicts else ""),
                "enabled": True,
                "showSubtechniques": "." in tid,
            }
        )
    return {
        "name": name,
        "versions": {"attack": attack.version().split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "techniques": techniques,
        "legendItems": [{"label": STATES[s][0], "color": c} for s, c in _COLORS.items()],
        "gradient": {"colors": ["#ffffff", "#ffffff"], "minValue": 0, "maxValue": 100},
        "showTacticRowBackground": False,
        "hideDisabled": False,
    }
