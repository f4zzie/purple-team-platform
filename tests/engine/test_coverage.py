from __future__ import annotations

import pytest

from engine import attack
from engine.coverage import LatestVerdict, compute, navigator_layer, state_of, summary
from engine.verdicts import Verdict


def latest(technique: str, verdict: Verdict, simulation: str = "s") -> LatestVerdict:
    return LatestVerdict(technique, simulation, "d", f"run-{simulation}", verdict)


@pytest.mark.parametrize(
    ("rules", "verdicts", "state"),
    [
        (0, [], "no_rule"),
        (2, [], "rule_only"),
        (2, [Verdict.NOT_EXECUTED], "rule_only"),
        (2, [Verdict.DETECTED], "validated_detected"),
        (0, [Verdict.DETECTED_LATE], "validated_detected"),
        (2, [Verdict.TELEMETRY_MISSING], "telemetry_gap"),
        (2, [Verdict.DETECTED, Verdict.TELEMETRY_PARTIAL], "telemetry_gap"),
        (2, [Verdict.DETECTED, Verdict.TELEMETRY_MISSING, Verdict.MISSED_NO_RULE], "validated_failing"),
        (0, [Verdict.MISSED_NO_RULE], "validated_failing"),
        (2, [Verdict.POSSIBLY_DETECTED], "possibly_detected"),
        (2, [Verdict.DETECTED, Verdict.POSSIBLY_DETECTED], "possibly_detected"),
        (2, [Verdict.POSSIBLY_DETECTED, Verdict.TELEMETRY_MISSING], "telemetry_gap"),
        (2, [Verdict.EXECUTION_FAILED, Verdict.INSUFFICIENT_EVIDENCE], "rule_only"),
        (0, [Verdict.PREVENTED], "validated_prevented"),
        (0, [Verdict.PREVENTED, Verdict.DETECTED], "validated_prevented"),
    ],
)
def test_states(rules: int, verdicts: list[Verdict], state: str) -> None:
    assert state_of(rules, verdicts) == state


def test_compute_counts_rules_and_maps_old_ids() -> None:
    coverage = compute(
        [(("T1562.001", "T1059.001"), True), (("T1059.001",), False), (("T9999",), True)],
        [latest("T1059.001", Verdict.DETECTED), latest("T1562.001", Verdict.MISSED_NO_RULE, "x")],
    )
    assert set(coverage) == {"T1685", "T1059.001"}
    assert (coverage["T1059.001"].rules_enabled, coverage["T1059.001"].rules_total) == (1, 2)
    assert coverage["T1685"].state == "validated_failing"
    counts = summary(coverage)
    assert sum(counts.values()) == len(attack.bundle()["techniques"])
    assert (counts["validated_detected"], counts["validated_failing"]) == (1, 1)


def test_navigator_layer() -> None:
    layer = navigator_layer(compute([(("T1059.001",), True)], [latest("T1033", Verdict.DETECTED)]), "Lab", "d")
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"] == {"attack": "20", "navigator": "5.1.0", "layer": "4.5"}
    assert {t["techniqueID"]: t["score"] for t in layer["techniques"]} == {"T1059.001": 25, "T1033": 100}


def test_technique_relations() -> None:
    assert attack.relation("T1059.001", "t1059.001") == "exact"
    assert attack.relation("T1059", "T1059.001") == "child"
    assert attack.relation("T1059.001", "T1059") == "parent"
    assert attack.relation("T1059.001", "T1059.003") == "none"
    assert attack.relation("T1562.001", "T1685") == "exact"
    assert attack.best_relation(["T1033", "T1059.001"], ["T1059", "T1033"]) == "exact"
    assert attack.best_relation([], ["T1033"]) == "none"


def test_bundle_is_the_recorded_release() -> None:
    bundle = attack.bundle()
    assert bundle["version"] == "20.1"
    assert bundle["commit"] in bundle["source"]
    assert [t["short_name"] for t in bundle["tactics"]][:3] == [
        "reconnaissance",
        "resource-development",
        "initial-access",
    ]
    assert not set(bundle["replaced"]) & set(bundle["techniques"])
    assert set(bundle["replaced"].values()) - set(bundle["techniques"]) == set()
