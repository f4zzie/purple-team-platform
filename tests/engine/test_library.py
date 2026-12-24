"""The built-in simulations, their synthetic telemetry and the built-in rules."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from engine import attack, rules, sigma
from engine.correlation import RunWindow
from engine.events import markers_in
from engine.scenarios.generator import FailureModes, SyntheticRun
from engine.scenarios.generator import run as generate
from engine.simulations import library
from engine.simulations.model import DefinitionError, SimulationDefinition, parse_definition
from engine.verdicts import Execution, RuleEntry, RunEvaluation, RunFacts, Verdict, evaluate
from tests.support.factories import HOST, MARKER, T0, at

AGENT_TESTS = Path(__file__).parents[2] / "integrations" / "agent" / "tests"
RULES = {r.id: r for r in map(sigma.parse_rule, rules.sources().values())}


def simulate(
    sim: SimulationDefinition,
    modes: FailureModes | None = None,
    enabled: list[sigma.SigmaRule] | None = None,
    seed: int = 7,
) -> tuple[SyntheticRun, RunEvaluation]:
    active = list(RULES.values()) if enabled is None else enabled
    made = generate(
        sim, host=HOST, marker=MARKER, started_at=T0, seed=seed, modes=modes or FailureModes(), enabled_rules=active
    )
    execution = Execution.NOT_EXECUTED if made.failure else Execution.EXECUTED
    facts = RunFacts(RunWindow(HOST, T0, made.ended_at, MARKER), execution, "completed", made.failure or "")
    entries = [RuleEntry(r, r in active) for r in RULES.values()] + [
        RuleEntry(r, True) for r in active if r.id not in RULES
    ]
    return made, evaluate(sim, facts, made.events, made.alerts, entries)


def test_breadth() -> None:
    sims = library.load()
    techniques = {s.technique for s in sims.values()}
    tactics = {t for s in sims.values() for t in s.tactics}
    assert len(techniques) >= 15
    assert len(tactics) >= 8
    assert {s.platform for s in sims.values()} == {"windows", "linux"}


@pytest.mark.parametrize("name", sorted(library.sources()))
def test_file_name_equals_id_and_telemetry_is_generated(name: str) -> None:
    sim = library.load()[name]
    assert sim.id == name
    made, result = simulate(sim)
    for verdict in result.verdicts:
        assert [(c.id, c.status) for c in verdict.telemetry if c.required and c.status != "satisfied"] == []
        assert verdict.verdict in (Verdict.DETECTED, Verdict.MISSED_NO_RULE)
    assert all(e.raw["tags"] == ["synthetic"] for e in made.events)
    assert made.ended_at > T0


@pytest.mark.parametrize("name", sorted(library.sources()))
def test_dropping_everything_is_always_a_collection_gap(name: str) -> None:
    _, result = simulate(library.load()[name], FailureModes(drop_feeds=("*",)))
    assert result.headline is Verdict.TELEMETRY_MISSING


@pytest.mark.parametrize("name", sorted(library.sources()))
def test_without_rules_everything_is_missed_for_lack_of_a_rule(name: str) -> None:
    _, result = simulate(library.load()[name], enabled=[])
    assert result.headline is Verdict.MISSED_NO_RULE


def test_generation_is_reproducible_and_seeded() -> None:
    sim = library.load()["win-scheduled-task"]
    first, second, other = simulate(sim)[0], simulate(sim)[0], simulate(sim, seed=8)[0]
    assert (first.events, first.alerts) == (second.events, second.alerts)
    assert {e.id for e in first.events} != {e.id for e in other.events}


def test_two_runs_with_one_seed_share_behaviour_but_no_identity() -> None:
    """Shared GUIDs or record numbers would let one run's telemetry stand in for the other's."""
    sim = library.load()["win-scheduled-task"]
    a, b = (
        generate(
            sim, host=HOST, marker=m, started_at=T0, seed=7, modes=FailureModes(stray_alert=True), enabled_rules=[]
        )
        for m in ("ptp-00000000000a", "ptp-00000000000b")
    )
    assert [(e.timestamp, e.categories, e.fields.get("Image")) for e in a.events] == [
        (e.timestamp, e.categories, e.fields.get("Image")) for e in b.events
    ]
    assert not {e.id for e in a.events} & {e.id for e in b.events}
    assert not {e.process_guid for e in a.events if e.process_guid} & {e.process_guid for e in b.events}
    assert not {x.id for x in a.alerts} & {x.id for x in b.alerts}


def test_an_earlier_run_with_the_same_seed_does_not_fill_a_telemetry_gap() -> None:
    sim = library.load()["win-user-discovery"]
    common = {"host": HOST, "seed": 7, "enabled_rules": list(RULES.values())}
    healthy = generate(sim, marker="ptp-00000000000a", started_at=T0, modes=FailureModes(noise=0), **common)  # type: ignore[arg-type]
    start = at(120)
    modes = FailureModes(noise=0, drop_feeds=("*",))
    broken = generate(sim, marker="ptp-00000000000b", started_at=start, modes=modes, **common)  # type: ignore[arg-type]
    facts = RunFacts(RunWindow(HOST, start, broken.ended_at, "ptp-00000000000b"), Execution.EXECUTED, "completed")
    entries = [RuleEntry(r, True) for r in RULES.values()]
    result = evaluate(sim, facts, healthy.events + broken.events, healthy.alerts + broken.alerts, entries)
    assert result.headline is Verdict.TELEMETRY_MISSING
    assert result.verdicts[0].alert_ids == []


def test_failure_modes() -> None:
    sim = library.load()["win-service-install"]
    assert simulate(sim)[1].headline is Verdict.DETECTED
    assert simulate(sim, FailureModes(rename_binary=True))[1].headline is Verdict.MISSED_RULE_FAILED
    assert simulate(sim, FailureModes(alert_delay_seconds=900))[1].headline is Verdict.DETECTED_LATE
    assert simulate(sim, FailureModes(suppress_alerts=True))[1].headline is Verdict.MISSED_ALERT_NOT_RAISED
    assert simulate(sim, FailureModes(drop_feeds=("system",)))[1].headline is Verdict.TELEMETRY_PARTIAL
    assert simulate(sim, FailureModes(fail_execution=True))[1].headline is Verdict.NOT_EXECUTED
    duplicated = simulate(sim, FailureModes(duplicate_alerts=3))[1]
    assert duplicated.headline is Verdict.DETECTED
    assert len(duplicated.duplicates[0]["duplicate_ids"]) == 3
    stray = simulate(sim, FailureModes(stray_alert=True, noise=0))[1]
    assert [i["kind"] for i in stray.incorrect] == ["entity_mismatch"]
    skewed = simulate(sim, FailureModes(clock_skew_seconds=45))[1]
    assert "NEGATIVE_LATENCY" in skewed.verdicts[0].flags


def test_noise_never_carries_the_marker() -> None:
    sim = library.load()["win-powershell-encoded"]
    quiet, loud = simulate(sim, FailureModes(noise=0))[0], simulate(sim, FailureModes(noise=100))[0]
    assert len(loud.events) - len(quiet.events) == 100
    marked = [e for e in loud.events if markers_in(e.fields)]
    assert len(marked) == len([e for e in quiet.events if markers_in(e.fields)])


@pytest.mark.parametrize(
    "bad", [{"noise": 501}, {"duplicate_alerts": -1}, {"alert_delay_seconds": 1e9}, {"clock_skew_seconds": 1e9}]
)
def test_failure_mode_limits(bad: dict[str, float]) -> None:
    with pytest.raises(ValueError, match=r"must be|limited"):
        FailureModes(**bad)  # type: ignore[arg-type]


def test_lab_agent_digests_are_those_of_the_shipped_tests() -> None:
    linked = [s for s in library.load().values() if s.lab_agent]
    assert len(linked) >= 4
    for sim in linked:
        assert sim.lab_agent is not None
        path = AGENT_TESTS / f"{sim.lab_agent.test_id}.json"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == sim.lab_agent.sha256
        assert json.loads(path.read_text())["technique"] == sim.technique


def test_builtin_rules_are_valid_and_tagged_with_known_techniques() -> None:
    from sigma.rule import SigmaRule as Reference

    assert len(RULES) == len(rules.sources()) == 51
    for text in rules.sources().values():
        assert Reference.from_yaml(text).errors == []
    assert all(attack.exists(t) for r in RULES.values() for t in r.techniques)


VALID = library.sources()["win-rundll32-proxy"]


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("T1218.011\nplat", "T1562.001\nplat", "replaced by T1685"),
        ("T1218.011\nplat", "T9999\nplat", "not in ATT&CK"),
        ("platform: windows", "platform: amiga", "platform"),
        ("id: win-rundll32-proxy", "id: ../../etc", "id"),
        ("category: process_creation", "color: red", "category|color"),
        ("OriginalFileName: RUNDLL32.EXE\n      arg", "'X|nope': 1\n      arg", "Unknown modifier"),
        ("techniques: [T1218.011]\n    sev", "sev", "at least one rule or technique"),
        ("severity: medium", "severity: huge", "severity"),
        ("severity: medium", "telemetry: [nothing]", "unknown telemetry"),
        ("- event: process", "- event: explode", "event"),
        ("- event: process\n", "- event: process\n      parent: ghost\n", "ghost"),
        ("references: [", "references: ['javascript:alert(1)', ", "not an http"),
        ("synthetic:", "command: [rm]\nsynthetic:", "command"),
    ],
)
def test_invalid_definitions(old: str, new: str, message: str) -> None:
    assert old in VALID
    with pytest.raises(DefinitionError, match=message):
        parse_definition(VALID.replace(old, new, 1))


def test_window_constants() -> None:
    assert (at(1) - T0).total_seconds() == 1
