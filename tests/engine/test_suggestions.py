"""Suggestions must be built from evidence, checked against the baseline, and really close the gap."""

from __future__ import annotations

import difflib
from datetime import date

import pytest
import yaml

from engine import rules, sigma
from engine.scenarios.baseline import baseline_events
from engine.scenarios.generator import FailureModes
from engine.simulations import library
from engine.simulations.model import SimulationDefinition
from engine.suggestions import Suggestion, _replace_selections, suggest
from engine.verdicts import FOUND, RuleEntry, Verdict
from tests.engine.test_library import RULES, simulate
from tests.support.factories import MARKER

TODAY = date(2026, 3, 1)
TEXTS = {sigma.parse_rule(t).id: t for t in rules.sources().values()}


def suggestions(
    sim: SimulationDefinition, modes: FailureModes | None = None, enabled: list[sigma.SigmaRule] | None = None
) -> list[Suggestion]:
    active = list(RULES.values()) if enabled is None else enabled
    made, result = simulate(sim, modes, active)
    entries = [RuleEntry(r, r in active) for r in RULES.values()]
    return suggest(sim, result, made.events, entries, TEXTS, TODAY)


@pytest.mark.parametrize("name", sorted(library.sources()))
def test_the_best_candidate_turns_the_miss_into_a_detection(name: str) -> None:
    """The whole loop, for every simulation: miss, suggest, add the rule, run again with new process ids."""
    sim = library.load()[name]
    made, missed = simulate(sim, enabled=[])
    assert missed.headline is Verdict.MISSED_NO_RULE
    found = suggest(sim, missed, made.events, [RuleEntry(r, False) for r in RULES.values()], TEXTS, TODAY)
    candidate = next(s for s in found if s.kind == "new_rule")
    assert candidate.event_ids
    assert set(candidate.event_ids) <= {e.id for e in made.events}
    assert "ptp-" not in candidate.content
    assert MARKER not in candidate.content
    rule = sigma.parse_rule(candidate.content)
    _, after = simulate(sim, enabled=[rule], seed=99)
    if name == "win-password-guessing":
        # Failed logons carry neither the marker nor a process of the run, so nothing can confirm the link.
        assert after.headline is Verdict.POSSIBLY_DETECTED
    else:
        assert after.headline in FOUND


@pytest.mark.parametrize("name", sorted(library.sources()))
def test_validated_offline_is_never_claimed_with_a_baseline_hit(name: str) -> None:
    sim = library.load()[name]
    for item in suggestions(sim, enabled=[]):
        if not item.content.startswith("title:"):
            continue
        rule = sigma.parse_rule(item.content)
        hits = sum(sigma.matches(rule, e) for e in baseline_events(sim.platform))
        assert item.validation.baseline_hits == hits
        assert (item.validation.status == "validated_offline") == (hits == 0 and item.validation.baseline_events > 0)


def test_revision_keeps_the_rule_and_adds_the_original_name() -> None:
    sim = library.load()["win-service-install"]
    modes = FailureModes(rename_binary=True)
    revision = suggestions(sim, modes)[0]
    assert (revision.kind, revision.validation.status) == ("revise_rule", "validated_offline")
    revised = sigma.parse_rule(revision.content)
    original = RULES[revision.rule_ids[0]]
    assert revised.id == original.id
    others = [r for r in RULES.values() if r.id != original.id]
    assert simulate(sim, modes)[1].headline is Verdict.MISSED_RULE_FAILED
    assert simulate(sim, modes, [*others, revised])[1].headline is Verdict.DETECTED
    # What the old version caught, the new one still catches.
    assert simulate(sim, None, [revised])[1].headline is Verdict.DETECTED


def test_a_disabled_rule_that_matches_is_suggested_first() -> None:
    found = suggestions(library.load()["win-shadow-copy-delete"], enabled=[])
    assert found[0].kind == "enable_rule"
    assert found[0].rule_ids


def test_a_collection_gap_yields_configuration_and_no_rule() -> None:
    sim = library.load()["win-registry-run-key"]
    found = suggestions(sim, FailureModes(drop_feeds=("registry_set",)))
    assert [s.kind for s in found] == ["enable_source"]
    assert "<RegistryEvent" in found[0].content
    all_gone = suggestions(sim, FailureModes(drop_feeds=("*",)))
    assert {s.kind for s in all_gone} == {"enable_source"}
    assert len(all_gone) == 2


def test_lost_and_late_alerts() -> None:
    sim = library.load()["win-shadow-copy-delete"]
    [lost] = suggestions(sim, FailureModes(suppress_alerts=True))
    assert lost.kind == "fix_alerting"
    [late] = suggestions(sim, FailureModes(alert_delay_seconds=600))
    assert late.kind == "reduce_latency"
    assert late.alert_ids


def test_nothing_is_suggested_for_success_or_for_a_failed_run() -> None:
    sim = library.load()["win-shadow-copy-delete"]
    assert suggestions(sim) == []
    assert suggestions(sim, FailureModes(fail_execution=True)) == []


def test_a_series_is_not_sold_as_a_finished_rule() -> None:
    [item] = suggestions(library.load()["win-password-guessing"])
    assert item.validation.status == "needs_review"
    assert any("threshold" in n for n in item.validation.notes)


def test_keys_are_stable() -> None:
    sim = library.load()["win-dns-beacon"]
    assert [s.key for s in suggestions(sim)] == [s.key for s in suggestions(sim)]


def test_a_revision_changes_no_other_line() -> None:
    revision = suggestions(library.load()["win-service-install"], FailureModes(rename_binary=True))[0]
    before = TEXTS[revision.rule_ids[0]].splitlines()
    changes = [x for x in difflib.ndiff(before, revision.content.splitlines()) if x[:2] in ("+ ", "- ")]
    assert any("OriginalFileName: sc.exe" in x for x in changes)
    start = next(i for i, x in enumerate(before) if "selection_sc:" in x)
    assert revision.content.splitlines()[: start + 1] == before[: start + 1]
    assert revision.content.splitlines()[-3:] == before[-3:]


@pytest.mark.parametrize("identifier", sorted(TEXTS))
def test_rewriting_selections_keeps_the_rest_of_every_shipped_rule(identifier: str) -> None:
    text = TEXTS[identifier]
    doc = yaml.safe_load(text)
    names = [k for k, v in doc["detection"].items() if isinstance(v, dict)]
    for name in names:
        doc["detection"][name] = [doc["detection"][name], {"OriginalFileName": "x.exe"}]
    content = _replace_selections(text, doc, names)
    assert yaml.safe_load(content) == doc
    head = text[: text.index("detection:")]
    assert content.startswith(head)


@pytest.mark.parametrize(
    "detection",
    [
        "detection: {s: {Image: a}, condition: s}\n",
        "detection:\n  s: {Image: a}\n  condition: s\n",
        "detection:\n  s:\n    Image: a  # why\n\n  # about the condition\n  condition: s\n",
        "detection:\n  condition: s\n  s:\n    CommandLine: |\n      one\n      two",
    ],
)
def test_rewriting_selections_in_unusual_layouts(detection: str) -> None:
    text = "title: T\n" + detection
    doc = yaml.safe_load(text)
    doc["detection"]["s"] = [{"Image": "a"}, {"OriginalFileName": "b"}]
    content = _replace_selections(text, doc, ["s"])
    assert yaml.safe_load(content) == doc
    assert ("# about the condition" in content) == ("# about the condition" in text)
