"""Conformance against SigmaHQ: its own regression samples, and pySigma as an independent oracle.

The full corpus is checked by scripts/sigma_conformance.py; this is the vendored subset.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import pytest

from engine import rules as builtin
from engine.events import Event
from engine.normalize import windows
from engine.scenarios.baseline import baseline_events
from engine.sigma import SigmaRule, explain, logsource_applies, matches, parse_rule
from engine.sigma.strings import StringValue, parse_string
from tests.support.sigma_oracle import OracleRule

FIXTURES = Path(__file__).parent.parent / "fixtures" / "sigmahq"
IDS = sorted(p.stem for p in FIXTURES.glob("*.yml"))


@lru_cache(maxsize=1)
def corpus() -> dict[str, tuple[SigmaRule, OracleRule]]:
    texts = [(FIXTURES / f"{i}.yml").read_text(encoding="utf-8") for i in IDS] + list(builtin.sources().values())
    return {r.id: (r, OracleRule(t)) for t in texts for r in [parse_rule(t)]}


@lru_cache(maxsize=1)
def samples() -> dict[str, list[Event]]:
    return {i: windows.parse((FIXTURES / f"{i}.json").read_text(encoding="utf-8-sig")).events for i in IDS}


def test_the_fixture_set_is_complete() -> None:
    assert len(IDS) == 93
    assert all(samples().values())


@pytest.mark.parametrize("rule_id", IDS)
def test_rule_matches_the_sample_sigmahq_recorded_for_it(rule_id: str) -> None:
    compiled = corpus()[rule_id][0]
    assert any(matches(compiled, e) for e in samples()[rule_id])


def test_agrees_with_the_pysigma_oracle_on_every_pair() -> None:
    events = [e for group in samples().values() for e in group]
    events += [*baseline_events("windows"), *baseline_events("linux")]
    pairs = hits = 0
    for compiled, oracle in corpus().values():
        for target in events:
            if not logsource_applies(compiled.logsource, target):
                continue
            pairs += 1
            ours = matches(compiled, target)
            hits += ours
            assert ours == oracle.matches(target), (compiled.title, target.fields)
            assert explain(compiled, target).matched == ours
    assert pairs > 5000
    assert hits > 93


def test_string_modifiers_equal_pysigma() -> None:
    """Compare the parsed parts of modified strings with the reference implementation."""
    from sigma.rule.detection import SigmaDetectionItem
    from sigma.types import SigmaExpansion, SpecialChars

    def reference(chain: str, text: str) -> set[tuple[str, ...]]:
        out = set()
        for value in SigmaDetectionItem.from_mapping(f"F|{chain}", text).value:
            for item in value.values if isinstance(value, SigmaExpansion) else [value]:
                out.add(
                    tuple(
                        "*" if p is SpecialChars.WILDCARD_MULTI else "?" if isinstance(p, SpecialChars) else p
                        for p in item.s
                    )
                )
        return out

    def ours(chain: str, text: str) -> set[tuple[str, ...]]:
        values = [StringValue(parse_string(text))]
        for mod in chain.split("|"):
            if mod == "base64offset":
                values = [o for v in values for o in v.base64offset()]
            elif mod == "wide":
                values = [v.wide("utf-16le") for v in values]
            elif mod == "utf16":
                values = [v.wide("utf-16le", bom=True) for v in values]
            else:
                values = [getattr(v, mod)() for v in values]
        return {tuple(p if isinstance(p, str) else p.value for p in v.parts) for v in values}

    for text in ("plain", r"C:\Windows\*", r"\\srv\c$", r"a\*b", "*x*", "?", "ab"):
        for chain in ("contains", "startswith", "endswith"):
            assert ours(chain, text) == reference(chain, text), (chain, text)
    for text in ("ab", "abc", "abcd", "http://", "cmd.exe"):
        for chain in (
            "base64",
            "base64offset",
            "wide|base64",
            "wide|base64offset",
            "utf16|base64offset",
            "base64offset|contains",
        ):
            assert ours(chain, text) == reference(chain, text), (chain, text)
