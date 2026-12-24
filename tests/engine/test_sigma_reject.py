"""Whatever the evaluator cannot do must be refused at import, never treated as 'no match'."""

from __future__ import annotations

import pytest

from engine.sigma import SigmaError, UnsupportedSigma, parse_rule
from engine.sigma.evaluator import matches
from tests.support.factories import event, rule

HEAD = "title: T\nid: 11111111-1111-4111-8111-111111111111\nlogsource: {category: process_creation}\n"


@pytest.mark.parametrize(
    ("detection", "message"),
    [
        ("  s: {A: 1}\n  condition: s | count() > 5", "Aggregation"),
        ("  s: {A: 1}\n  timeframe: 5m\n  condition: s", "timeframe"),
        ("  s: {A: 1}\n  condition: 2 of s*", "Quantifier"),
        ("  s: {'A|expand': '%x%'}\n  condition: s", "expand"),
        ("  s: {'A|hour': 3}\n  condition: s", "timestamp-part"),
        ("  s: {'A|re': '(?=x)y'}\n  condition: s", "look-around"),
        ("  s: {'A|re': '(a)\\1'}\n  condition: s", "back-references"),
        ("  s: {'A|utf16|contains': x}\n  condition: s", "utf16"),
    ],
)
def test_unsupported_constructs(detection: str, message: str) -> None:
    with pytest.raises(UnsupportedSigma, match=message):
        parse_rule(HEAD + "detection:\n" + detection)


@pytest.mark.parametrize("top", ["correlation: {type: event_count}", "action: global", "filter: {rules: any}"])
def test_unsupported_documents(top: str) -> None:
    with pytest.raises(UnsupportedSigma):
        parse_rule(f"title: x\n{top}\n")


@pytest.mark.parametrize(
    ("detection", "message"),
    [
        ("  s: {A: 1}\n  condition: t", "undefined selection 't'"),
        ("  s: {A: 1}\n  condition: s and", "ends unexpectedly"),
        ("  s: {A: 1}\n  condition: (s", "Missing"),
        ("  s: {A: 1}\n  condition: s s", "Unexpected 's'"),
        ("  s: {A: 1}\n  condition: s AND s", "lower case"),
        ("  s: {A: 1}\n  condition: s*", "quantifier"),
        ("  s: {A: 1}\n  condition: 1 of x*", "does not match any selection"),
        ("  s: {A: 1}\n  condition: s & s", "Unexpected character"),
        ("  s: {A: 1}", "condition"),
        ("  s: {A: 1}\n  condition: ''", "condition"),
        ("  condition: s", "defines no selection"),
        ("  s: {}\n  condition: s", "empty"),
        ("  s: []\n  condition: s", "empty"),
        ("  s:\n  condition: s", "empty"),
        ("  s: {A: []}\n  condition: s", "empty value list"),
        ("  s: {A: {B: 1}}\n  condition: s", "plain values"),
        ("  s: {'A|nope': 1}\n  condition: s", "Unknown modifier"),
        ("  s: {'A|contains|contains': x}\n  condition: s", "repeated"),
        ("  s: {'A|contains': 5}\n  condition: s", "quote the value"),
        ("  s: {'A|gt': x}\n  condition: s", "needs a number"),
        ("  s: {'A|cidr': 10.0.0.1/8}\n  condition: s", "CIDR"),
        ("  s: {'A|exists': 'yes'}\n  condition: s", "exists"),
        ("  s: {'A|i': x}\n  condition: s", "flag without"),
        ("  s: {'A|re|contains': x}\n  condition: s", "only be followed"),
        ("  s: {'A|base64': 'a*'}\n  condition: s", "wildcards"),
        ("  s: {'A|base64offset|contains': a}\n  condition: s", "two bytes"),
        ("  s: {'A|contains': null}\n  condition: s", "null"),
        ("  s: {A: 1}\n  s: {B: 1}\n  condition: s", "Duplicate key"),
        ("  s: &x {A: 1}\n  t: *x\n  condition: s", "aliases"),
    ],
)
def test_invalid_rules(detection: str, message: str) -> None:
    with pytest.raises(SigmaError, match=message) as info:
        parse_rule(HEAD + "detection:\n" + detection)
    assert not isinstance(info.value, UnsupportedSigma)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("- a", "mapping"),
        ("id: x", "title"),
        ("title: x\nid: nope", "UUID"),
        ("title: x\nid: 11111111-1111-4111-8111-111111111111\nlevel: huge", "level"),
        (HEAD.replace("{category: process_creation}", "{}") + "detection: {s: {A: 1}, condition: s}", "logsource"),
        ("title: [", "Invalid YAML"),
        ("a: " + "[" * 60 + "]" * 60, "deeper"),
        ("title: " + "x" * 600_000, "larger"),
        ("title: a\n---\ntitle: b", "Invalid YAML"),
        ("title: !!python/object/apply:os.system ['true']", "Invalid YAML"),
    ],
)
def test_invalid_documents(text: str, message: str) -> None:
    with pytest.raises(SigmaError, match=message):
        parse_rule(text)


def test_deeply_nested_condition_is_refused() -> None:
    with pytest.raises(SigmaError, match="deeply"):
        rule("s:\n  A: 1\ncondition: " + "not " * 60 + "s")


def test_missing_tags_and_level_are_warnings_not_errors() -> None:
    compiled = parse_rule(HEAD + "detection:\n  s: {A: 1}\n  unused: {B: 1}\n  condition: s\n")
    assert compiled.level == "medium"
    assert any("No level" in w for w in compiled.warnings)
    assert any("unused" in w for w in compiled.warnings)
    assert any("technique" in w for w in compiled.warnings)
    assert matches(compiled, event({"A": "1"}))
