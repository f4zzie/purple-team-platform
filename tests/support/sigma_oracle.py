"""An independent evaluator used only as a test oracle.

Parsing, modifiers and the condition tree come from pySigma, the reference implementation. Leaves are
matched with Python's `re` on fully expanded values, so nothing but field lookup is shared with
engine.sigma.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

from engine.events import Event, iter_scalars
from engine.sigma.fields import resolve

_FLAGS = {
    SigmaRegularExpressionFlag.IGNORECASE: re.IGNORECASE,
    SigmaRegularExpressionFlag.MULTILINE: re.MULTILINE,
    SigmaRegularExpressionFlag.DOTALL: re.DOTALL,
}


def _text(value: Any) -> str:
    return str(value).lower() if isinstance(value, bool) else str(value)


class OracleRule:
    def __init__(self, text: str):
        rule = SigmaRule.from_yaml(text)
        self.trees = [c.parsed for c in rule.detection.parsed_condition]
        self._regexes: dict[int, re.Pattern[str]] = {}

    def matches(self, event: Event) -> bool:
        return any(self._node(t, event) for t in self.trees)

    def _node(self, node: Any, event: Event) -> bool:
        if isinstance(node, ConditionAND):
            return all(self._node(a, event) for a in node.args)
        if isinstance(node, ConditionOR):
            return any(self._node(a, event) for a in node.args)
        if isinstance(node, ConditionNOT):
            return not self._node(node.args[0], event)
        if isinstance(node, ConditionValueExpression):
            return any(self._keyword(node.value, _text(v)) for v in iter_scalars(event.fields))
        assert isinstance(node, ConditionFieldEqualsValueExpression), type(node)
        found, actual, _ = resolve(event, node.field)
        return self._leaf(node.value, event, found, actual)

    def _leaf(self, value: Any, event: Event, found: bool, actual: Any) -> bool:
        if isinstance(value, SigmaExpansion):
            return any(self._leaf(v, event, found, actual) for v in value.values)
        if isinstance(value, SigmaExists):
            return found == bool(value)
        if isinstance(value, SigmaNull):
            return not found or actual is None
        if not found or actual is None:
            return False
        if isinstance(actual, list):
            return any(self._leaf(value, event, True, a) for a in actual)
        if isinstance(value, SigmaFieldReference):
            other_found, other, _ = resolve(event, value.field)
            if not other_found or other is None:
                return False
            a, b = _text(actual), _text(other)
            if not value.cased:
                a, b = a.lower(), b.lower()
            if value.starts_with and value.ends_with:
                return b in a
            if value.starts_with:
                return a.startswith(b)
            return a.endswith(b) if value.ends_with else a == b
        return self._scalar(value, _text(actual))

    def _scalar(self, value: Any, actual: str) -> bool:
        if isinstance(value, SigmaString):
            return self._regex(value).fullmatch(actual) is not None
        if isinstance(value, SigmaRegularExpression):
            flags = 0
            for flag in value.flags:
                flags |= _FLAGS[flag]
            key = id(value)
            if key not in self._regexes:
                self._regexes[key] = re.compile(str(value.regexp.to_plain()), flags | re.ASCII)
            return self._regexes[key].search(actual) is not None
        if isinstance(value, SigmaCIDRExpression):
            try:
                return ipaddress.ip_address(actual) in ipaddress.ip_network(value.cidr)
            except ValueError:
                return False
        if isinstance(value, SigmaCompareExpression):
            try:
                number = float(actual)
            except ValueError:
                return False
            bound = float(value.number.number)
            return {"<": number < bound, "<=": number <= bound, ">": number > bound, ">=": number >= bound}[
                value.op.value
            ]
        if isinstance(value, SigmaBool):
            return actual.lower() == str(value).lower()
        if isinstance(value, SigmaNumber):
            try:
                return float(actual) == float(value.number)
            except ValueError:
                return False
        raise AssertionError(f"oracle cannot evaluate {type(value).__name__}")

    def _keyword(self, value: Any, actual: str) -> bool:
        if isinstance(value, SigmaExpansion):
            return any(self._keyword(v, actual) for v in value.values)
        if isinstance(value, SigmaString):
            return self._regex(value).search(actual) is not None
        if isinstance(value, SigmaRegularExpression):
            return self._scalar(value, actual)
        return str(value).lower() in actual.lower()

    def _regex(self, value: SigmaString) -> re.Pattern[str]:
        key = id(value)
        if key not in self._regexes:
            out = []
            for part in value.s:
                if part is SpecialChars.WILDCARD_MULTI:
                    out.append(".*")
                elif part is SpecialChars.WILDCARD_SINGLE:
                    out.append(".")
                else:
                    assert isinstance(part, str), part
                    out.append(re.escape(part))
            flags = re.DOTALL if isinstance(value, SigmaCasedString) else re.DOTALL | re.IGNORECASE
            self._regexes[key] = re.compile("".join(out), flags)
        return self._regexes[key]
