"""Evaluate compiled rules against events, with an explanation of every decision."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from engine.events import Event
from engine.sigma import condition as cond
from engine.sigma.fields import resolve
from engine.sigma.rule import Item, LogSource, Selection, SigmaRule, Value, keyword_texts, scalar_text


@dataclass(slots=True)
class Explanation:
    """One node of the decision tree. Leaves are `item` nodes (one `Field|modifier: values` line)."""

    kind: str  # and | or | not | selection | group | item
    label: str
    matched: bool
    children: list[Explanation] = field(default_factory=list)
    field_name: str | None = None
    expected: list[str] = field(default_factory=list)
    actual: Any = None
    source_field: str | None = None
    reason: str = ""  # matched | field_absent | value_mismatch | excluded

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"kind": self.kind, "label": self.label, "matched": self.matched}
        if self.kind == "item":
            out |= {
                "field": self.field_name,
                "expected": self.expected[:20],
                "expected_total": len(self.expected),
                "actual": _shorten(self.actual),
                "source_field": self.source_field,
                "reason": self.reason,
            }
        if self.children:
            out["children"] = [c.to_dict() for c in self.children]
        return out


def _shorten(value: Any, limit: int = 500) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "..."
    if isinstance(value, list):
        return [_shorten(v) for v in value[:20]]
    return value


# --- matching -----------------------------------------------------------------------------------


def logsource_applies(source: LogSource, event: Event) -> bool:
    return (
        (source.product is None or source.product == event.product)
        and (source.category is None or source.category in event.categories)
        and (source.service is None or source.service == event.service)
    )


def _value_matches(value: Value, item: Item, event: Event, found: bool, actual: Any) -> bool:
    if value.kind == "exists":
        return found is bool(value.test(None))
    if value.kind == "null":
        return not found or actual is None
    if not found or actual is None:
        return False
    candidates = actual if isinstance(actual, list | tuple) else [actual]
    if value.kind == "fieldref":
        other_found, other, _ = resolve(event, value.ref or "")
        if not other_found or other is None:
            return False
        others = other if isinstance(other, list | tuple) else [other]
        return any(_compare_fields(c, o, value) for c in candidates for o in others)
    return any(value.test(c) for c in candidates if c is not None)


def _compare_fields(left: Any, right: Any, value: Value) -> bool:
    a, b = scalar_text(left), scalar_text(right)
    if not value.cased:
        a, b = a.lower(), b.lower()
    starts, ends = value.ref_mode
    if starts and ends:
        return b in a
    if starts:
        return a.startswith(b)
    if ends:
        return a.endswith(b)
    return a == b


def _item_matches(item: Item, event: Event, found: bool, actual: Any) -> bool:
    combine = all if item.all_values else any
    if item.field_name is None:
        texts = keyword_texts(event.fields)
        result = combine(any(v.test(t) or _keyword_in(v, t) for t in texts) for v in item.values)
    else:
        result = combine(_value_matches(v, item, event, found, actual) for v in item.values)
    return result is not item.negated


def _keyword_in(value: Value, text: str) -> bool:
    """Text keywords are compiled as substring tests; numbers need the same treatment here."""
    if value.kind in ("number", "bool"):
        return value.display.lower() in text.lower()
    return False


def _match_item(item: Item, event: Event) -> bool:
    found, actual, _ = resolve(event, item.field_name) if item.field_name else (False, None, "")
    return _item_matches(item, event, found, actual)


def _match_selection(selection: Selection, event: Event) -> bool:
    return any(all(_match_item(i, event) for i in group) for group in selection.groups)


def _match_node(node: cond.Node, selections: dict[str, Selection], event: Event, memo: dict[str, bool]) -> bool:
    if isinstance(node, cond.Ident):
        if node.name not in memo:
            memo[node.name] = _match_selection(selections[node.name], event)
        return memo[node.name]
    if isinstance(node, cond.Not):
        return not _match_node(node.child, selections, event, memo)
    results = (_match_node(c, selections, event, memo) for c in node.children)
    return all(results) if isinstance(node, cond.And) else any(results)


def detection_matches(selections: dict[str, Selection], conditions: Sequence[cond.Node], event: Event) -> bool:
    memo: dict[str, bool] = {}
    return any(_match_node(c, selections, event, memo) for c in conditions)


def matches(rule: SigmaRule, event: Event) -> bool:
    """True when the event belongs to the rule's log source and satisfies any of its conditions."""
    return logsource_applies(rule.logsource, event) and detection_matches(rule.selections, rule.conditions, event)


# --- explaining ---------------------------------------------------------------------------------


def _explain_item(item: Item, event: Event) -> Explanation:
    found, actual, source_field = resolve(event, item.field_name) if item.field_name else (False, None, "")
    matched = _item_matches(item, event, found, actual)
    if matched:
        reason = "matched"
    elif item.negated:
        reason = "excluded"
    elif item.field_name is not None and not found:
        reason = "field_absent"
    else:
        reason = "value_mismatch"
    return Explanation(
        "item",
        item.key,
        matched,
        field_name=item.field_name,
        expected=[v.display for v in item.values],
        actual=actual,
        source_field=source_field or None,
        reason=reason,
    )


def _explain_selection(selection: Selection, event: Event) -> Explanation:
    groups = []
    for index, group in enumerate(selection.groups):
        children = [_explain_item(i, event) for i in group]
        groups.append(Explanation("group", f"{selection.name}[{index}]", all(c.matched for c in children), children))
    if len(groups) == 1:
        return Explanation("selection", selection.name, groups[0].matched, groups[0].children)
    return Explanation("selection", selection.name, any(g.matched for g in groups), groups)


def _explain_node(node: cond.Node, selections: dict[str, Selection], event: Event) -> Explanation:
    if isinstance(node, cond.Ident):
        return _explain_selection(selections[node.name], event)
    if isinstance(node, cond.Not):
        child = _explain_node(node.child, selections, event)
        return Explanation("not", "not", not child.matched, [child])
    children = [_explain_node(c, selections, event) for c in node.children]
    if isinstance(node, cond.And):
        return Explanation("and", node.label, all(c.matched for c in children), children)
    return Explanation("or", node.label, any(c.matched for c in children), children)


def explain_detection(selections: dict[str, Selection], conditions: Sequence[cond.Node], event: Event) -> Explanation:
    trees = [_explain_node(c, selections, event) for c in conditions]
    if len(trees) == 1:
        return trees[0]
    return Explanation("or", "any condition", any(t.matched for t in trees), trees)


def explain(rule: SigmaRule, event: Event) -> Explanation:
    """The decision tree of the detection. The log source is not part of it; check that first."""
    return explain_detection(rule.selections, rule.conditions, event)


def positive_hits(tree: Explanation) -> int:
    """Matched items outside negations: how much of the described behaviour the event shows."""
    if tree.kind == "not":
        return 0
    if tree.kind == "item":
        return int(tree.matched)
    return sum(positive_hits(c) for c in tree.children)


def score(tree: Explanation) -> float:
    """0..1, how close the event came. Exclusions count only when they are what blocked the match."""
    if tree.matched:
        return 1.0
    if tree.kind in ("item", "not"):
        return 0.0
    if tree.kind in ("or",) or (tree.kind == "selection" and tree.children and tree.children[0].kind == "group"):
        return max(score(c) for c in tree.children)
    return sum(score(c) for c in tree.children if c.kind != "not" or not c.matched) / max(
        1, sum(1 for c in tree.children if c.kind != "not" or not c.matched)
    )


@dataclass(slots=True)
class Failure:
    """One concrete reason why a rule did not match."""

    selection: str
    item: str
    field_name: str | None
    reason: str  # field_absent | value_mismatch | excluded_by_filter
    expected: list[str]
    actual: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "selection": self.selection,
            "item": self.item,
            "field": self.field_name,
            "reason": self.reason,
            "expected": self.expected[:10],
            "expected_total": len(self.expected),
            "actual": _shorten(self.actual),
        }


def failures(tree: Explanation, selection: str = "") -> list[Failure]:
    """The decisive reasons: every failing part of an AND, the closest alternative of an OR."""
    if tree.matched:
        return []
    if tree.kind == "item":
        return [Failure(selection, tree.label, tree.field_name, tree.reason, tree.expected, tree.actual)]
    if tree.kind == "not":
        hits = _matched_items(tree.children[0], "")
        if not hits:
            return [Failure(selection, "negated condition", None, "excluded_by_filter", [], None)]
        return [Failure(sel, i.label, i.field_name, "excluded_by_filter", i.expected, i.actual) for sel, i in hits]
    name = tree.label if tree.kind == "selection" else selection
    if tree.kind == "or" or (tree.kind == "selection" and tree.children and tree.children[0].kind == "group"):
        best = max(tree.children, key=score)
        return failures(best, name)
    return [f for c in tree.children for f in failures(c, name)]


def _matched_items(tree: Explanation, selection: str) -> list[tuple[str, Explanation]]:
    name = tree.label if tree.kind == "selection" else selection
    if tree.kind == "item":
        return [(name, tree)] if tree.matched else []
    if tree.kind == "not":
        return []
    return [hit for c in tree.children if c.matched for hit in _matched_items(c, name)]
