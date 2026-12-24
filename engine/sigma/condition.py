"""Condition grammar: `not` > `and` > `or`, parentheses, `1|any|all of <pattern>|them`."""

from __future__ import annotations

import re
from dataclasses import dataclass

from engine.sigma.errors import SigmaError, UnsupportedSigma

_TOKEN = re.compile(r"\s*(?:([()])|([A-Za-z0-9_\-*]+)|(\S))")
_MAX_TOKENS = 400
_MAX_DEPTH = 40


@dataclass(frozen=True, slots=True)
class Ident:
    name: str


@dataclass(frozen=True, slots=True)
class Not:
    child: Node


@dataclass(frozen=True, slots=True)
class And:
    children: tuple[Node, ...]
    label: str = "and"


@dataclass(frozen=True, slots=True)
class Or:
    children: tuple[Node, ...]
    label: str = "or"


Node = Ident | Not | And | Or


def tokenize(text: str) -> list[str]:
    tokens = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        if match is None:
            break
        paren, word, other = match.groups()
        if other == "|":
            raise UnsupportedSigma(
                "Aggregation expressions in the condition ('| count() ...', '| near ...') are not supported"
            )
        if other:
            raise SigmaError(f"Unexpected character '{other}' in condition")
        tokens.append(paren or word)
        pos = match.end()
        if len(tokens) > _MAX_TOKENS:
            raise SigmaError("Condition is too long")
    if not tokens:
        raise SigmaError("Condition is empty")
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]):
        self.tokens, self.names, self.pos, self.depth = tokens, names, 0, 0

    def peek(self, ahead: int = 0) -> str | None:
        index = self.pos + ahead
        return self.tokens[index] if index < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SigmaError("Condition ends unexpectedly")
        self.pos += 1
        return token

    def parse(self) -> Node:
        node = self.disjunction()
        if (extra := self.peek()) is not None:
            hint = " (operators must be lower case)" if extra.lower() in ("and", "or", "not") else ""
            raise SigmaError(f"Unexpected '{extra}' in condition{hint}")
        return node

    def disjunction(self) -> Node:
        items = [self.conjunction()]
        while self.peek() == "or":
            self.take()
            items.append(self.conjunction())
        return items[0] if len(items) == 1 else Or(tuple(items))

    def conjunction(self) -> Node:
        items = [self.negation()]
        while self.peek() == "and":
            self.take()
            items.append(self.negation())
        return items[0] if len(items) == 1 else And(tuple(items))

    def negation(self) -> Node:
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise SigmaError("Condition is nested too deeply")
        try:
            if self.peek() == "not":
                self.take()
                return Not(self.negation())
            return self.operand()
        finally:
            self.depth -= 1

    def operand(self) -> Node:
        token = self.take()
        if token == "(":
            node = self.disjunction()
            if self.peek() != ")":
                raise SigmaError("Missing ')' in condition")
            self.take()
            return node
        if token in (")", "and", "or"):
            raise SigmaError(f"Unexpected '{token}' in condition")
        if self.peek() == "of":
            return self.selector(token)
        if "*" in token:
            raise SigmaError(f"'{token}' needs a quantifier such as '1 of {token}'")
        if token not in self.names:
            raise SigmaError(f"Condition refers to undefined selection '{token}'")
        return Ident(token)

    def selector(self, quantifier: str) -> Node:
        self.take()  # "of"
        if quantifier not in ("1", "any", "all"):
            raise UnsupportedSigma(f"Quantifier '{quantifier} of' is not supported; use '1 of' or 'all of'")
        pattern = self.take()
        if pattern in ("(", ")"):
            raise SigmaError("Expected a selection pattern after 'of'")
        if pattern == "them":
            chosen = [n for n in self.names if not n.startswith("_")]
        else:
            regex = re.compile(".*".join(re.escape(p) for p in pattern.split("*")))
            chosen = [
                n for n in self.names if regex.fullmatch(n) and (pattern.startswith("_") or not n.startswith("_"))
            ]
        if not chosen:
            raise SigmaError(f"'{quantifier} of {pattern}' does not match any selection")
        children = tuple(Ident(n) for n in chosen)
        label = f"{quantifier} of {pattern}"
        return And(children, label) if quantifier == "all" else Or(children, label)


def parse_condition(text: str, names: list[str]) -> Node:
    return _Parser(tokenize(text), names).parse()


def referenced(node: Node) -> set[str]:
    if isinstance(node, Ident):
        return {node.name}
    if isinstance(node, Not):
        return referenced(node.child)
    return set().union(*(referenced(c) for c in node.children))
