"""Sigma string values: escaping, wildcards and the string-transforming modifiers."""

from __future__ import annotations

import re
from base64 import b64encode
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

import re2

from engine.sigma.errors import SigmaError

DASHES = "-/\u2013\u2014\u2015"
_WINDASH = re.compile(r"\B[-/]\b")
_MAX_REGEX = 4096


class Special(Enum):
    MULTI = "*"
    SINGLE = "?"
    DASH = "dash"  # produced by |windash


Part = str | Special


def parse_string(text: str) -> tuple[Part, ...]:
    r"""Split a Sigma string into literals and wildcards.

    A backslash escapes `*`, `?` and `\`; before any other character it is a plain backslash.
    So `\*` is a literal asterisk, `\\*` is a backslash followed by a wildcard and `C:\Windows`
    needs no escaping.
    """
    parts: list[Part] = []
    literal: list[str] = []

    def flush() -> None:
        if literal:
            parts.append("".join(literal))
            literal.clear()

    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            literal.append(text[i + 1])
            i += 2
            continue
        if char in "*?":
            flush()
            parts.append(Special(char))
        else:
            literal.append(char)
        i += 1
    flush()
    return tuple(parts)


def _literal(parts: tuple[Part, ...], modifier: str) -> str:
    if any(isinstance(p, Special) for p in parts):
        raise SigmaError(f"Modifier '{modifier}' cannot be applied to a value with wildcards")
    return "".join(str(p) for p in parts)


@dataclass(frozen=True, slots=True)
class StringValue:
    parts: tuple[Part, ...]
    cased: bool = False
    bom: bool = False  # set by |utf16: the encoded bytes start with FF FE

    def contains(self) -> StringValue:
        return self.startswith().endswith()

    def startswith(self) -> StringValue:
        if self.parts and self.parts[-1] is Special.MULTI:
            return self
        return StringValue((*self.parts, Special.MULTI), self.cased, self.bom)

    def endswith(self) -> StringValue:
        if self.parts and self.parts[0] is Special.MULTI:
            return self
        return StringValue((Special.MULTI, *self.parts), self.cased, self.bom)

    def case_sensitive(self) -> StringValue:
        return StringValue(self.parts, True, self.bom)

    def windash(self) -> StringValue:
        out: list[Part] = []
        for part in self.parts:
            if isinstance(part, Special):
                out.append(part)
                continue
            pos = 0
            for match in _WINDASH.finditer(part):
                if match.start() > pos:
                    out.append(part[pos : match.start()])
                out.append(Special.DASH)
                pos = match.end()
            if pos < len(part):
                out.append(part[pos:])
        return StringValue(tuple(out), self.cased, self.bom)

    def wide(self, encoding: str, bom: bool = False) -> StringValue:
        out: list[Part] = []
        for part in self.parts:
            if isinstance(part, Special):
                out.append(part)
                continue
            try:
                out.append(part.encode(encoding).decode("utf-8"))
            except UnicodeDecodeError as exc:
                raise SigmaError("UTF-16 modifiers accept ASCII values only") from exc
        return StringValue(tuple(out), self.cased, bom)

    def _bytes(self, modifier: str) -> bytes:
        data = _literal(self.parts, modifier).encode()
        return b"\xff\xfe" + data if self.bom else data

    def base64(self) -> StringValue:
        return StringValue((b64encode(self._bytes("base64")).decode(),), self.cased)

    def base64offset(self) -> list[StringValue]:
        """The three encodings of the value at byte offsets 0, 1 and 2, without unstable edges."""
        data = self._bytes("base64offset")
        if len(data) < 2:
            # One offset would encode to nothing, and "contains nothing" matches every event.
            raise SigmaError("'|base64offset' needs a value of at least two bytes")
        start, end = (0, 2, 3), (None, -3, -2)
        return [
            StringValue((b64encode(b" " * i + data)[start[i] : end[(len(data) + i) % 3]].decode(),), self.cased)
            for i in range(3)
        ]

    def display(self) -> str:
        out = []
        for part in self.parts:
            if part is Special.DASH:
                out.append("[-/]")
            elif isinstance(part, Special):
                out.append(part.value)
            else:
                out.append(part.replace("*", r"\*").replace("?", r"\?"))
        return "".join(out)

    def compile(self) -> Callable[[str], bool]:
        """A predicate over the whole field value (case-insensitive unless `cased`)."""
        cased = self.cased
        parts = self.parts if cased else tuple(p if isinstance(p, Special) else p.lower() for p in self.parts)
        fold: Callable[[str], str] = str if cased else str.lower
        specials = [p for p in parts if isinstance(p, Special)]
        if not specials:
            exact = "".join(str(p) for p in parts)
            return lambda value: fold(value) == exact
        if all(p is Special.MULTI for p in specials):
            literals = [str(p) for p in parts if not isinstance(p, Special)]
            if not literals:
                return lambda value: True
            if len(literals) == 1:
                needle = literals[0]
                if parts[0] is Special.MULTI and parts[-1] is Special.MULTI:
                    return lambda value: needle in fold(value)
                if parts[0] is Special.MULTI:
                    return lambda value: fold(value).endswith(needle)
                return lambda value: fold(value).startswith(needle)
        pattern = compile_regex("".join(_regex_part(p) for p in parts), dotall=True, limit=None)
        return lambda value: pattern.fullmatch(_encodable(fold(value))) is not None


def _regex_part(part: Part) -> str:
    if part is Special.MULTI:
        return ".*"
    if part is Special.SINGLE:
        return "."
    if part is Special.DASH:
        return f"[{re.escape(DASHES)}]"
    return str(re2.escape(part))


def _encodable(value: str) -> str:
    """RE2 works on UTF-8, which cannot carry lone surrogates."""
    return value.encode("utf-8", "replace").decode("utf-8")


def compile_regex(
    pattern: str,
    *,
    ignorecase: bool = False,
    multiline: bool = False,
    dotall: bool = False,
    limit: int | None = _MAX_REGEX,
) -> re2._Regexp:
    """Compile with RE2: linear time, so an imported rule cannot stall the platform.

    RE2 has no look-around and no back-references. They raise here and the caller rejects the rule.
    """
    if limit is not None and len(pattern) > limit:
        raise SigmaError(f"Regular expression is longer than {limit} characters")
    options = re2.Options()
    options.log_errors = False
    flags = "".join(f for f, on in (("i", ignorecase), ("m", multiline), ("s", dotall)) if on)
    try:
        return re2.compile(f"(?{flags}){pattern}" if flags else pattern, options)
    except re2.error as exc:
        detail = exc.args[0] if exc.args else exc
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", "replace")
        raise SigmaError(f"RE2 rejects the regular expression: {detail}") from exc


def regex_search(pattern: re2._Regexp, value: str) -> bool:
    return pattern.search(_encodable(value)) is not None
