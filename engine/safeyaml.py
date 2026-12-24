"""Strict YAML loading: safe types only, no aliases, no duplicate keys, bounded size and depth.

Duplicate keys matter for detection content: PyYAML keeps the last one silently, which would drop
part of a selection and change what the rule matches.
"""

from __future__ import annotations

from collections.abc import Hashable
from typing import Any

import yaml

MAX_BYTES = 256 * 1024
MAX_DEPTH = 30


class YamlError(ValueError):
    """The document is not acceptable YAML."""


class _StrictLoader(yaml.SafeLoader):
    _depth = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise YamlError("YAML aliases are not accepted")
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise YamlError(f"YAML is nested deeper than {MAX_DEPTH} levels")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Hashable, Any]:
        seen: set[Any] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, Hashable):
                raise YamlError(f"Unhashable mapping key at line {key_node.start_mark.line + 1}")
            if key in seen:
                raise YamlError(f"Duplicate key '{key}' at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load(text: str, *, max_bytes: int = MAX_BYTES) -> Any:
    """Load exactly one YAML document."""
    if len(text.encode("utf-8", "surrogatepass")) > max_bytes:
        raise YamlError(f"Document is larger than {max_bytes} bytes")
    loader = _StrictLoader(text)
    try:
        return loader.get_single_data()
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise YamlError(f"Invalid YAML{where}: {getattr(exc, 'problem', None) or exc}") from exc
    except (RecursionError, ValueError) as exc:
        if isinstance(exc, YamlError):
            raise
        raise YamlError(f"Invalid YAML: {exc}") from exc
    finally:
        loader.dispose()
