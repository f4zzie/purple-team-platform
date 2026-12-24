"""The built-in simulation library."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from engine.simulations.model import SimulationDefinition, parse_definition

_DIRECTORY = Path(__file__).parent / "definitions"


@lru_cache(maxsize=1)
def sources() -> dict[str, str]:
    """Simulation id -> YAML text."""
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(_DIRECTORY.glob("*.yml"))}


@lru_cache(maxsize=1)
def load() -> dict[str, SimulationDefinition]:
    return {name: parse_definition(text) for name, text in sources().items()}
