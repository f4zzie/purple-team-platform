"""Built-in Sigma rules: an unmodified selection from SigmaHQ (Detection Rule License 1.1, see NOTICE)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

SIGMAHQ_COMMIT = "7e5653f48a85fd2e12f79f2ead7451776e49dce0"
_DIRECTORY = Path(__file__).parent / "sigmahq"


@lru_cache(maxsize=1)
def sources() -> dict[str, str]:
    """File stem -> rule text."""
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted(_DIRECTORY.glob("*.yml"))}
