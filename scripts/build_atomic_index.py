"""Build the shipped Atomic Red Team index (descriptions only) from an unpacked checkout.

Usage: uv run python scripts/build_atomic_index.py <directory with T*/T*.yaml> <commit>
"""

from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from integrations.atomic import AtomicError, parse_atomics

OUT = Path(__file__).resolve().parent.parent / "integrations" / "data" / "atomic-index.json.gz"


def main() -> None:
    root, commit = Path(sys.argv[1]), sys.argv[2]
    rows, bad = [], []
    for path in sorted(root.glob("T*/T*.yaml")):
        try:
            rows += [t.to_dict() for t in parse_atomics(path.read_text(encoding="utf-8"), commit)]
        except AtomicError as exc:
            bad.append(f"{path.name}: {exc}")
    OUT.parent.mkdir(exist_ok=True)
    with OUT.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as fh:
        fh.write(json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode())
    print(f"{len(rows)} tests, {OUT.stat().st_size} bytes, rejected files: {bad}")


if __name__ == "__main__":
    main()
