"""Build the compact ATT&CK bundle from the official MITRE STIX release.

Usage: uv run python scripts/build_attack_bundle.py enterprise-attack-<version>.json <commit>

The STIX file comes from https://github.com/mitre-attack/attack-stix-data . Only identifiers, names,
tactics, platforms and the revoked/deprecated mapping are kept; long descriptions are cut to one paragraph.
"""

from __future__ import annotations

import gzip
import json
import re
import sys
from pathlib import Path
from typing import Any

OUT = Path(__file__).resolve().parent.parent / "engine" / "data" / "attack-enterprise.json.gz"


def attack_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return str(ref.get("external_id"))
    return None


def first_paragraph(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text.split("\n")[0])
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?code>", "`", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= 420:
        return text
    return text[:420].rsplit(" ", 1)[0] + " ..."


def main() -> None:
    source, commit = Path(sys.argv[1]), sys.argv[2]
    objects = json.loads(source.read_text())["objects"]
    by_ref = {o["id"]: o for o in objects}
    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactics = [
        {
            "id": attack_id(by_ref[ref]),
            "short_name": by_ref[ref]["x_mitre_shortname"],
            "name": by_ref[ref]["name"],
        }
        for ref in matrix["tactic_refs"]
    ]
    techniques = {}
    for obj in objects:
        if obj["type"] != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = attack_id(obj)
        if tid is None:
            continue
        techniques[tid] = {
            "name": obj["name"],
            "tactics": [
                p["phase_name"] for p in obj.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack"
            ],
            "platforms": obj.get("x_mitre_platforms", []),
            "description": first_paragraph(obj.get("description", "")),
        }
    replaced = {}
    for obj in objects:
        if obj["type"] == "relationship" and obj["relationship_type"] == "revoked-by":
            old, new = by_ref.get(obj["source_ref"]), by_ref.get(obj["target_ref"])
            if old and new and old["type"] == "attack-pattern":
                old_id, new_id = attack_id(old), attack_id(new)
                if old_id and new_id and old_id != new_id:
                    replaced[old_id] = new_id
    # Follow chains (A -> B -> C) to the technique that is still active.
    for old_id in list(replaced):
        seen, target = {old_id}, replaced[old_id]
        while target in replaced and target not in seen:
            seen.add(target)
            target = replaced[target]
        replaced[old_id] = target
    bundle = {
        "name": collection["name"],
        "version": collection["x_mitre_version"],
        "source": f"https://github.com/mitre-attack/attack-stix-data/blob/{commit}/enterprise-attack/{source.name}",
        "commit": commit,
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "replaced": dict(sorted(replaced.items())),
    }
    data = json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode()
    with OUT.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as fh:
        fh.write(data)
    print(
        f"ATT&CK {bundle['version']}: {len(techniques)} techniques, {len(replaced)} replaced ids, {OUT.stat().st_size} bytes"
    )


if __name__ == "__main__":
    main()
