"""Write the route table of docs/API.md from the application itself.

Usage: uv run python scripts/build_api_doc.py [--check]
"""

from __future__ import annotations

import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI  # noqa: E402

from backend.app.config import Settings  # noqa: E402
from backend.app.main import create_app  # noqa: E402

DOC = ROOT / "docs" / "API.md"
START, END = "<!-- routes: start -->", "<!-- routes: end -->"
ROLES = {
    "require_viewer": "viewer",
    "require_analyst": "analyst",
    "require_admin": "admin",
    "current_agent": "agent token",
    "current_ingest_token": "ingest token",
}


def _dependencies(dependant: Any) -> Iterator[str]:
    for item in dependant.dependencies:
        yield getattr(item.call, "__name__", "")
        yield from _dependencies(item)


def table(app: FastAPI) -> str:
    """Method, path, role and fields of every route in the schema."""
    roles: dict[tuple[str, str], str] = {}

    def walk(items: Any) -> None:
        for route in items:
            inner = getattr(route, "original_router", None) or getattr(route, "app", None)
            if getattr(inner, "routes", None):
                walk(inner.routes)
            elif hasattr(route, "dependant"):
                names = set(_dependencies(route.dependant))
                role = next((label for name, label in ROLES.items() if name in names), "")
                for method in route.methods:
                    roles[(method, route.path.removeprefix("/api/v1"))] = role or (
                        "signed in" if "current_session" in names else "public"
                    )

    walk(app.routes)
    schema = app.openapi()
    lines = ["| Method | Path | Needs | Fields (query or body; * required) |", "|---|---|---|---|"]
    for path, methods in sorted(schema["paths"].items()):
        short = path.removeprefix("/api/v1")
        for method, item in methods.items():
            fields = [
                p["name"] + "*" * bool(p.get("required")) for p in item.get("parameters", []) if p["in"] == "query"
            ]
            content = item.get("requestBody", {}).get("content", {})
            for body in content.values():
                ref = body["schema"].get("$ref", "").rsplit("/")[-1]
                model = schema["components"]["schemas"].get(ref, {})
                fields += [name + "*" * (name in model.get("required", [])) for name in model.get("properties", {})]
            role = roles[(method.upper(), short)]
            lines.append(f"| {method.upper()} | `{short}` | {role} | {', '.join(fields)} |")
    return "\n".join(lines)


def render(app: FastAPI) -> str:
    text = DOC.read_text(encoding="utf-8")
    head, rest = text.split(START)
    return f"{head}{START}\n{table(app)}\n{END}{rest.split(END)[1]}"


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(Settings(_env_file=None, env="dev", database_url=f"sqlite:///{folder}/x.db"))  # type: ignore[call-arg]
        new = render(app)
    if "--check" in sys.argv:
        return 0 if new == DOC.read_text(encoding="utf-8") else 1
    DOC.write_text(new, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
