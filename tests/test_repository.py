"""What the build pulls in is fixed by content, so nobody can exchange it behind a tag."""

from __future__ import annotations

import re

import pytest
import yaml

from backend.app.config import ROOT

WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))
COMPOSE = [ROOT / "docker-compose.yml", ROOT / "lab/compose.yml"]
DIGEST = re.compile(r"\S+:\S+@sha256:[0-9a-f]{64}")


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_actions_are_pinned_to_commits(path) -> None:
    uses = re.findall(r"uses:\s*(\S+)", path.read_text())
    assert uses
    assert [u for u in uses if not re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u)] == []


@pytest.mark.parametrize("path", [ROOT / "Dockerfile", ROOT / "lab/host/Dockerfile"], ids=lambda p: p.parent.name)
def test_base_images_are_pinned_to_digests(path) -> None:
    text = path.read_text()
    images = re.findall(r"^FROM (\S+)|--from=(\S+/\S+)", text, re.MULTILINE)
    assert images
    assert [i for pair in images for i in pair if i and not DIGEST.fullmatch(i)] == []


@pytest.mark.parametrize("path", COMPOSE, ids=lambda p: p.parent.name)
def test_containers_are_limited_and_local(path) -> None:
    for name, service in yaml.safe_load(path.read_text())["services"].items():
        assert "build" in service or DIGEST.fullmatch(service["image"]), name
        assert service["mem_limit"], name
        assert service["pids_limit"], name
        assert not service.get("privileged"), name
        assert all(str(p).startswith("127.0.0.1:") for p in service.get("ports", [])), name


def test_images_used_by_the_workflow_are_pinned() -> None:
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    images = re.findall(r"(?:image: |\s)((?:ghcr\.io/)?[\w.-]+(?:/[\w.-]+)*:v?\d[\w.]*(?:@\S+)?)", text)
    assert len(images) == 3
    assert [i for i in images if not DIGEST.fullmatch(i)] == []
