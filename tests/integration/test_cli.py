"""The command line, as a user calls it."""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path

import pytest

from backend.app import cli
from backend.app.config import ROOT, get_settings


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    get_settings.cache_clear()
    yield tmp_path  # type: ignore[misc]
    get_settings.cache_clear()


def test_from_nothing_to_a_seeded_platform(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["init"]) == 0
    env = home / ".env"
    if os.name == "posix":
        assert stat.S_IMODE(env.stat().st_mode) == 0o600
    secret = next(line for line in env.read_text().splitlines() if line.startswith("PTP_SECRET_KEY="))
    assert len(secret) > 60
    assert secret.split("=", 1)[1] not in capsys.readouterr().out
    before = env.read_text()
    assert cli.main(["init"]) == 0
    assert env.read_text() == before, "an existing file is left alone"

    with pytest.raises(SystemExit, match="ptp migrate"):
        cli.main(["seed-demo"])
    assert cli.main(["migrate"]) == 0
    assert "32 simulations, 51 rules" in capsys.readouterr().out
    assert cli.main(["migrate"]) == 0
    assert "0 simulations, 0 rules, 0 Atomic" in capsys.readouterr().out

    assert cli.main(["create-admin", "Alice", "--generate"]) == 0
    out = capsys.readouterr().out
    assert "Created admin 'alice'" in out
    assert len(out.rsplit(": ", 1)[1].strip()) == 24
    assert cli.main(["create-admin", "alice", "--generate"]) == 1

    assert cli.main(["seed-demo"]) == 0
    out = capsys.readouterr().out
    for name in ("DETECTED", "DETECTED_LATE", "MISSED_NO_RULE", "TELEMETRY_MISSING", "NOT_EXECUTED"):
        assert f"  {name}: " in out
    assert cli.main(["seed-demo"]) == 0
    assert "exists already" in capsys.readouterr().out


def test_password_from_stdin_must_be_strong(
    home: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cli.main(["init"])
    cli.main(["migrate"])
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert cli.main(["create-admin", "bob"]) == 1
    assert "at least 12" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO("a-long-enough-phrase\n"))
    assert cli.main(["create-admin", "bob", "--role", "viewer"]) == 0


def test_production_without_a_secret_does_not_start(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["migrate"]) == 2, "the default environment is production"
    assert "PTP_SECRET_KEY" in capsys.readouterr().err


def test_import_atomics_from_a_file(home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["init"])
    cli.main(["migrate"])
    capsys.readouterr()
    path = ROOT / "tests" / "fixtures" / "atomics" / "T1033.yaml"
    assert cli.main(["import-atomics", "--file", str(path)]) == 0
    assert capsys.readouterr().out.startswith("0 added, ")
