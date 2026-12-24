"""How long the evaluation of one run takes for windows of different size.

    uv run python scripts/benchmark_engine.py [EVENTS ...]

Two situations on one host, built from the shipped simulation win-user-discovery and all shipped rules:
"busy host": the run's own events between unrelated process starts. "busy run": every event carries the run's marker.
The digest covers verdicts, evidence, duplicates and incorrect alerts, so two versions of the engine can be compared.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine import rules as builtin  # noqa: E402
from engine.correlation import RunWindow  # noqa: E402
from engine.events import Alert, Event  # noqa: E402
from engine.scenarios import generator  # noqa: E402
from engine.sigma.rule import parse_rule  # noqa: E402
from engine.simulations import library  # noqa: E402
from engine.verdicts import Execution, RuleEntry, RunFacts, evaluate  # noqa: E402

START = datetime(2026, 1, 5, 10, tzinfo=UTC)
MARKER, HOST = "ptp-0123456789ab", "WIN-LAB-01"
ALERTS = 500


def build(size: int, own: bool) -> tuple[list[Event], list[Alert]]:
    """The run's real events and alerts, filled up with copies of a process start and alerts about these."""
    definition = LIBRARY["win-user-discovery"]
    made = generator.run(definition, host=HOST, marker=MARKER, started_at=START, seed=1,
                         modes=generator.FailureModes(noise=0), enabled_rules=RULES)  # fmt: skip
    events, alerts = list(made.events), list(made.alerts)
    model = next(e for e in events if "process_creation" in e.categories and MARKER in str(e.fields))
    template = alerts[0] if alerts else None
    for n in range(size - len(events)):
        command = f"C:\\Tools\\worker.exe --job {n}" + (f" {MARKER}" if own else "")
        fields = model.fields | {
            "ProcessId": 20_000 + n, "ProcessGuid": f"{{bench-{n}}}", "ParentProcessId": 4, "ParentProcessGuid": "{none}",
            "CommandLine": command, "Image": "C:\\Tools\\worker.exe", "OriginalFileName": "worker.exe",
            "ParentCommandLine": "services.exe", "ParentImage": "C:\\Windows\\System32\\services.exe",
        }  # fmt: skip
        when = START + timedelta(milliseconds=n)
        events.append(replace(model, id=f"bench-{n}", timestamp=when, fields=fields, ecs={}, raw={}))
        if template and n < ALERTS:
            alerts.append(replace(template, id=f"bench-a{n}", timestamp=when, event_ids=(f"bench-{n}",),
                                  process_guid=f"{{bench-{n}}}", pid=20_000 + n, image="C:\\Tools\\worker.exe"))  # fmt: skip
    return events, alerts


def measure(size: int, own: bool) -> dict[str, object]:
    events, alerts = build(size, own)
    window = RunWindow(HOST, START, START + timedelta(minutes=2), MARKER)
    facts = RunFacts(window, Execution.EXECUTED, "completed")
    entries = [RuleEntry(r, True) for r in RULES]
    best = float("inf")
    for _ in range(3):
        began = time.perf_counter()
        result = evaluate(LIBRARY["win-user-discovery"], facts, events, alerts, entries)
        best = min(best, time.perf_counter() - began)
    facts_text = json.dumps(
        [[v.verdict, v.reason, sorted(v.event_ids), sorted(v.alert_ids), v.latency_seconds] for v in result.verdicts]
        + [result.duplicates, result.incorrect],
        sort_keys=True,
        default=str,
    )
    return {
        "situation": "busy run" if own else "busy host",
        "events": len(events),
        "alerts": len(alerts),
        "seconds": round(best, 3),
        "verdict": str(result.verdicts[0].verdict),
        "digest": hashlib.sha256(facts_text.encode()).hexdigest()[:12],
    }


if __name__ == "__main__":
    LIBRARY = library.load()
    RULES = [parse_rule(text) for _, text in sorted(builtin.sources().items())]
    print(f"Python {platform.python_version()}, {platform.machine()}, {len(RULES)} rules")
    for own in (False, True):
        for size in [int(a) for a in sys.argv[1:]] or [1000, 4000, 8000, 20_000]:
            print(json.dumps(measure(size, own)), flush=True)
