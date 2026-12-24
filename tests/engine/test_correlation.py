from __future__ import annotations

from engine.correlation import RunWindow, correlate, fit_alert
from tests.support.factories import HOST, MARKER, OTHER_MARKER, T0, alert, at, event, process


def window(**kw: object) -> RunWindow:
    return RunWindow(**{"host": HOST, "started_at": T0, "ended_at": at(30), "marker": MARKER, **kw})  # type: ignore[arg-type]


def test_marker_then_ancestry_then_unrelated() -> None:
    events = [
        process("a", 1, "agent.exe", f"agent {MARKER}"),
        process("b", 2, "cmd.exe", "cmd", parent="{a}"),
        process("c", 3, "whoami.exe", "whoami", parent="{b}"),
        process("noise", 4, "chrome.exe", "chrome", parent="{explorer}"),
        event({}, id="reg", timestamp=at(3), categories=("registry_set",), ecs={"process.entity_id": "{c}"}),
    ]
    corr = correlate(window(), events)
    assert corr.anchored
    assert corr.events["a"].method == "marker"
    assert {corr.events[i].method for i in ("b", "c", "reg")} == {"process_ancestry"}
    assert corr.events["noise"].method == "host_window"
    assert not corr.strong("noise")


def test_ancestry_does_not_depend_on_event_order() -> None:
    chain = [process(str(i), 5 - i * 0.1, "x.exe", MARKER if i == 0 else "x", parent=f"{{{i - 1}}}") for i in range(6)]
    corr = correlate(window(), list(reversed(chain)))
    assert all(corr.strong(str(i)) for i in range(6))


def test_other_hosts_and_other_runs_are_excluded() -> None:
    events = [
        process("mine", 1, "a.exe", MARKER),
        process("theirs", 2, "a.exe", OTHER_MARKER),
        process("their-child", 3, "b.exe", "b", parent="{theirs}"),
        process("elsewhere", 1, "a.exe", MARKER, host="WIN-02"),
    ]
    corr = correlate(window(), events)
    assert set(corr.events) == {"mine"}
    assert corr.foreign == {"theirs", "their-child"}


def test_host_names_compare_without_case_and_domain() -> None:
    corr = correlate(window(), [process("a", 1, "x", MARKER, host="win-01.lab.example")])
    assert corr.anchored
    # ... but an address is not a name with a domain.
    assert not correlate(window(host="10.0.0.1"), [process("a", 1, "x", MARKER, host="10.0.0.2")]).anchored


def test_window_only_when_nothing_better_exists() -> None:
    events = [process("in", 10, "a.exe", "a"), process("before", -60, "a.exe", "a"), process("after", 90, "a.exe", "a")]
    corr = correlate(window(), events)
    assert not corr.anchored
    assert {i: a.method for i, a in corr.events.items()} == {"in": "host_window"}


def test_agent_pid_anchors_and_links_pid_only_sources() -> None:
    events = [
        process("run", 1, "/usr/bin/id", "id", guid="", pid=500),
        process("late", 300, "/usr/bin/id", "id", guid="", pid=500),  # a reused PID long after the run
    ]
    corr = correlate(window(agent_pid=500), events)
    assert corr.events["run"].method == "agent_pid"
    assert "late" not in corr.events


def test_pid_bridges_sources_with_and_without_guid() -> None:
    events = [
        process("ps", 1, "powershell.exe", MARKER, pid=4242),
        event(
            {}, id="script", timestamp=at(2), categories=("ps_script",), service="powershell", ecs={"process.pid": 4242}
        ),
        event({}, id="other", timestamp=at(2), categories=("ps_script",), service="powershell", ecs={"process.pid": 9}),
    ]
    corr = correlate(window(), events)
    assert (corr.events["script"].method, corr.events["script"].confidence) == ("process_ancestry", 0.8)
    assert corr.events["other"].method == "host_window"


def test_measured_skew_moves_events_into_the_window() -> None:
    events = [process("a", 610, "x.exe", "x")]
    assert not correlate(window(), events).events
    assert "a" in correlate(window(clock_skew_seconds=600.0), events).events


def test_marker_outside_the_window_is_kept_and_flagged() -> None:
    corr = correlate(window(), [process("a", 610, "x.exe", MARKER)])
    assert corr.events["a"].outside_window


def test_alert_fit() -> None:
    events = [
        process("a", 1, "agent.exe", MARKER, pid=10),
        process("b", 2, "cmd.exe", "cmd", parent="{a}", pid=11),
        process("n", 2, "chrome.exe", "chrome", pid=12),
    ]
    win = window()
    corr = correlate(win, events)
    causal = [events[1]]

    def fit(**kw: object) -> tuple[bool | None, str]:
        result = fit_alert(alert("x", 5, **kw), win, corr, causal)
        return result.fits, result.method

    assert fit(event_ids=("b",)) == (True, "event")
    assert fit(event_ids=("a",)) == (True, "event")
    assert fit(event_ids=("n",)) == (False, "other_event")
    assert fit(process_guid="{B}") == (True, "process")
    assert fit(process_guid="{n}") == (False, "other_process")
    assert fit(pid=11) == (True, "process")
    assert fit(pid=12) == (False, "other_process")
    assert fit(image="CMD.exe") == (True, "image")
    assert fit(image="other.exe") == (False, "other_image")
    assert fit() == (None, "host_window")
    assert fit(host="WIN-02") == (False, "other_host")
    assert fit(raw={"log": MARKER}) == (True, "marker")
    assert fit(raw={"log": OTHER_MARKER}, process_guid="{b}") == (False, "other_run")
