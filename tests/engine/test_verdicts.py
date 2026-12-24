"""One section per verdict, then the borders between them. Times are seconds after the run started."""

from __future__ import annotations

from typing import Any

import pytest

from engine.events import Alert, Event
from engine.simulations.model import SimulationDefinition
from engine.verdicts import (
    CONCLUSIONS,
    SEVERITY_ORDER,
    Conclusion,
    Execution,
    ExpectationVerdict,
    RuleEntry,
    RunEvaluation,
    RunFacts,
    Verdict,
    evaluate,
)
from tests.support.factories import (
    MARKER,
    OTHER_MARKER,
    RULE_ID,
    alert,
    at,
    definition,
    entry,
    event,
    facts,
    healthy_events,
    process,
    rule,
)

MATCHING = "s:\n  Image|endswith: '\\powershell.exe'\n  CommandLine|contains: ' -enc'\ncondition: s"
NEAR_MISS = "s:\n  Image|endswith: '\\pwsh.exe'\n  CommandLine|contains: ' -enc'\ncondition: s"
OTHER = "s:\n  CommandLine|contains: Invoke-Something\ncondition: s"


def run(
    events: list[Event],
    alerts: list[Alert] | None = None,
    rules: list[RuleEntry] | None = None,
    *,
    sim: SimulationDefinition | None = None,
    given: RunFacts | None = None,
) -> RunEvaluation:
    return evaluate(sim or definition(), given or facts(), events, alerts or [], rules or [])


def only(result: RunEvaluation) -> ExpectationVerdict:
    [verdict] = result.verdicts
    return verdict


def broken_link(verdict: ExpectationVerdict) -> str | None:
    return next((c["link"] for c in verdict.chain if c["state"] == "broken"), None)


# --- NOT_EXECUTED -------------------------------------------------------------------------------


def test_not_executed_wins_over_everything_else() -> None:
    given = facts(
        execution=Execution.NOT_EXECUTED, attempted=False, status="refused", status_reason="Refused: out of scope."
    )
    verdict = only(run(healthy_events(), [alert("a", 3, event_ids=("ps",))], [entry(rule(MATCHING))], given=given))
    assert verdict.verdict is Verdict.NOT_EXECUTED
    assert "out of scope" in verdict.summary
    assert broken_link(verdict) == "execution"
    assert verdict.event_ids == []


def test_a_lost_result_is_neither_executed_nor_not_executed() -> None:
    given = facts(execution=Execution.UNKNOWN, status="expired", status_reason="The agent sent no result.")
    result = run(healthy_events(), given=given)
    verdict = only(result)
    assert (verdict.verdict, verdict.reason) == (Verdict.INSUFFICIENT_EVIDENCE, "RESULT_MISSING")
    assert "not known whether" in verdict.summary
    assert result.execution is Execution.UNKNOWN


# --- failed and prevented runs ------------------------------------------------------------------

FAILED: dict[str, Any] = {
    "execution": Execution.EXECUTION_FAILED,
    "status": "failed",
    "status_reason": "The test failed: the program ended with exit status 1",
}


def applocker(event_id: str = "block", code: int = 8004, **kw: Any) -> Event:
    fields = {"EventID": code, "FullFilePath": "C:\\Windows\\powershell.exe"}
    return event(fields, id=event_id, timestamp=at(3), categories=(), service="applocker", **kw)


def test_an_error_code_alone_is_never_prevention() -> None:
    result = run([healthy_events()[0], process("n", 4, "chrome.exe", "chrome")], given=facts(**FAILED))
    verdict = only(result)
    assert (verdict.verdict, verdict.reason) == (Verdict.EXECUTION_FAILED, "ENDED_WITH_ERROR")
    assert "started but failed" in verdict.summary
    assert "exit status 1" in verdict.summary
    assert any("an error code alone is no proof" in n for n in verdict.notes)
    assert verdict.chain[0] == {"link": "execution", "state": "failed"}
    assert result.execution is Execution.EXECUTION_FAILED


def test_a_failed_program_is_judged_by_the_traces_it_left() -> None:
    missed = only(run(healthy_events(), rules=[entry(rule(MATCHING))], given=facts(**FAILED)))
    assert missed.verdict is Verdict.MISSED_ALERT_NOT_RAISED
    assert "EXECUTION_FAILED" in missed.flags
    detected = only(run(healthy_events(), [alert("a", 5, event_ids=("ps",))], given=facts(**FAILED)))
    assert detected.verdict is Verdict.DETECTED
    assert "EXECUTION_FAILED" in detected.flags


@pytest.mark.parametrize("execution", [Execution.EXECUTION_FAILED, Execution.NOT_EXECUTED])
def test_prevention_needs_a_control_that_names_the_run(execution: Execution) -> None:
    given = facts(execution=execution, status="failed", status_reason="Access is denied")
    block = applocker(ecs={"process.entity_id": "{runner}"})
    result = run([healthy_events()[0], block], given=given)
    verdict = only(result)
    assert (verdict.verdict, verdict.reason) == (Verdict.PREVENTED, "CONTROL_BLOCKED")
    assert result.execution is Execution.PREVENTED
    assert "AppLocker blocked the test" in verdict.summary
    assert verdict.event_ids == ["block"]
    assert any("nobody was told by the SIEM" in n for n in verdict.notes)
    told = only(run([healthy_events()[0], block], [alert("a", 4, process_guid="{runner}")], given=given))
    assert (told.verdict, told.alert_ids) == (Verdict.PREVENTED, ["a"])


def test_a_block_linked_only_by_host_and_time_is_shown_but_proves_nothing() -> None:
    verdict = only(run([healthy_events()[0], applocker()], given=facts(**FAILED)))
    assert verdict.verdict is Verdict.EXECUTION_FAILED
    assert "BLOCK_RECORDED" in verdict.flags
    assert any("host and time only" in n for n in verdict.notes)


def test_a_program_that_could_not_start_is_not_executed() -> None:
    given = facts(execution=Execution.NOT_EXECUTED, status="failed", status_reason="no such file or directory")
    verdict = only(run(healthy_events(), given=given))
    assert (verdict.verdict, verdict.reason) == (Verdict.NOT_EXECUTED, "START_FAILED")


def test_audit_mode_and_foreign_blocks_do_not_count() -> None:
    linked = {"process.entity_id": "{runner}"}
    audit_only = applocker(code=8003, ecs=linked)
    foreign = applocker("other", ecs=linked)
    foreign.fields["CommandLine"] = OTHER_MARKER
    for record in (audit_only, foreign):
        verdict = only(run([healthy_events()[0], record], given=facts(**FAILED)))
        assert verdict.verdict is Verdict.EXECUTION_FAILED
        assert "BLOCK_RECORDED" not in verdict.flags


def test_a_program_that_finished_was_not_prevented_but_the_block_is_mentioned() -> None:
    block = applocker(ecs={"process.entity_id": "{runner}"})
    known = only(run([*healthy_events(), block], [alert("a", 5, event_ids=("ps",))]))
    assert known.verdict is Verdict.DETECTED
    assert "BLOCK_RECORDED" in known.flags
    # A person reports no exit code, so nothing contradicts the control.
    by_hand = only(run([*healthy_events(), block], given=facts(outcome_known=False)))
    assert by_hand.verdict is Verdict.PREVENTED


def test_the_refused_child_of_the_agent_belongs_to_the_run() -> None:
    """A program that was not allowed to start has no process id to report; its parent is the agent."""
    denied = event(
        {"type": "FANOTIFY", "resp": "2"}, id="fan", timestamp=at(3), categories=(), service="auditd", product="linux",
        ecs={"process.pid": 901, "process.parent.pid": 900},
    )  # fmt: skip
    given = {"execution": Execution.NOT_EXECUTED, "status": "failed", "status_reason": "operation not permitted"}
    assert only(run([denied], given=facts(launcher_pid=900, **given))).verdict is Verdict.PREVENTED
    assert only(run([denied], given=facts(launcher_pid=77, **given))).verdict is Verdict.NOT_EXECUTED


# --- telemetry ----------------------------------------------------------------------------------


def test_a_silent_source_is_a_collection_gap_not_a_missed_detection() -> None:
    other_feed = event({}, id="dns", timestamp=at(3), categories=("dns_query",))
    verdict = only(run([other_feed], rules=[entry(rule(MATCHING))]))
    assert (verdict.verdict, verdict.reason) == (Verdict.TELEMETRY_MISSING, "FEED_SILENT")
    assert broken_link(verdict) == "telemetry"
    assert "says nothing about the detection rules" in verdict.summary
    assert any("so it was reachable" in n for n in verdict.notes)
    assert verdict.telemetry[0].status == "feed_silent"
    assert verdict.rules == []


def test_a_completely_silent_host_is_named_as_such() -> None:
    given = facts(last_seen={"process_creation": at(-7200)})
    verdict = only(run([], given=given))
    assert verdict.verdict is Verdict.TELEMETRY_MISSING
    assert any("no events of any kind" in n for n in verdict.notes)
    assert any("last seen" in n for n in verdict.notes)


def test_events_before_the_run_do_not_count_as_a_live_source() -> None:
    assert only(run([process("old", -600, "x.exe", "x")])).verdict is Verdict.TELEMETRY_MISSING


def test_events_of_another_host_do_not_count_as_a_live_source() -> None:
    events = [process("p", 2, "powershell.exe", "powershell -enc A", host="WIN-02")]
    assert only(run(events)).verdict is Verdict.TELEMETRY_MISSING


def test_a_live_source_without_the_expected_event_is_partial() -> None:
    events = [healthy_events()[0], process("n", 4, "chrome.exe", "chrome")]
    verdict = only(run(events, rules=[entry(rule(MATCHING))]))
    assert (verdict.verdict, verdict.reason) == (Verdict.TELEMETRY_PARTIAL, "SOURCE_ACTIVE_EVENT_ABSENT")
    assert verdict.telemetry[0].status == "absent"
    assert verdict.telemetry[0].feed_events == 2


def test_the_same_behaviour_of_another_process_is_not_our_telemetry() -> None:
    """The run's own PowerShell event is missing, but an administrator ran something alike."""
    events = [healthy_events()[0], process("admin", 5, "powershell.exe", "powershell -enc ZZZ", parent="{explorer}")]
    verdict = only(run(events, [alert("a", 6, process_guid="{admin}")]))
    assert verdict.verdict is Verdict.TELEMETRY_PARTIAL
    assert verdict.telemetry[0].unrelated == 1
    assert "belong to another process" in verdict.summary


TWO_FEEDS: dict[str, Any] = {
    "expected_telemetry": [
        {
            "id": "proc",
            "description": "Process",
            "category": "process_creation",
            "match": {"s": {"CommandLine|contains": "-enc"}},
        },
        {
            "id": "net",
            "description": "Network",
            "category": "network_connection",
            "match": {"s": {"DestinationPort": 443}},
        },
    ]
}


def test_one_of_two_sources_silent_is_partial() -> None:
    verdict = only(run(healthy_events(), sim=definition(**TWO_FEEDS)))
    assert (verdict.verdict, verdict.reason) == (Verdict.TELEMETRY_PARTIAL, "SOME_FEEDS_SILENT")
    assert "1 of 2" in verdict.summary
    assert [c.status for c in verdict.telemetry] == ["satisfied", "feed_silent"]


def test_all_sources_silent_is_missing_and_one_alive_is_not() -> None:
    sim = definition(**TWO_FEEDS)
    assert only(run([], sim=sim)).verdict is Verdict.TELEMETRY_MISSING
    noise = event({"DestinationPort": 80}, id="n", timestamp=at(2), categories=("network_connection",))
    assert only(run([noise], sim=sim)).verdict is Verdict.TELEMETRY_PARTIAL


def test_a_detection_depends_only_on_its_own_telemetry() -> None:
    sim = definition(
        **TWO_FEEDS,
        expected_detections=[
            {"id": "det", "description": "By process", "techniques": ["T1059.001"], "telemetry": ["proc"]}
        ],
    )
    assert only(run(healthy_events(), [alert("a", 5, event_ids=("ps",))], sim=sim)).verdict is Verdict.DETECTED


def test_optional_telemetry_is_reported_but_does_not_decide() -> None:
    telemetry = [TWO_FEEDS["expected_telemetry"][0], TWO_FEEDS["expected_telemetry"][1] | {"required": False}]
    result = run(healthy_events(), [alert("a", 5, event_ids=("ps",))], sim=definition(expected_telemetry=telemetry))
    assert only(result).verdict is Verdict.DETECTED


def test_minimum_count() -> None:
    telemetry = [TWO_FEEDS["expected_telemetry"][0] | {"min_count": 3}]
    sim = definition(expected_telemetry=telemetry)
    events = healthy_events() + [process("ps2", 3, "powershell.exe", "powershell -enc B", parent="{runner}")]
    verdict = only(run(events, sim=sim))
    assert (verdict.verdict, verdict.reason) == (Verdict.TELEMETRY_PARTIAL, "TOO_FEW_EVENTS")
    assert "2 of 3" in verdict.summary
    events.append(process("ps3", 4, "powershell.exe", "powershell -enc C", parent="{runner}"))
    assert only(run(events, sim=sim)).verdict is Verdict.MISSED_NO_RULE


def test_an_alert_without_stored_telemetry_is_shown_but_not_credited() -> None:
    verdict = only(run([], [alert("a", 3, raw={"full_log": MARKER})]))
    assert verdict.verdict is Verdict.TELEMETRY_MISSING
    assert verdict.alert_ids == ["a"]
    assert "ALERT_WITHOUT_TELEMETRY" in verdict.flags


def test_events_written_by_another_process_need_the_process_bound_switch() -> None:
    service = event({"EventID": 7045}, id="svc", timestamp=at(3), categories=(), service="system")
    telemetry = {"id": "svc", "description": "Service", "service": "system", "match": {"s": {"EventID": 7045}}}
    bound = definition(expected_telemetry=[telemetry])
    assert only(run([healthy_events()[0], service], sim=bound)).verdict is Verdict.TELEMETRY_PARTIAL
    free = definition(expected_telemetry=[telemetry | {"process_bound": False}])
    verdict = only(run([healthy_events()[0], service], sim=free))
    assert verdict.verdict is Verdict.MISSED_NO_RULE
    assert "WEAK_CORRELATION" in verdict.flags


# --- detected -----------------------------------------------------------------------------------


def test_detected_with_latency_from_the_first_causal_event() -> None:
    verdict = only(run(healthy_events(), [alert("a", 12.5, event_ids=("ps",))]))
    assert verdict.verdict is Verdict.DETECTED
    assert verdict.latency_seconds == 10.5  # event at 2 s, alert at 12.5 s
    assert broken_link(verdict) is None
    assert verdict.event_ids == ["ps"]


@pytest.mark.parametrize(
    ("seconds", "expected"), [(62, Verdict.DETECTED), (62.001, Verdict.DETECTED_LATE), (3602, Verdict.DETECTED_LATE)]
)
def test_the_latency_limit_is_inclusive(seconds: float, expected: Verdict) -> None:
    verdict = only(run(healthy_events(), [alert("a", seconds, event_ids=("ps",))]))
    assert verdict.verdict is expected
    assert broken_link(verdict) == (None if expected is Verdict.DETECTED else "latency")


def test_the_earliest_matching_alert_decides() -> None:
    alerts = [alert("late", 900, event_ids=("ps",)), alert("early", 5, event_ids=("ps",))]
    verdict = only(run(healthy_events(), alerts))
    assert (verdict.verdict, verdict.alert_ids[0]) == (Verdict.DETECTED, "early")


def test_an_alert_about_another_process_is_not_a_detection() -> None:
    events = healthy_events() + [process("admin", 3, "powershell.exe", "powershell -enc", parent="{explorer}")]
    result = run(events, [alert("a", 5, process_guid="{admin}")])
    assert only(result).verdict is Verdict.MISSED_NO_RULE
    assert [i["kind"] for i in result.incorrect] == ["entity_mismatch"]


def test_an_alert_with_another_technique_is_not_a_detection() -> None:
    result = run(healthy_events(), [alert("a", 5, event_ids=("ps",), techniques=("T1486",))])
    assert only(result).verdict is Verdict.MISSED_NO_RULE
    assert [i["kind"] for i in result.incorrect] == ["technique_mismatch"]


def test_technique_relations() -> None:
    def verdict_for(expected: str, tagged: str) -> ExpectationVerdict:
        sim = definition(expected_detections=[{"id": "det", "description": "ddd", "techniques": [expected]}])
        return only(run(healthy_events(), [alert("a", 5, event_ids=("ps",), techniques=(tagged,))], sim=sim))

    assert verdict_for("T1059", "T1059.003").verdict is Verdict.DETECTED
    parent = verdict_for("T1059.001", "T1059")
    assert parent.verdict is Verdict.DETECTED
    assert "PARENT_TECHNIQUE" in parent.flags
    assert verdict_for("T1059.001", "T1059.003").verdict is Verdict.MISSED_NO_RULE  # a sibling is another behaviour


def test_expected_rule_ids_match_without_technique_tags() -> None:
    expectation = {"id": "det", "description": "By rule", "rules": [RULE_ID, "wazuh:92031"]}
    sim = definition(expected_detections=[expectation])
    by_ref = alert("a", 5, event_ids=("ps",), rule_ref="wazuh:92031", techniques=())
    by_sigma = alert("a", 5, event_ids=("ps",), rule_ref="x:1", sigma_id=RULE_ID.upper(), techniques=())
    other = alert("a", 5, event_ids=("ps",), rule_ref="wazuh:1", techniques=())
    assert only(run(healthy_events(), [by_ref], sim=sim)).verdict is Verdict.DETECTED
    assert only(run(healthy_events(), [by_sigma], sim=sim)).verdict is Verdict.DETECTED
    assert only(run(healthy_events(), [other], sim=sim)).verdict is Verdict.MISSED_NO_RULE


def test_an_alert_without_entity_is_only_a_possible_detection_and_only_close_in_time() -> None:
    near = only(run(healthy_events(), [alert("a", 40)]))
    assert (near.verdict, near.reason) == (Verdict.POSSIBLY_DETECTED, "WEAK_CORRELATION")
    assert "WEAK_CORRELATION" in near.flags
    assert "does not count as a detection" in near.summary
    assert near.alert_ids == ["a"], "the weak link stays visible"
    assert broken_link(near) is None
    assert {"link": "alert", "state": "unknown"} in near.chain
    far = only(run(healthy_events(), [alert("a", 500)]))
    assert far.verdict is Verdict.MISSED_NO_RULE
    assert any("were not credited" in n for n in far.notes)


def test_unrelated_activity_of_the_same_technique_never_confirms() -> None:
    """The three false detections of the audit of 2026-12-23."""
    same_minute = only(run(healthy_events(), [alert("a", 20)]))
    before = only(run(healthy_events(), [alert("a", 0.1)]))
    # The run left nothing; an administrator did something alike, and the alert names that event or process.
    admin = process("admin", 5, "powershell.exe", "powershell -enc ZZZ", parent="{explorer}")
    by_event = only(run([admin], [alert("a", 6, event_ids=("admin",))]))
    by_process = only(run([admin], [alert("a", 6, process_guid="{admin}")]))
    for verdict in (same_minute, before, by_event, by_process):
        assert verdict.verdict is Verdict.POSSIBLY_DETECTED
        assert "WEAK_CORRELATION" in verdict.flags
        assert verdict.latency_seconds is not None
    assert "NEGATIVE_LATENCY" in before.flags


def test_the_same_program_name_is_a_weak_link() -> None:
    verdict = only(run(healthy_events(), [alert("a", 6, image="C:\\Windows\\powershell.exe")]))
    assert verdict.verdict is Verdict.POSSIBLY_DETECTED
    assert any("same program" in n for n in verdict.notes)


def test_a_confirming_alert_wins_over_an_earlier_weak_one() -> None:
    weak, sure = alert("weak", 3), alert("sure", 9, event_ids=("ps",))
    verdict = only(run(healthy_events(), [weak, sure]))
    assert (verdict.verdict, verdict.alert_ids) == (Verdict.DETECTED, ["sure", "weak"])
    assert "WEAK_CORRELATION" not in verdict.flags
    late = only(run(healthy_events(), [weak, alert("sure", 900, event_ids=("ps",))]))
    assert late.verdict is Verdict.DETECTED_LATE


def test_a_possible_detection_is_provisional_until_the_deadline() -> None:
    verdict = only(run(healthy_events(), [alert("a", 5)], given=facts(observed_until=at(40))))
    assert "PROVISIONAL" in verdict.flags


# --- clocks -------------------------------------------------------------------------------------


def test_negative_latency_is_reported_not_clamped() -> None:
    verdict = only(run(healthy_events(), [alert("a", -3, event_ids=("ps",))]))
    assert (verdict.verdict, verdict.reason) == (Verdict.POSSIBLY_DETECTED, "ALERT_BEFORE_CAUSE")
    assert verdict.latency_seconds == -5.0
    assert "NEGATIVE_LATENCY" in verdict.flags
    assert {"link": "latency", "state": "unknown"} in verdict.chain


def test_a_plausible_alert_is_preferred_to_a_negative_one() -> None:
    alerts = [alert("neg", -3, event_ids=("ps",)), alert("ok", 9, event_ids=("ps",))]
    assert only(run(healthy_events(), alerts)).alert_ids[0] == "ok"


def test_measured_skew_corrects_latency() -> None:
    events = [
        process("runner", 601, "agent.exe", MARKER),
        process("ps", 602, "powershell.exe", "p -enc", parent="{runner}"),
    ]
    found = [alert("a", 12, event_ids=("ps",))]
    corrected = only(run(events, found, given=facts(clock_skew_seconds=600.0)))
    assert (corrected.verdict, corrected.latency_seconds) == (Verdict.DETECTED, 10.0)
    assert "CLOCK_SKEW_RECORDED" in corrected.flags
    raw = only(run(events, found))
    assert raw.latency_seconds == -590.0
    assert {"NEGATIVE_LATENCY", "CLOCK_SKEW_SUSPECTED"} <= set(raw.flags)


def test_a_verdict_before_the_deadline_is_provisional() -> None:
    early = only(run(healthy_events(), given=facts(observed_until=at(40))))
    assert "PROVISIONAL" in early.flags
    final = only(run(healthy_events(), given=facts(observed_until=at(90))))
    assert "PROVISIONAL" not in final.flags
    detected = only(run(healthy_events(), [alert("a", 5, event_ids=("ps",))], given=facts(observed_until=at(40))))
    assert "PROVISIONAL" not in detected.flags


# --- missed -------------------------------------------------------------------------------------


def test_no_rule() -> None:
    verdict = only(run(healthy_events()))
    assert (verdict.verdict, verdict.reason) == (Verdict.MISSED_NO_RULE, "NO_RELEVANT_RULE")
    assert broken_link(verdict) == "rule"


def test_a_rule_for_other_behaviour_of_the_technique_does_not_cover_this_one() -> None:
    verdict = only(run(healthy_events(), rules=[entry(rule(OTHER))]))
    assert verdict.verdict is Verdict.MISSED_NO_RULE
    assert verdict.rules[0].outcome == "different_behaviour"
    assert any("describe other behaviour" in n for n in verdict.notes)


def test_a_disabled_rule_is_no_coverage_but_is_mentioned() -> None:
    verdict = only(run(healthy_events(), rules=[entry(rule(MATCHING), enabled=False)]))
    assert verdict.verdict is Verdict.MISSED_NO_RULE
    assert any("disabled rule(s) would have matched" in n for n in verdict.notes)


def test_rule_failed_names_selection_field_and_value() -> None:
    verdict = only(run(healthy_events(), rules=[entry(rule(NEAR_MISS))]))
    assert (verdict.verdict, verdict.reason) == (Verdict.MISSED_RULE_FAILED, "RULE_DID_NOT_MATCH")
    [failure] = verdict.rules[0].failures
    assert (failure["selection"], failure["field"], failure["reason"]) == ("s", "Image", "value_mismatch")
    assert "powershell.exe" in verdict.summary
    assert verdict.rules[0].event_id == "ps"


def test_an_expected_rule_is_relevant_even_without_any_hit() -> None:
    sim = definition(expected_detections=[{"id": "det", "description": "ddd", "rules": [RULE_ID]}])
    assert (
        only(run(healthy_events(), rules=[entry(rule(OTHER, tags=()))], sim=sim)).verdict is Verdict.MISSED_RULE_FAILED
    )
    wrong_source = rule(OTHER, tags=(), logsource="{product: windows, category: image_load}")
    verdict = only(run(healthy_events(), rules=[entry(wrong_source)], sim=sim))
    assert (verdict.verdict, verdict.reason) == (Verdict.MISSED_RULE_FAILED, "RULE_LOGSOURCE_ABSENT")


def test_a_matching_rule_without_alert_points_at_the_siem() -> None:
    verdict = only(run(healthy_events(), rules=[entry(rule(MATCHING)), entry(rule(NEAR_MISS))]))
    assert (verdict.verdict, verdict.reason) == (Verdict.MISSED_ALERT_NOT_RAISED, "RULE_MATCHES_OFFLINE")
    assert broken_link(verdict) == "alert"


def test_a_rule_that_only_matches_foreign_events_does_not_count() -> None:
    noise = process("n", 5, "C:\\powershell.exe", "powershell -enc", parent="{explorer}")
    events = [healthy_events()[0], process("ps", 2, "C:\\x.exe", "x -enc", parent="{runner}"), noise]
    assert only(run(events, rules=[entry(rule(MATCHING))])).verdict is Verdict.MISSED_RULE_FAILED


# --- duplicates, incorrect detections, quality --------------------------------------------------


def test_duplicates_are_counted_per_rule_and_entity_inside_the_window() -> None:
    same = {"event_ids": ("ps",), "process_guid": "{ps}"}
    alerts = [
        alert("a1", 5, **same),
        alert("a2", 6, **same),
        alert("a3", 304, **same),
        alert("a4", 306, **same),  # more than 300 s after a1: a new group
        alert("b1", 6, rule_ref="wazuh:200", **same),
        alert("c1", 6, process_guid="{runner}"),
    ]
    result = run(healthy_events(), alerts)
    assert [(g["first_alert_id"], g["duplicate_ids"]) for g in result.duplicates] == [("a1", ["a2", "a3"])]
    assert only(result).verdict is Verdict.DETECTED
    assert "DUPLICATES" in only(result).flags


def test_incorrect_detections_are_limited_to_the_run() -> None:
    alerts = [
        alert("tagless", 5, event_ids=("ps",), techniques=()),
        alert("later", 500, process_guid="{x}"),
        alert("other-run", 5, raw={"m": OTHER_MARKER}, techniques=("T1486",)),
        alert("other-host", 5, host="WIN-02", techniques=("T1486",)),
    ]
    assert [(i["alert_id"], i["kind"]) for i in run(healthy_events(), alerts).incorrect] == [
        ("tagless", "technique_unknown")
    ]


def test_related_techniques_are_not_incorrect() -> None:
    found = [alert("a", 5, event_ids=("ps",), techniques=("T1027.010",))]
    assert len(run(healthy_events(), found).incorrect) == 1
    assert run(healthy_events(), found, sim=definition(related_techniques=["T1027.010"])).incorrect == []


def quality(**kw: Any) -> dict[str, Any]:
    found = only(run(healthy_events(), [alert("a", 5, event_ids=("ps",), **kw)])).quality
    assert found is not None
    return {k: v["points"] for k, v in found["components"].items()} | {"score": found["score"]}


def test_quality_components() -> None:
    best = quality(process_guid="{ps}", user="LAB\\jdoe")
    assert best == {"technique_tag": 30, "severity_fit": 25, "entity_context": 30, "duplicate_noise": 15, "score": 100}
    poor = quality(severity="critical", techniques=("T1059",))
    assert poor == {"technique_tag": 18, "severity_fit": 5, "entity_context": 10, "duplicate_noise": 15, "score": 48}


def test_duplicates_lower_quality() -> None:
    same = {"event_ids": ("ps",), "process_guid": "{ps}", "user": "u"}
    verdict = only(run(healthy_events(), [alert(f"a{i}", 5 + i, **same) for i in range(3)]))
    assert verdict.quality is not None
    assert verdict.quality["components"]["duplicate_noise"]["points"] == 5


def test_every_verdict_has_a_rank_and_a_conclusion() -> None:
    assert set(SEVERITY_ORDER) == set(CONCLUSIONS) == set(Verdict)
    assert set(CONCLUSIONS.values()) == set(Conclusion)


# --- whole runs ---------------------------------------------------------------------------------


def test_the_headline_is_the_worst_expectation() -> None:
    sim = definition(
        expected_detections=[
            {"id": "one", "description": "ddd", "techniques": ["T1059.001"]},
            {"id": "two", "description": "ddd", "techniques": ["T1486"]},
        ]
    )
    result = run(healthy_events(), [alert("a", 5, event_ids=("ps",))], sim=sim)
    assert [v.verdict for v in result.verdicts] == [Verdict.DETECTED, Verdict.MISSED_NO_RULE]
    assert result.headline is Verdict.MISSED_NO_RULE


def test_evaluation_does_not_depend_on_input_order() -> None:
    events = healthy_events() + [process(f"n{i}", i, "x.exe", "x") for i in range(5)]
    alerts = [alert("a", 9, event_ids=("ps",)), alert("b", 8, event_ids=("ps",)), alert("c", 7, process_guid="{n1}")]
    first = run(events, alerts, [entry(rule(MATCHING))])
    second = run(events[::-1], alerts[::-1], [entry(rule(MATCHING))])
    assert first == second
