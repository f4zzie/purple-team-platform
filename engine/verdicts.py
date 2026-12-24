"""The verdict engine: did we detect it, how fast, how well, and if not, which link broke.

The order of the questions is the design. Each answer is only meaningful when the previous link held:

    executed? -> expected telemetry present? -> matching alert? -> rule that matches offline? -> relevant rule?

A detection claim, good or bad, is made only when the expected telemetry is there. A detection is confirmed only
by an alert that names the run's own marker, event or process and that does not precede its cause. Everything
weaker is POSSIBLY_DETECTED and never counts as covered.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from engine import attack
from engine.correlation import AlertFit, CausalIndex, Correlation, RunWindow, correlate, fit_alert
from engine.events import SEVERITIES, Alert, Event, host_key
from engine.prevention import Block, find_blocks
from engine.sigma import SigmaRule, explain, failures, logsource_applies, matches, positive_hits, score
from engine.sigma.evaluator import Explanation, detection_matches, explain_detection
from engine.sigma.rule import parse_detection_map
from engine.simulations.model import DetectionExpectation, SimulationDefinition, TelemetryExpectation

DUPLICATE_WINDOW = timedelta(seconds=300)
INCORRECT_GRACE = timedelta(seconds=60)


class Execution(StrEnum):
    """What happened to the test itself, before anybody asks about detection."""

    EXECUTED = "EXECUTED"  # it ran and did its work
    EXECUTION_FAILED = "EXECUTION_FAILED"  # it ran, but ended with an error or was stopped
    PREVENTED = "PREVENTED"  # a security control recorded that it blocked it
    NOT_EXECUTED = "NOT_EXECUTED"  # it never ran
    UNKNOWN = "UNKNOWN"  # it may have run; its result was lost


class Verdict(StrEnum):
    PREVENTED = "PREVENTED"
    DETECTED = "DETECTED"
    DETECTED_LATE = "DETECTED_LATE"
    POSSIBLY_DETECTED = "POSSIBLY_DETECTED"
    MISSED_NO_RULE = "MISSED_NO_RULE"
    MISSED_RULE_FAILED = "MISSED_RULE_FAILED"
    MISSED_ALERT_NOT_RAISED = "MISSED_ALERT_NOT_RAISED"
    TELEMETRY_PARTIAL = "TELEMETRY_PARTIAL"
    TELEMETRY_MISSING = "TELEMETRY_MISSING"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    NOT_EXECUTED = "NOT_EXECUTED"


class Conclusion(StrEnum):
    """The verdicts in the seven answers that matter to a reader; the verdict itself adds the reason."""

    PREVENTED = "PREVENTED"
    DETECTED = "DETECTED"
    POSSIBLY_DETECTED = "POSSIBLY_DETECTED"
    NOT_DETECTED = "NOT_DETECTED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    NOT_EXECUTED = "NOT_EXECUTED"


MISSED = frozenset({Verdict.MISSED_NO_RULE, Verdict.MISSED_RULE_FAILED, Verdict.MISSED_ALERT_NOT_RAISED})
GAP = frozenset({Verdict.TELEMETRY_MISSING, Verdict.TELEMETRY_PARTIAL})
FOUND = frozenset({Verdict.DETECTED, Verdict.DETECTED_LATE})  # confirmed detections only
# The test did not take place, so nothing is said about telemetry or detection.
NO_STATEMENT = frozenset({Verdict.NOT_EXECUTED, Verdict.EXECUTION_FAILED, Verdict.INSUFFICIENT_EVIDENCE})

CONCLUSIONS: dict[Verdict, Conclusion] = {
    **dict.fromkeys(FOUND, Conclusion.DETECTED),
    **dict.fromkeys(MISSED, Conclusion.NOT_DETECTED),
    **dict.fromkeys(GAP, Conclusion.INSUFFICIENT_EVIDENCE),
    **{v: Conclusion(v.value) for v in (*NO_STATEMENT, Verdict.PREVENTED, Verdict.POSSIBLY_DETECTED)},
}

# Worst first; a run's headline is its worst expectation.
SEVERITY_ORDER = (
    Verdict.NOT_EXECUTED,
    Verdict.INSUFFICIENT_EVIDENCE,
    Verdict.EXECUTION_FAILED,
    Verdict.TELEMETRY_MISSING,
    Verdict.TELEMETRY_PARTIAL,
    Verdict.MISSED_NO_RULE,
    Verdict.MISSED_RULE_FAILED,
    Verdict.MISSED_ALERT_NOT_RAISED,
    Verdict.POSSIBLY_DETECTED,
    Verdict.DETECTED_LATE,
    Verdict.DETECTED,
    Verdict.PREVENTED,
)


@dataclass(slots=True)
class RunFacts:
    window: RunWindow
    execution: Execution
    status: str
    status_reason: str = ""
    # The program was to be started for real. False for a dry run, a refusal and a job nobody fetched.
    attempted: bool = True
    # Whether the program's own end was observed. A person who performs a test by hand reports no exit code.
    outcome_known: bool = True
    # Until when evidence could arrive; None means the observation is complete.
    observed_until: datetime | None = None
    # When the feed (category or service) last delivered anything from this host before the run.
    last_seen: Mapping[str, datetime] = field(default_factory=dict)


@dataclass(slots=True)
class RuleEntry:
    rule: SigmaRule
    enabled: bool
    version: int = 1


@dataclass(slots=True)
class TelemetryCheck:
    id: str
    description: str
    feed: str
    status: str  # satisfied | too_few | absent | feed_silent
    needed: int
    found: int
    required: bool
    event_ids: list[str]
    method: str | None
    confidence: float | None
    feed_events: int
    last_seen: datetime | None
    unrelated: int = 0  # events that match but belong to another process
    closest: list[dict[str, Any]] = field(default_factory=list)
    causal: list[Event] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "description": self.description,
            "feed": self.feed,
            "status": self.status,
            "needed": self.needed,
            "found": self.found,
            "required": self.required,
            "event_ids": self.event_ids[:100],
            "method": self.method,
            "confidence": self.confidence,
            "feed_events": self.feed_events,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "unrelated": self.unrelated,
            "closest": self.closest,
        }


@dataclass(slots=True)
class RuleFinding:
    rule_id: str
    title: str
    version: int
    enabled: bool
    relation: str  # expected | exact | child | parent
    outcome: str  # matched | failed | different_behaviour | logsource_absent
    event_id: str | None = None
    score: float = 0.0
    failures: list[dict[str, Any]] = field(default_factory=list)
    explanation: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "version": self.version,
            "enabled": self.enabled,
            "relation": self.relation,
            "outcome": self.outcome,
            "event_id": self.event_id,
            "score": round(self.score, 3),
            "failures": self.failures,
            "explanation": self.explanation,
        }


@dataclass(slots=True)
class ExpectationVerdict:
    expectation_id: str
    description: str
    verdict: Verdict
    reason: str  # stable machine-readable code
    summary: str  # one sentence for people
    chain: list[dict[str, str]]
    telemetry: list[TelemetryCheck]
    rules: list[RuleFinding]
    event_ids: list[str]
    alert_ids: list[str]
    latency_seconds: float | None = None
    max_latency_seconds: int = 0
    quality: dict[str, Any] | None = None
    flags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RunEvaluation:
    verdicts: list[ExpectationVerdict]
    correlation: Correlation
    duplicates: list[dict[str, Any]]
    incorrect: list[dict[str, Any]]
    execution: Execution = Execution.EXECUTED
    blocks: list[Block] = field(default_factory=list)

    @property
    def headline(self) -> Verdict:
        found = {v.verdict for v in self.verdicts}
        return next(v for v in SEVERITY_ORDER if v in found)


def evaluate(
    definition: SimulationDefinition,
    facts: RunFacts,
    events: Sequence[Event],
    alerts: Sequence[Alert],
    rules: Sequence[RuleEntry],
) -> RunEvaluation:
    """Evaluate every expected detection of a run. Pure: same input, same output."""
    if facts.execution is Execution.UNKNOWN or (facts.execution is Execution.NOT_EXECUTED and not facts.attempted):
        verdicts = [_not_judged(d, facts, []) for d in definition.expected_detections]
        return RunEvaluation(verdicts, Correlation(), [], [], facts.execution)
    events = sorted(events, key=lambda e: (e.timestamp, e.id))
    alerts = sorted(alerts, key=lambda a: (a.timestamp, a.id))
    corr = correlate(facts.window, events)
    blocks = find_blocks(facts.window, events, corr)
    checks = {t.id: check_telemetry(t, definition, facts, events, corr) for t in definition.expected_telemetry}
    all_causal = CausalIndex(_unique(e for c in checks.values() for e in c.causal), corr)
    own = [a for a in alerts if _belongs(a, facts.window, corr, all_causal)]
    duplicates = find_duplicates(own)
    incorrect = find_incorrect(definition, facts.window, alerts, corr, all_causal)
    execution = facts.execution
    # A program that is known to have finished its work was not prevented, whatever else was blocked beside it.
    stopped = execution is not Execution.EXECUTED or not facts.outcome_known
    if stopped and any(b.confirmed for b in blocks):
        execution = Execution.PREVENTED
        verdicts = [_prevented(d, blocks, own) for d in definition.expected_detections]
    elif execution is Execution.NOT_EXECUTED:
        verdicts = [_not_judged(d, facts, blocks) for d in definition.expected_detections]
    else:
        verdicts = [
            _evaluate_detection(d, definition, facts, events, alerts, rules, corr, checks, duplicates)
            for d in definition.expected_detections
        ]
        for verdict in verdicts:
            _execution_notes(verdict, facts, blocks)
    return RunEvaluation(verdicts, corr, duplicates, incorrect, execution, blocks)


# --- telemetry ----------------------------------------------------------------------------------


def feed_name(expectation: TelemetryExpectation) -> str:
    return "/".join(p for p in (expectation.category, expectation.service) if p)


def _in_feed(expectation: TelemetryExpectation, platform: str, event: Event) -> bool:
    return (
        (event.product is None or event.product == platform)
        and (expectation.category is None or expectation.category in event.categories)
        and (expectation.service is None or expectation.service == event.service)
    )


def check_telemetry(
    expectation: TelemetryExpectation,
    definition: SimulationDefinition,
    facts: RunFacts,
    events: Sequence[Event],
    corr: Correlation,
) -> TelemetryCheck:
    """Compare one expectation with the events that can be attributed to the run.

    `feed_silent` (nothing at all from this source and host in the window) and `absent` (the source was
    working, but the expected event is not there) are different findings with different remedies.
    """
    selections, conditions = parse_detection_map(expectation.detection())
    near = corr.in_window | corr.events.keys()  # once: as part of the loop it made the evaluation quadratic
    host = host_key(facts.window.host)
    feed = [
        e for e in events if e.id in near and _in_feed(expectation, definition.platform, e) and host_key(e.host) == host
    ]
    hits, unrelated, usable = [], 0, []
    for event in feed:
        if event.id in corr.foreign:
            continue
        attributed = corr.strong(event.id) or not corr.anchored or not expectation.process_bound
        matched = detection_matches(selections, conditions, event)
        if attributed:
            usable.append(event)
        if matched and attributed:
            hits.append(event)
        elif matched:
            unrelated += 1
    strong = [e for e in hits if corr.strong(e.id)]
    if len(strong) >= expectation.min_count:
        hits = strong
    if len(hits) >= expectation.min_count:
        status = "satisfied"
    elif hits:
        status = "too_few"
    else:
        status = "absent" if feed else "feed_silent"
    closest: list[dict[str, Any]] = []
    if status == "absent" and usable:
        trees = [(explain_detection(selections, conditions, e), e) for e in usable]
        tree, event = max(trees, key=lambda pair: score(pair[0]))
        if positive_hits(tree):
            closest = [f.to_dict() | {"event_id": event.id} for f in failures(tree)][:5]
    weakest = min((corr.events[e.id] for e in hits), key=lambda a: a.confidence, default=None)
    name = feed_name(expectation)
    return TelemetryCheck(
        id=expectation.id,
        description=expectation.description,
        feed=name,
        status=status,
        needed=expectation.min_count,
        found=len(hits),
        required=expectation.required,
        event_ids=[e.id for e in hits],
        method=weakest.method if weakest else None,
        confidence=weakest.confidence if weakest else None,
        feed_events=len(feed),
        last_seen=facts.last_seen.get(name),
        unrelated=unrelated,
        closest=closest,
        causal=hits,
    )


# --- alerts -------------------------------------------------------------------------------------


def _belongs(alert: Alert, window: RunWindow, corr: Correlation, causal: CausalIndex) -> bool:
    fit = fit_alert(alert, window, corr, causal)
    if fit.fits is None:
        return window.contains(alert.timestamp)
    return fit.fits


def find_duplicates(alerts: Sequence[Alert]) -> list[dict[str, Any]]:
    """Same rule, host and entity within DUPLICATE_WINDOW of the first alert of the group."""
    leaders: dict[tuple[str, str, str], tuple[Alert, dict[str, Any] | None]] = {}
    groups: list[dict[str, Any]] = []
    for alert in sorted(alerts, key=lambda a: (a.timestamp, a.id)):
        key = (alert.rule_ref, host_key(alert.host), alert.entity or "unknown")
        leader = leaders.get(key)
        if leader is None or alert.timestamp - leader[0].timestamp > DUPLICATE_WINDOW:
            leaders[key] = (alert, None)
            continue
        first, group = leader
        if group is None:
            group = {
                "rule_ref": alert.rule_ref,
                "rule_name": alert.rule_name,
                "entity": alert.entity,
                "first_alert_id": first.id,
                "duplicate_ids": [],
            }
            groups.append(group)
            leaders[key] = (first, group)
        group["duplicate_ids"].append(alert.id)
    return groups


def find_incorrect(
    definition: SimulationDefinition,
    window: RunWindow,
    alerts: Sequence[Alert],
    corr: Correlation,
    causal: CausalIndex,
) -> list[dict[str, Any]]:
    """Alerts on the host during the run whose technique or entity does not fit the run."""
    expected = {definition.technique, *definition.related_techniques}
    expected |= {t for d in definition.expected_detections for t in d.techniques}
    expected_rules = {r for d in definition.expected_detections for r in d.rules}
    out = []
    for alert in alerts:
        inside = window.started_at <= alert.timestamp <= window.ended_at + INCORRECT_GRACE
        if not inside or host_key(alert.host) != host_key(window.host):
            continue
        fit = fit_alert(alert, window, corr, causal)
        if fit.method == "other_run":
            continue
        if fit.fits is False:
            kind, text = "entity_mismatch", "The alert is about activity that is not part of this run."
        elif _names_rule(alert, expected_rules):
            continue
        elif not alert.techniques:
            kind, text = "technique_unknown", "The alert carries no ATT&CK technique, so its fit cannot be judged."
        elif attack.best_relation(sorted(expected), alert.techniques) == "none":
            kind = "technique_mismatch"
            text = f"The alert is tagged {', '.join(alert.techniques)}, but the run performed {definition.technique}."
        else:
            continue
        out.append(
            {
                "alert_id": alert.id,
                "rule_ref": alert.rule_ref,
                "rule_name": alert.rule_name,
                "kind": kind,
                "detail": text,
            }
        )
    return out


def _names_rule(alert: Alert, rules: Iterable[str]) -> bool:
    wanted = set(rules)
    return alert.rule_ref in wanted or (alert.sigma_id or "").lower() in wanted


@dataclass(slots=True)
class _Match:
    alert: Alert
    fit: AlertFit
    relation: str
    latency: float

    @property
    def confirms(self) -> bool:
        """An effect cannot precede its cause, so a negative latency leaves the link in doubt."""
        return self.fit.confirms and self.latency >= 0


def _matching_alerts(
    detection: DetectionExpectation,
    window: RunWindow,
    alerts: Sequence[Alert],
    corr: Correlation,
    causal: Sequence[Event],
) -> tuple[list[_Match], list[Alert]]:
    """Alerts that satisfy the expectation, and relevant alerts that could not be tied to the run."""
    first = min(window.corrected(e.timestamp) for e in causal)
    index = CausalIndex(causal, corr)
    found, loose = [], []
    for alert in alerts:
        relation = "expected" if _names_rule(alert, detection.rules) else None
        if relation is None:
            relation = attack.best_relation(detection.techniques, alert.techniques)
            if relation == "none":
                continue
        fit = fit_alert(alert, window, corr, index)
        latency = (alert.timestamp - first).total_seconds()
        if fit.fits is None:
            # Only host and time link this alert to the run, so time must be close.
            if (
                window.started_at
                <= alert.timestamp
                <= window.ended_at + timedelta(seconds=detection.max_latency_seconds)
            ):
                found.append(_Match(alert, fit, relation, latency))
            else:
                loose.append(alert)
        elif fit.fits:
            found.append(_Match(alert, fit, relation, latency))
    return found, loose


def alert_quality(
    match: _Match, detection: DetectionExpectation, duplicates: Sequence[dict[str, Any]]
) -> dict[str, Any]:
    """0-100 from four documented components; see docs/ARCHITECTURE.md."""
    alert = match.alert
    tag = {"exact": 30, "child": 30, "parent": 18}.get(attack.best_relation(detection.techniques, alert.techniques), 0)
    if not detection.techniques:
        tag = 30 if alert.techniques else 0
    distance = abs(SEVERITIES.index(alert.severity) - SEVERITIES.index(detection.severity))
    severity = (25, 15, 5, 0, 0)[distance]
    context = 10 * (bool(alert.host) + bool(alert.process_guid or alert.pid or alert.image) + bool(alert.user))
    extra = sum(
        len(g["duplicate_ids"]) for g in duplicates if alert.id == g["first_alert_id"] or alert.id in g["duplicate_ids"]
    )
    noise = round(15 / (1 + extra))
    return {
        "score": tag + severity + context + noise,
        "components": {
            "technique_tag": {"points": tag, "max": 30},
            "severity_fit": {"points": severity, "max": 25},
            "entity_context": {"points": context, "max": 30},
            "duplicate_noise": {"points": noise, "max": 15},
        },
    }


# --- rules --------------------------------------------------------------------------------------


def analyse_rules(
    detection: DetectionExpectation, rules: Sequence[RuleEntry], events: Sequence[Event]
) -> list[RuleFinding]:
    """Replay every relevant rule over the run's events and say how close each came."""
    findings = []
    for entry in rules:
        rule = entry.rule
        relation = (
            "expected" if rule.id in detection.rules else attack.best_relation(detection.techniques, rule.techniques)
        )
        if relation == "none":
            continue
        base = RuleFinding(rule.id, rule.title, entry.version, entry.enabled, relation, outcome="logsource_absent")
        applicable = [e for e in events if logsource_applies(rule.logsource, e)]
        if not applicable:
            findings.append(base)
            continue
        hit = next((e for e in applicable if matches(rule, e)), None)
        if hit is not None:
            tree = explain(rule, hit).to_dict()
            findings.append(replace(base, outcome="matched", event_id=hit.id, score=1.0, explanation=tree))
            continue
        closest, event = _closest(rule, applicable)
        # A technique tag alone does not make a rule cover this behaviour: at least one of its
        # conditions must recognise something. Rules the simulation names are always relevant.
        near = relation == "expected" or positive_hits(closest) > 0
        findings.append(
            replace(
                base,
                outcome="failed" if near else "different_behaviour",
                event_id=event.id,
                score=score(closest),
                failures=[f.to_dict() for f in failures(closest)][:10] if near else [],
                explanation=closest.to_dict() if near else None,
            )
        )
    order = {"matched": 0, "failed": 1, "logsource_absent": 2, "different_behaviour": 3}
    findings.sort(key=lambda f: (order[f.outcome], f.relation != "expected", -f.score, not f.enabled, f.title))
    return findings


def _closest(rule: SigmaRule, events: Sequence[Event]) -> tuple[Explanation, Event]:
    pairs = [(explain(rule, e), e) for e in events]
    return max(pairs, key=lambda pair: (score(pair[0]), positive_hits(pair[0])))


# --- the decision -------------------------------------------------------------------------------


def _bare(
    detection: DetectionExpectation, verdict: Verdict, reason: str, summary: str, chain: list[dict[str, str]]
) -> ExpectationVerdict:
    return ExpectationVerdict(
        detection.id,
        detection.description,
        verdict,
        reason,
        summary,
        chain,
        [],
        [],
        [],
        [],
        max_latency_seconds=detection.max_latency_seconds,
    )


def _not_judged(detection: DetectionExpectation, facts: RunFacts, blocks: Sequence[Block]) -> ExpectationVerdict:
    reason = facts.status_reason or f"Run status is '{facts.status}'."
    if facts.execution is Execution.UNKNOWN:
        text = f"It is not known whether the simulation ran, so nothing was evaluated. {reason}"
        return _bare(detection, Verdict.INSUFFICIENT_EVIDENCE, "RESULT_MISSING", text, _chain("unknown"))
    code = "START_FAILED" if facts.attempted else "NOT_EXECUTED"
    text = f"The simulation did not run, so nothing was evaluated. {reason}"
    result = _bare(detection, Verdict.NOT_EXECUTED, code, text, _chain("broken"))
    _mention_blocks(result, blocks)
    return result


def _prevented(detection: DetectionExpectation, blocks: Sequence[Block], own: Sequence[Alert]) -> ExpectationVerdict:
    best = next(b for b in blocks if b.confirmed)
    result = _bare(
        detection,
        Verdict.PREVENTED,
        "CONTROL_BLOCKED",
        f"{best.control} blocked the test: {best.detail}. The record belongs to this run ({_words(best.method)}).",
        _chain("prevented"),
    )
    result.event_ids = [b.event_id for b in blocks if b.confirmed]
    result.alert_ids = [
        a.id
        for a in own
        if _names_rule(a, detection.rules) or attack.best_relation(detection.techniques, a.techniques) != "none"
    ]
    if result.alert_ids:
        result.notes.append(f"{len(result.alert_ids)} fitting alert(s) were raised as well.")
    else:
        result.notes.append(
            "No fitting alert was raised: the control stopped the test, but nobody was told by the SIEM."
        )
    result.notes.append("Detection was not judged, because the behaviour did not fully take place.")
    return result


def _mention_blocks(result: ExpectationVerdict, blocks: Sequence[Block]) -> None:
    for block in blocks[:3]:
        why = (
            "it is linked to the run by host and time only"
            if block.stops_program
            else "it concerns one access, not the start of the program"
        )
        if block.confirmed:
            why = "the program finished without an error"
        result.notes.append(f"{block.control} recorded a block ({block.detail}), but {why}, so this is no prevention.")
    if blocks:
        result.flags.append("BLOCK_RECORDED")


def _execution_notes(result: ExpectationVerdict, facts: RunFacts, blocks: Sequence[Block]) -> None:
    """A test that ran but failed is judged by what it left behind; without traces, the failure is the finding."""
    if facts.execution is Execution.EXECUTION_FAILED:
        result.flags.append("EXECUTION_FAILED")
        reason = facts.status_reason or "The test ended with an error."
        if result.verdict in GAP:
            result.verdict, result.reason = Verdict.EXECUTION_FAILED, "ENDED_WITH_ERROR"
            result.notes.insert(0, result.summary)
            result.summary = (
                f"The simulation started but failed, and its expected traces are incomplete. {reason} "
                "This says nothing about collection or detection."
            )
            result.chain = _chain("failed")
        else:
            result.notes.insert(0, f"{reason} The expected behaviour was still recorded, so it was judged.")
            result.chain[0]["state"] = "failed"
        if not any(b.confirmed for b in blocks):
            result.notes.append(
                "No security control recorded that it stopped this run; an error code alone is no proof."
            )
    _mention_blocks(result, blocks)


def _words(code: str) -> str:
    return "linked by " + code.replace("_", " ")


def _chain(execution: str = "ok", telemetry: str = "skipped", rule: str = "skipped", alert: str = "skipped",
           latency: str = "skipped") -> list[dict[str, str]]:  # fmt: skip
    links = (("execution", execution), ("telemetry", telemetry), ("rule", rule), ("alert", alert), ("latency", latency))
    return [{"link": name, "state": state} for name, state in links]


def _evaluate_detection(
    detection: DetectionExpectation,
    definition: SimulationDefinition,
    facts: RunFacts,
    events: Sequence[Event],
    alerts: Sequence[Alert],
    rules: Sequence[RuleEntry],
    corr: Correlation,
    checks: Mapping[str, TelemetryCheck],
    duplicates: Sequence[dict[str, Any]],
) -> ExpectationVerdict:
    needed = [checks[t.id] for t in definition.causal(detection)]
    causal = _unique(e for c in needed for e in c.causal)
    result = ExpectationVerdict(
        detection.id,
        detection.description,
        Verdict.DETECTED,
        "",
        "",
        [],
        needed,
        [],
        [e.id for e in causal],
        [],
        max_latency_seconds=detection.max_latency_seconds,
    )
    _skew_flags(result, facts, corr)
    horizon = facts.window.ended_at + timedelta(seconds=detection.max_latency_seconds)
    early = facts.observed_until is not None and facts.observed_until < horizon
    if any(c.method == "host_window" for c in needed):
        result.flags.append("WEAK_CORRELATION")
        result.notes.append("Some events are linked to the run only by host and time.")
    if any(c.status != "satisfied" for c in needed):
        _telemetry_gap(result, detection, facts, alerts, corr, causal, needed)
        return _provisional(result, horizon) if early else result

    found, loose = _matching_alerts(detection, facts.window, alerts, corr, causal)
    attributed = _unique([*causal, *(e for e in events if corr.strong(e.id))])
    result.rules = analyse_rules(detection, rules, attributed)
    if found:
        _detected(result, detection, found, duplicates)
        return _provisional(result, horizon) if early and result.verdict is Verdict.POSSIBLY_DETECTED else result
    if loose:
        result.notes.append(
            f"{len(loose)} alert(s) with a fitting rule or technique exist outside the time limit, but name no "
            "process, user or event, so they were not credited to this run."
        )
        result.alert_ids = [a.id for a in loose]
    _missed(result, detection, definition)
    return _provisional(result, horizon) if early else result


def _provisional(result: ExpectationVerdict, horizon: datetime) -> ExpectationVerdict:
    result.flags.append("PROVISIONAL")
    result.notes.append(
        f"Evidence may still arrive until {horizon.strftime('%Y-%m-%d %H:%M:%S UTC')}. Evaluate again then."
    )
    return result


def _skew_flags(result: ExpectationVerdict, facts: RunFacts, corr: Correlation) -> None:
    skew = facts.window.clock_skew_seconds
    if skew is not None and abs(skew) >= 1:
        result.flags.append("CLOCK_SKEW_RECORDED")
        result.notes.append(f"The host clock is {skew:+.1f} s off; event times were corrected by that amount.")
    if any(a.outside_window and a.method == "marker" for a in corr.events.values()):
        result.flags.append("CLOCK_SKEW_SUSPECTED")
        result.notes.append("Events with the run's marker are dated outside the run window. Check the host clock.")


def _telemetry_gap(
    result: ExpectationVerdict,
    detection: DetectionExpectation,
    facts: RunFacts,
    alerts: Sequence[Alert],
    corr: Correlation,
    causal: Sequence[Event],
    needed: Sequence[TelemetryCheck],
) -> ExpectationVerdict:
    failed = [c for c in needed if c.status != "satisfied"]
    index = CausalIndex(causal, corr)
    host = facts.window.host
    result.chain = _chain(telemetry="broken")
    if all(c.status == "feed_silent" for c in needed):
        result.verdict, result.reason = Verdict.TELEMETRY_MISSING, "FEED_SILENT"
        feeds = ", ".join(dict.fromkeys(c.feed for c in failed))
        others = len(corr.in_window)
        result.summary = (
            f"Collection gap: {host} delivered no {feeds} events during the run. "
            "This says nothing about the detection rules."
        )
        result.notes.append(
            f"The host did deliver {others} event(s) from other sources in the same window, so it was reachable."
            if others
            else "The host delivered no events of any kind in the window. Check the forwarder or agent first."
        )
        for check in failed:
            if check.last_seen:
                result.notes.append(
                    f"{check.feed} was last seen from this host at {check.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}."
                )
            else:
                result.notes.append(f"{check.feed} has never been received from this host.")
    else:
        result.verdict = Verdict.TELEMETRY_PARTIAL
        satisfied = len(needed) - len(failed)
        if any(c.status == "feed_silent" for c in failed):
            result.reason = "SOME_FEEDS_SILENT"
        elif any(c.status == "absent" for c in failed):
            result.reason = "SOURCE_ACTIVE_EVENT_ABSENT"
        else:
            result.reason = "TOO_FEW_EVENTS"
        parts = [_describe_gap(c) for c in failed]
        result.summary = (
            f"{satisfied} of {len(needed)} telemetry expectations are met, so no detection claim is made. "
            + " ".join(parts)
        )
    related = [
        a
        for a in alerts
        if (_names_rule(a, detection.rules) or attack.best_relation(detection.techniques, a.techniques) != "none")
        and _belongs(a, facts.window, corr, index)
    ]
    if related:
        result.alert_ids = [a.id for a in related]
        result.flags.append("ALERT_WITHOUT_TELEMETRY")
        result.notes.append(
            f"{len(related)} fitting alert(s) exist although the expected telemetry is not stored here. Ingest the "
            "underlying events to confirm the detection."
        )
    return result


def _describe_gap(check: TelemetryCheck) -> str:
    if check.status == "feed_silent":
        return f"'{check.id}': no {check.feed} events arrived at all."
    if check.status == "too_few":
        return f"'{check.id}': {check.found} of {check.needed} events found."
    text = f"'{check.id}': {check.feed} is being collected ({check.feed_events} events), but none is the expected one"
    if check.unrelated:
        return text + f"; {check.unrelated} similar event(s) belong to another process."
    return text + "; the source may filter it."


_WEAK_LINK = {
    "host_window": "The alert names no process, user or event; it is linked by host and time only.",
    "image": "The alert names the same program as the run, but no process, so another start of it may be meant.",
    "event": "The alert names an event that itself is linked to the run by host and time only.",
    "process": "The alert names a process that itself is linked to the run by host and time only.",
}


def _detected(
    result: ExpectationVerdict,
    detection: DetectionExpectation,
    found: list[_Match],
    duplicates: Sequence[dict[str, Any]],
) -> ExpectationVerdict:
    # The earliest alert that confirms decides; a weak one or one that precedes its cause only if there is no other.
    best = min(found, key=lambda m: (not m.confirms, m.latency < 0, abs(m.latency), -m.fit.confidence, m.alert.id))
    result.alert_ids = [best.alert.id, *(m.alert.id for m in found if m is not best)]
    result.latency_seconds = round(best.latency, 3)
    result.quality = alert_quality(best, detection, duplicates)
    matched_ids = {m.alert.id for m in found}
    if any(matched_ids & {g["first_alert_id"], *g["duplicate_ids"]} for g in duplicates):
        result.flags.append("DUPLICATES")
    if not best.fit.confirms:
        result.flags.append("WEAK_CORRELATION")
        result.notes.append(_WEAK_LINK.get(best.fit.method, _WEAK_LINK["host_window"]))
    if best.relation == "parent":
        result.flags.append("PARENT_TECHNIQUE")
        result.notes.append("The alert is tagged with the parent technique only.")
    if best.latency < 0:
        result.flags.append("NEGATIVE_LATENCY")
        result.notes.append(
            f"The alert is dated {-best.latency:.1f} s before its first causal event. The clocks disagree, so the "
            "latency is not reliable."
        )
    name = f"'{best.alert.rule_name}'"
    if not best.confirms:
        early = best.latency < 0
        result.verdict = Verdict.POSSIBLY_DETECTED
        result.reason = "ALERT_BEFORE_CAUSE" if early else "WEAK_CORRELATION"
        when = f"{-best.latency:.1f} s before" if early else f"{best.latency:.1f} s after"
        result.summary = (
            f"{name} fired {when} the first causal event and fits the technique, but nothing proves that this run "
            "caused it. It does not count as a detection."
        )
        result.notes.append(
            "To confirm it, repeat the run with its marker in the command line, or let the SIEM pass on process and "
            "event fields."
        )
        result.chain = _chain(telemetry="ok", rule="unknown", alert="unknown", latency="unknown")
    elif best.latency > detection.max_latency_seconds:
        result.verdict, result.reason = Verdict.DETECTED_LATE, "OVER_BUDGET"
        result.summary = f"{name} fired after {best.latency:.1f} s; the limit is {detection.max_latency_seconds} s."
        result.chain = _chain(telemetry="ok", rule="ok", alert="ok", latency="broken")
    else:
        result.verdict, result.reason = Verdict.DETECTED, "ALERT_MATCHED"
        result.summary = f"{name} fired {best.latency:.1f} s after the first causal event."
        result.chain = _chain(telemetry="ok", rule="ok", alert="ok", latency="ok")
    result.flags = list(dict.fromkeys(result.flags))
    return result


def _missed(
    result: ExpectationVerdict, detection: DetectionExpectation, definition: SimulationDefinition
) -> ExpectationVerdict:
    enabled = [f for f in result.rules if f.enabled]
    matched = [f for f in enabled if f.outcome == "matched"]
    failed = [f for f in enabled if f.outcome == "failed"]
    unfit = [f for f in enabled if f.outcome == "logsource_absent" and f.relation == "expected"]
    dormant = [f for f in result.rules if not f.enabled and f.outcome == "matched"]
    if dormant:
        result.notes.append(
            f"{len(dormant)} disabled rule(s) would have matched: "
            + ", ".join(f"'{f.title}'" for f in dormant[:3])
            + "."
        )
    if matched:
        result.verdict, result.reason = Verdict.MISSED_ALERT_NOT_RAISED, "RULE_MATCHES_OFFLINE"
        result.summary = (
            f"'{matched[0].title}' matches the stored telemetry, but no alert arrived. "
            "The break is between the rule and the SIEM."
        )
        result.chain = _chain(telemetry="ok", rule="ok", alert="broken")
    elif failed or unfit:
        result.verdict = Verdict.MISSED_RULE_FAILED
        result.chain = _chain(telemetry="ok", rule="broken")
        if failed:
            best = failed[0]
            result.reason = "RULE_DID_NOT_MATCH"
            result.summary = f"'{best.title}' should have matched but did not: {describe_failure(best.failures)}"
        else:
            result.reason = "RULE_LOGSOURCE_ABSENT"
            result.summary = f"'{unfit[0].title}' is expected to detect this, but it reads a log source that this run did not produce."
    else:
        result.verdict, result.reason = Verdict.MISSED_NO_RULE, "NO_RELEVANT_RULE"
        tagged = [f for f in enabled if f.outcome in ("different_behaviour", "logsource_absent")]
        what = ", ".join(detection.techniques) or definition.technique
        result.summary = f"The telemetry is there, but no enabled rule covers this behaviour ({what})."
        if tagged:
            result.notes.append(
                f"{len(tagged)} enabled rule(s) carry a fitting technique tag but describe other behaviour or read "
                "another log source."
            )
        result.chain = _chain(telemetry="ok", rule="broken")
    return result


def describe_failure(items: Sequence[Mapping[str, Any]]) -> str:
    if not items:
        return "its condition was not met."
    first = items[0]
    name = first["field"] or "keywords"
    where = f"selection '{first['selection']}'" if first["selection"] else "the condition"
    more = f" ({len(items) - 1} more condition(s) failed)" if len(items) > 1 else ""
    if first["reason"] == "field_absent":
        return f"{where} needs field {name}, which the event does not have{more}."
    if first["reason"] == "excluded_by_filter":
        return f"the event was excluded by {where} on {name}{more}."
    expected = " or ".join(first["expected"][:2]) + (" ..." if first["expected_total"] > 2 else "")
    actual = str(first["actual"])
    actual = actual if len(actual) <= 120 else actual[:120] + "..."
    return f"{where} wants {first['item']} = {expected}, the event has '{actual}'{more}."


def _unique(events: Iterable[Event]) -> list[Event]:
    return list({e.id: e for e in events}.values())
