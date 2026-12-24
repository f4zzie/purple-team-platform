"""Deterministic improvement suggestions, derived from verdicts and the events behind them.

No model guesses anything here. A candidate rule is assembled from values that were observed in the run,
replayed over the run's events and over the benign baseline, and labelled with the outcome. Nothing is
deployed; accepting a suggestion only creates a disabled draft.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import date
from typing import Any

import yaml

from engine import attack
from engine.events import MARKER_RE, Event
from engine.normalize.base import basename
from engine.scenarios.baseline import baseline_events
from engine.sigma import SigmaError, SigmaRule, logsource_applies, matches, parse_rule
from engine.simulations.model import DetectionExpectation, SimulationDefinition
from engine.sources import describe
from engine.verdicts import ExpectationVerdict, RuleEntry, RuleFinding, RunEvaluation, TelemetryCheck, Verdict

_NAMESPACE = uuid.UUID("5f0c2b52-6f0e-4f43-8f2b-0d5a3b6a7c11")
_MAX_CANDIDATES = 3


@dataclass(slots=True)
class Validation:
    """`validated_offline` means: hits the run, and nothing in a benign baseline that has such events."""

    status: str  # validated_offline | needs_review | not_applicable
    run_hits: int = 0
    baseline_hits: int = 0
    baseline_events: int = 0
    baseline_examples: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "run_hits": self.run_hits,
            "baseline_hits": self.baseline_hits,
            "baseline_events": self.baseline_events,
            "baseline_examples": self.baseline_examples,
            "notes": self.notes,
        }


@dataclass(slots=True)
class Suggestion:
    kind: str  # enable_source | check_filter | enable_rule | revise_rule | new_rule | fix_alerting | reduce_latency
    expectation_id: str
    technique: str
    title: str
    rationale: str
    event_ids: list[str] = field(default_factory=list)
    alert_ids: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    content: str = ""
    content_kind: str = ""  # sigma | xml | shell | text
    validation: Validation = field(default_factory=lambda: Validation("not_applicable"))

    @property
    def key(self) -> str:
        """Stable identity, so that evaluating a run again does not multiply its suggestions."""
        text = "\x1f".join((self.kind, self.expectation_id, self.title, *self.rule_ids, self.content))
        return str(uuid.uuid5(_NAMESPACE, text))


def suggest(
    definition: SimulationDefinition,
    evaluation: RunEvaluation,
    events: Sequence[Event],
    rules: Sequence[RuleEntry],
    rule_texts: dict[str, str],
    today: date,
) -> list[Suggestion]:
    """All suggestions for one evaluated run. `rule_texts` maps rule ids to their current YAML."""
    by_id = {e.id: e for e in events}
    out: list[Suggestion] = []
    for verdict in evaluation.verdicts:
        detection = next(d for d in definition.expected_detections if d.id == verdict.expectation_id)
        if verdict.verdict in (Verdict.TELEMETRY_MISSING, Verdict.TELEMETRY_PARTIAL):
            out += _collection(definition, verdict)
        elif verdict.verdict is Verdict.MISSED_ALERT_NOT_RAISED:
            out.append(_alerting(definition, verdict))
        elif verdict.verdict is Verdict.DETECTED_LATE:
            out.append(_latency(definition, verdict))
        elif verdict.verdict in (Verdict.MISSED_NO_RULE, Verdict.MISSED_RULE_FAILED):
            out += _rules(definition, detection, verdict, by_id, rules, rule_texts, today)
    return out


# --- no rule needed -----------------------------------------------------------------------------


def _collection(definition: SimulationDefinition, verdict: ExpectationVerdict) -> list[Suggestion]:
    out = []
    expectations = {t.id: t for t in definition.expected_telemetry}
    seen = set()
    for check in verdict.telemetry:
        if check.status == "satisfied" or check.feed in seen:
            continue
        seen.add(check.feed)
        expectation = expectations[check.id]
        help_ = describe(definition.platform, expectation.category, expectation.service)
        silent = check.status == "feed_silent"
        if silent:
            why = (
                f"No {check.feed} event arrived from the host during the run, so '{check.description}' cannot be seen."
            )
            if check.last_seen:
                why += (
                    f" The feed worked before; it was last seen at {check.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}."
                )
        else:
            why = (
                f"{check.feed} is collected ({check.feed_events} events in the window), but '{check.description}' was "
                f"found {check.found} of {check.needed} times. An exclusion or an audit policy probably drops it."
            )
        out.append(
            Suggestion(
                "enable_source" if silent else "check_filter",
                verdict.expectation_id,
                definition.technique,
                ("Collect " if silent else "Check the filter of ") + help_.title,
                f"{why} {help_.steps}",
                event_ids=check.event_ids[:20],
                content=help_.config,
                content_kind=help_.config_kind,
            )
        )
    return out


def _alerting(definition: SimulationDefinition, verdict: ExpectationVerdict) -> Suggestion:
    rule = next(f for f in verdict.rules if f.enabled and f.outcome == "matched")
    return Suggestion(
        "fix_alerting",
        verdict.expectation_id,
        definition.technique,
        f"Find out why '{rule.title}' raised no alert",
        "The rule matches the stored event, so its logic is fine. The alert was lost between the SIEM's rule engine "
        "and this platform.",
        event_ids=[rule.event_id] if rule.event_id else [],
        rule_ids=[rule.rule_id],
        content=(
            "1. Is this version of the rule deployed in the SIEM, and active for this host's agent group?\n"
            "2. Does the SIEM use the same field names as the rule after its own decoding?\n"
            "3. Is the alert level above the SIEM's threshold for writing and forwarding alerts?\n"
            "4. Does a suppression, a frequency limit or a white list apply to this host or user?\n"
            "5. Did the alert import cover the period of the run?"
        ),
        content_kind="text",
    )


def _latency(definition: SimulationDefinition, verdict: ExpectationVerdict) -> Suggestion:
    return Suggestion(
        "reduce_latency",
        verdict.expectation_id,
        definition.technique,
        "Shorten the time to alert",
        f"The alert arrived after {verdict.latency_seconds:.0f} s; the limit is {verdict.max_latency_seconds} s. "
        "The rule itself works.",
        event_ids=verdict.event_ids[:20],
        alert_ids=verdict.alert_ids[:20],
        content=(
            "1. Compare the event time with its arrival time in the SIEM to separate transport delay from rule delay.\n"
            "2. For scheduled searches, shorten the interval or use a streaming rule.\n"
            "3. Check the agent's buffer and flood protection settings.\n"
            "4. Check the clock synchronisation of host, manager and indexer."
        ),
        content_kind="text",
    )


# --- rules --------------------------------------------------------------------------------------


def _rules(
    definition: SimulationDefinition,
    detection: DetectionExpectation,
    verdict: ExpectationVerdict,
    by_id: dict[str, Event],
    rules: Sequence[RuleEntry],
    rule_texts: dict[str, str],
    today: date,
) -> list[Suggestion]:
    out: list[Suggestion] = []
    evidence = [by_id[i] for i in verdict.event_ids if i in by_id]
    dormant = [f for f in verdict.rules if not f.enabled and f.outcome == "matched"]
    entries = {e.rule.id: e.rule for e in rules}
    for finding in dormant[:_MAX_CANDIDATES]:
        checked = validate(entries[finding.rule_id], evidence, definition.platform)
        out.append(
            Suggestion(
                "enable_rule",
                verdict.expectation_id,
                definition.technique,
                f"Enable the existing rule '{finding.title}'",
                "The rule is in the library but disabled. Replayed over this run, it matches.",
                event_ids=[finding.event_id] if finding.event_id else [],
                rule_ids=[finding.rule_id],
                validation=checked,
            )
        )
    related = [f.rule_id for f in verdict.rules if f.outcome in ("failed", "matched")][:10]
    for finding in verdict.rules:
        if finding.enabled and finding.outcome == "failed":
            revised = _revise(definition, verdict, finding, by_id, rule_texts, evidence)
            if revised is not None:
                out.append(revised)
                break
    candidates = []
    for check in verdict.telemetry:
        built = _build(definition, detection, check, today)
        if built is not None:
            candidates.append(replace(built, rule_ids=related))
    candidates.sort(key=lambda s: (s.validation.status != "validated_offline", s.validation.baseline_hits))
    return out + candidates[:_MAX_CANDIDATES]


def validate(rule: SigmaRule, evidence: Sequence[Event], platform: str) -> Validation:
    """Replay a rule over the run's evidence and the benign baseline."""
    baseline = [e for e in baseline_events(platform) if logsource_applies(rule.logsource, e)]
    run_hits = sum(matches(rule, e) for e in evidence)
    false = [e for e in baseline if matches(rule, e)]
    notes = []
    if not run_hits:
        notes.append("The rule does not match the run's evidence.")
    if not baseline:
        notes.append("The benign baseline has no events of this log source, so false positives were not tested.")
    if false:
        notes.append(f"The rule also matches {len(false)} benign event(s).")
    ok = run_hits > 0 and bool(baseline) and not false
    examples = [
        str(
            e.ecs.get("process.command_line")
            or e.ecs.get("file.path")
            or e.ecs.get("registry.path")
            or e.ecs["event.code"]
        )
        for e in false
    ]
    return Validation(
        "validated_offline" if ok else "needs_review",
        run_hits,
        len(false),
        len(baseline),
        list(dict.fromkeys(examples))[:5],
        notes,
    )


def _revise(
    definition: SimulationDefinition,
    verdict: ExpectationVerdict,
    finding: RuleFinding,
    by_id: dict[str, Event],
    rule_texts: dict[str, str],
    evidence: Sequence[Event],
) -> Suggestion | None:
    """Repair the one failure that can be repaired safely: a rule that trusts a file name.

    The failing `Image` test gets the program's original name from the PE header as an alternative. All
    other conditions of the rule stay as they are.
    """
    text = rule_texts.get(finding.rule_id)
    event = by_id.get(finding.event_id or "")
    if text is None or event is None or not finding.failures:
        return None
    original = event.fields.get("OriginalFileName")
    if not isinstance(original, str) or original in ("", "-"):
        return None
    if any(f["field"] != "Image" or f["reason"] != "value_mismatch" for f in finding.failures):
        return None
    doc = yaml.safe_load(text)
    changed = []
    for failure in finding.failures:
        name = failure["selection"]
        body = doc["detection"].get(name)
        key = failure["item"]
        if not isinstance(body, dict) or key not in body or not _names_program(body[key], original):
            return None
        alternative = {("OriginalFileName" if k == key else k): (original if k == key else v) for k, v in body.items()}
        doc["detection"][name] = [body, alternative]
        changed.append(name)
    content = _replace_selections(text, doc, changed)
    try:
        rule = parse_rule(content)
    except SigmaError:
        return None
    checked = validate(rule, evidence, definition.platform)
    if not checked.run_hits:
        return None
    return Suggestion(
        "revise_rule",
        verdict.expectation_id,
        definition.technique,
        f"Make '{finding.title}' independent of the file name",
        f"The rule looks for {finding.failures[0]['expected'][0]}, but the program ran as "
        f"'{event.fields.get('Image')}'. Its PE header still says '{original}'. The draft accepts either in "
        f"selection {', '.join(changed)}.",
        event_ids=[event.id],
        rule_ids=[finding.rule_id],
        content=content,
        content_kind="sigma",
        validation=checked,
    )


def _replace_selections(text: str, revised: dict[str, Any], names: Sequence[str]) -> str:
    """The rule's own text with only the named selections rewritten, so that a comparison shows the change alone."""
    lines = text.splitlines()
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if not isinstance(root, yaml.MappingNode):
        return _dump(revised)
    detection = next(value for key, value in root.value if key.value == "detection")
    blocks = [(key, value) for key, value in detection.value if key.value in names]
    for key, value in reversed(blocks):
        indent = " " * key.start_mark.column
        block = _dump({key.value: revised["detection"][key.value]}, indented=True).splitlines()
        lines[key.start_mark.line : _last_line(value) + 1] = [indent + line for line in block]
    content = "\n".join(lines) + "\n"
    try:
        same = yaml.safe_load(content) == revised
    except yaml.YAMLError:
        same = False
    return content if same else _dump(revised)  # flow style or anything else that has no lines of its own


def _last_line(node: yaml.Node) -> int:
    """A block's end mark lies behind trailing comments; its last scalar tells where the content ends."""
    if isinstance(node, yaml.CollectionNode) and not node.flow_style and node.value:
        last = node.value[-1]
        return _last_line(last[1] if isinstance(last, tuple) else last)
    return int(node.end_mark.line) - (node.end_mark.column == 0 and node.end_mark.line > node.start_mark.line)


def _names_program(expected: Any, original: str) -> bool:
    """The rule's own value must name the same program, otherwise it describes something else."""
    values = expected if isinstance(expected, list) else [expected]
    return any((basename(str(v)) or "").lower().strip("*") == original.lower() for v in values)


def _build(
    definition: SimulationDefinition, detection: DetectionExpectation, check: TelemetryCheck, today: date
) -> Suggestion | None:
    """The best candidate that the events of one telemetry expectation support."""
    best: tuple[tuple[Any, ...], Suggestion] | None = None
    expectation = next(t for t in definition.expected_telemetry if t.id == check.id)
    hints = _hints(expectation.match)
    seen = set()
    for event in check.causal[:20]:
        for items, note, hinted in _logic(event, check.causal, definition.platform, hints):
            marker = repr(items)
            if marker in seen:
                continue
            seen.add(marker)
            suggestion = _candidate(
                definition, detection, check, expectation.category, expectation.service, items, note, today
            )
            if suggestion is None:
                continue
            v = suggestion.validation
            # Fewest false positives first; then values the simulation names as characteristic; then the logic
            # with fewer conditions, which generalises better.
            rank = (v.run_hits == 0, v.baseline_hits, not hinted, _size(items), -v.run_hits)
            if best is None or rank < best[0]:
                best = (rank, suggestion)
    return best[1] if best else None


def _size(items: dict[str, Any]) -> int:
    size = sum(len(v) if isinstance(v, list) else 1 for v in items.values())
    # A bare program name fires on every start of the program; prefer one argument over none.
    return size if set(items) - {"OriginalFileName", "Image|endswith"} else size + 10


def _candidate(
    definition: SimulationDefinition,
    detection: DetectionExpectation,
    check: TelemetryCheck,
    category: str | None,
    service: str | None,
    items: dict[str, Any],
    note: str,
    today: date,
) -> Suggestion | None:
    techniques = detection.techniques or [definition.technique]
    logsource = {"product": definition.platform, "category": category, "service": service}
    body = {
        "title": f"{definition.name} ({check.id})",
        "id": str(uuid.uuid5(_NAMESPACE, f"{definition.id}\x1f{check.id}\x1f{items!r}")),
        "status": "experimental",
        "description": f"{check.description}. Draft generated from observed test events; review before use.",
        "references": [f"https://attack.mitre.org/techniques/{techniques[0].replace('.', '/')}/"],
        "author": "Purple Team Platform (generated draft)",
        "date": today.isoformat(),
        "tags": [f"attack.{t}" for t in attack.tactics_of(techniques[0])] + [f"attack.{t.lower()}" for t in techniques],
        "logsource": {k: v for k, v in logsource.items() if v},
        "detection": {"selection": items, "condition": "selection"},
        "falsepositives": ["Administrative use of the same program and options"],
        "level": detection.severity,
    }
    content = _dump(body)
    try:
        rule = parse_rule(content)
    except SigmaError:
        return None
    checked = validate(rule, check.causal, definition.platform)
    if note:
        checked.notes.append(note)
    return Suggestion(
        "new_rule",
        detection.id,
        definition.technique,
        f"New rule for {check.feed}: {definition.name}",
        f"Built from {len(check.causal)} observed event(s) for '{check.description}'. Values that belong to the test "
        "itself (marker, addresses, random names) were left out.",
        event_ids=check.event_ids[:20],
        content=content,
        content_kind="sigma",
        validation=checked,
    )


def _dump(value: dict[str, Any], indented: bool = False) -> str:
    class Dumper(yaml.SafeDumper):
        def ignore_aliases(self, data: Any) -> bool:
            return True

        def increase_indent(self, flow: bool = False, indentless: bool = False) -> None:
            super().increase_indent(flow, indentless and not indented)

    return yaml.dump(value, Dumper=Dumper, sort_keys=False, allow_unicode=True, width=110)


# --- logic from observed values -----------------------------------------------------------------

# Item map, note for the reviewer, and whether it uses a value the simulation calls characteristic.
Logic = tuple[dict[str, Any], str, bool]

_WRITABLE = re.compile(r"\\(Users\\Public|Temp|AppData|ProgramData)\\", re.IGNORECASE)


def _hints(match: dict[str, Any]) -> list[str]:
    """Command line fragments that the telemetry expectation names as typical for the behaviour."""
    out: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            for key, value in node.items():
                if str(key).startswith("CommandLine|"):
                    out.extend(str(v).strip() for v in (value if isinstance(value, list) else [value]))
                elif isinstance(value, dict | list):
                    walk(value)

    walk(match)
    return [h for h in out if h]


def _logic(event: Event, group: Sequence[Event], platform: str, hints: list[str]) -> list[Logic]:
    """Candidate item maps for one event."""
    f = event.fields
    kind = event.categories[0] if event.categories else ""
    if kind == "process_creation":
        return _process_logic(event, platform, hints)
    if kind in ("registry_event", "registry_set") and isinstance(f.get("TargetObject"), str):
        path = re.sub(
            r"^HK(U|LM|CU|CR|EY_[A-Z_]+)\\(S-1-5-[\d\-]+(_Classes)?)?", "", f["TargetObject"], flags=re.IGNORECASE
        )
        parent = path.rsplit("\\", 1)[0]
        return [({"TargetObject|contains": _escape("\\" + parent.strip("\\") + "\\")}, "", False)]
    if kind == "file_event" and isinstance(f.get("TargetFilename"), str):
        return _file_logic(f["TargetFilename"])
    if kind == "dns_query" and isinstance(f.get("QueryName"), str):
        labels = f["QueryName"].rstrip(".").split(".")
        note = "This matches one domain only. A volume or entropy rule in the SIEM would find other domains."
        return [({"QueryName|endswith": "." + ".".join(labels[-2:])}, note, False)] if len(labels) > 2 else []
    if kind == "network_connection":
        return _network_logic(f, platform)
    if kind == "process_access":
        items = {"TargetImage|endswith": _escape("\\" + (basename(f.get("TargetImage")) or ""))}
        if f.get("GrantedAccess"):
            items["GrantedAccess"] = f["GrantedAccess"]
        return [(items, "Security products also open other processes; extend the baseline before enabling it.", False)]
    if kind == "ps_script":
        return []
    return _service_logic(event, group)


def _network_logic(f: dict[str, Any], platform: str) -> list[Logic]:
    items: dict[str, Any] = {"Initiated": "true"}
    image = str(f.get("Image") or "")
    name = basename(image)
    if place := _WRITABLE.search(image):
        items["Image|contains"] = _escape(place[0])  # the file name of a dropped program means nothing
    elif name and name.lower() != "system":
        items["Image|endswith"] = _escape(("\\" if platform == "windows" else "/") + name)
    if (port := str(f.get("DestinationPort") or "")).isdigit():
        items["DestinationPort"] = int(port)
    return [(items, "Built on program and port; the address was left out because it belongs to the test.", False)]


def _service_logic(event: Event, group: Sequence[Event]) -> list[Logic]:
    items: dict[str, Any] = {"EventID": event.fields.get("EventID")}
    for name in ("LogonType", "Status", "SubStatus"):
        if name in event.fields:
            items[name] = event.fields[name]
    note = ""
    if len(group) >= 5:
        note = (
            f"The behaviour is a series of {len(group)} events. This rule matches each single one; put a threshold on "
            "it in the SIEM, since aggregation is not part of plain Sigma rules."
        )
    return [(items, note, False)]


def _file_logic(path: str) -> list[Logic]:
    slash = "\\" if "\\" in path else "/"
    parts = [p for p in path.split(slash) if p]
    if len(parts) < 2:
        return []
    if place := _WRITABLE.search(path):
        items = {"TargetFilename|contains": _escape(place[0])}
        if "." in parts[-1]:
            items["TargetFilename|endswith"] = "." + parts[-1].rsplit(".", 1)[-1]
        return [(items, "", False)]
    out: list[Logic] = []
    if not _test_specific(parts[-1]):
        out.append(({"TargetFilename|endswith": _escape(slash + slash.join(parts[-2:]))}, "", False))
    folder = slash + slash.join(parts[-3:-1] or parts[:-1]) + slash
    out.append(({"TargetFilename|contains": _escape(folder)}, "", False))
    return out


def _process_logic(event: Event, platform: str, hints: list[str]) -> list[Logic]:
    f = event.fields
    slash = "\\" if platform == "windows" else "/"
    original = f.get("OriginalFileName")
    image = f.get("Image") or event.ecs.get("process.executable")
    if isinstance(original, str) and original not in ("", "-"):
        base: dict[str, Any] = {"OriginalFileName": _escape(original)}
    elif name := basename(image):
        base = {"Image|endswith": _escape(slash + name)}
    else:
        return []
    volume = "This matches every start of the program. Expect volume, and tune it for your environment."
    out: list[Logic] = [(dict(base), volume, False)]
    line = str(f.get("CommandLine") or event.ecs.get("process.command_line") or "")
    present = [h for h in hints if h.lower() in line.lower()]
    if present:
        out.append((base | _contains([_escape(_anchored(h, line)) for h in present]), "", True))
    tokens = _tokens(line)
    for count in (1, 2, 3):
        for start in range(max(0, len(tokens) - count + 1)):
            out.append((base | _contains(tokens[start : start + count]), "", False))
    parent = basename(f.get("ParentImage"))
    usual = ("ptp-agent.exe", "ptp-agent", "cmd.exe", "explorer.exe", "bash", "sh", "services.exe")
    if parent and parent.lower() not in usual:
        out.append((base | {"ParentImage|endswith": _escape(slash + parent)}, "", True))
    if (
        isinstance(image, str)
        and original not in (None, "", "-")
        and basename(image) != original
        and _WRITABLE.search(image)
    ):
        place = _WRITABLE.search(image)
        if place:
            out.append((base | {"Image|contains": _escape(place[0])}, "", not present))
    return out


def _contains(values: list[str]) -> dict[str, Any]:
    return {"CommandLine|contains|all": values} if len(values) > 1 else {"CommandLine|contains": values[0]}


def _anchored(hint: str, line: str) -> str:
    """Keep the space in front of an option or verb, so that '-p' does not match inside a word."""
    return " " + hint if f" {hint}".lower() in line.lower() else hint


def _tokens(line: str) -> list[str]:
    """Stable parts of a command line: options, verbs and module names, never values of this test."""
    out = []
    for index, raw in enumerate(re.findall(r'"[^"]*"|\S+', line)):
        token = raw.strip("\"',")
        if index == 0 or not token:
            continue
        if public := _WRITABLE.search(token):
            out.append(_escape(public[0]))
        elif _test_specific(token):
            continue
        elif re.fullmatch(r"[-/][A-Za-z][\w\-]*:?", token) or re.fullmatch(r"[A-Za-z][A-Za-z\-]{2,30}=?", token):
            out.append(_escape(" " + token))
        elif option := re.match(r"([-/][A-Za-z]{1,12}[:=])", token):
            out.append(_escape(" " + option[1]))
        elif library := re.search(r"([\w.\-]+\.(?:dll|ocx|cpl))\b", token, re.IGNORECASE):
            out.append(library[1])
        elif hive := re.match(r"HK[A-Z_]+(\\.{4,})", token):
            out.append(_escape(hive[1]))
        elif re.fullmatch(r"(/[\w.\-]+){2,}", token):
            out.append(token.rsplit("/", 1)[-1])
    return list(dict.fromkeys(out))[:8]


def _test_specific(token: str) -> bool:
    lowered = token.lower()
    return (
        MARKER_RE.search(lowered) is not None
        or "ptp" in lowered
        or "purpleteam" in lowered.replace(" ", "").replace("-", "")
        or re.search(r"\d{1,3}(\.\d{1,3}){3}", token) is not None
        or re.fullmatch(r"[A-Za-z0-9+/=]{24,}", token) is not None
        or re.search(r"[0-9a-fA-F]{8,}", token) is not None
    )


def _escape(text: str) -> str:
    r"""Write literal text as a Sigma value: escape wildcards and doubled or trailing-wildcard backslashes."""
    text = re.sub(r"\\(?=[\\*?])", r"\\\\", text)
    return re.sub(r"([*?])", r"\\\1", text)
