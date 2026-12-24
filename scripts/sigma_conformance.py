"""Check the evaluator against a full SigmaHQ checkout.

Usage: uv run python scripts/sigma_conformance.py <path to a SigmaHQ/sigma checkout>

1. Every rule must either compile or be rejected with a reason; the summary lists the reasons.
2. Every sample in regression_data is a real event that its rule must match (SigmaHQ's own truth).
3. Every sample is also evaluated by an independent oracle built on pySigma's parse tree, against
   every rule, and both must agree. Pass --oracle to run this slower step.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine import sigma
from engine.normalize import windows


def load_rules(root: Path) -> tuple[dict[str, sigma.SigmaRule], dict[str, str], Counter[str]]:
    rules, texts, rejected = {}, {}, Counter()
    for path in sorted(root.glob("rules*/**/*.yml")):
        text = path.read_text(encoding="utf-8")
        try:
            rule = sigma.parse_rule(text)
        except sigma.SigmaError as exc:
            rejected[f"{exc.code}: {str(exc)[:110]}"] += 1
            continue
        rules[rule.id], texts[rule.id] = rule, text
    return rules, texts, rejected


def samples(root: Path) -> list[tuple[str, Path]]:
    found = []
    for info in sorted(root.glob("regression_data/**/info.yml")):
        meta = yaml.safe_load(info.read_text(encoding="utf-8"))
        rule_id = meta["rule_metadata"][0]["id"]
        path = info.parent / f"{rule_id}.json"
        if path.exists():
            found.append((rule_id, path))
    return found


def main() -> int:
    root = Path(sys.argv[1])
    rules, texts, rejected = load_rules(root)
    print(f"rules compiled: {len(rules)}, rejected: {sum(rejected.values())}")
    for reason, count in rejected.most_common():
        print(f"  {count:4d}  {reason}")
    failed, checked, skipped, events = [], 0, Counter(), []
    for rule_id, path in samples(root):
        parsed = windows.parse(path.read_text(encoding="utf-8-sig"))
        if rule_id not in rules:
            skipped["rule rejected or absent"] += 1
            continue
        if not parsed.events:
            reason = parsed.errors[0].message if parsed.errors else "no event"
            skipped[f"not a Windows event record ({reason})"] += 1
            continue
        events.extend(parsed.events)
        checked += 1
        if not any(sigma.matches(rules[rule_id], e) for e in parsed.events):
            failed.append((rule_id, rules[rule_id].title, str(path.relative_to(root))))
    print(f"SigmaHQ regression samples: {checked} checked, {len(failed)} not matched, skipped {dict(skipped)}")
    for item in failed:
        print("  FAIL", *item)
    if "--oracle" in sys.argv:
        from tests.support.sigma_oracle import OracleRule

        disagreements = pairs = hits = 0
        for rule_id, rule in rules.items():
            oracle = OracleRule(texts[rule_id])
            for event in events:
                if not sigma.logsource_applies(rule.logsource, event):
                    continue
                pairs += 1
                ours, theirs = sigma.matches(rule, event), oracle.matches(event)
                hits += ours
                if ours != theirs or sigma.explain(rule, event).matched != ours:
                    disagreements += 1
                    print("  DISAGREE", rule_id, rule.title, event.id, ours, theirs)
        print(f"oracle comparison: {pairs} rule/event pairs, {hits} matches, {disagreements} disagreements")
        failed += [("oracle", "", "")] * disagreements
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
