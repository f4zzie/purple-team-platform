# Demo

A walk through the whole loop with synthetic data. Nothing is executed on any host. The pictures come from the running application (`npm run screenshots` in `frontend/`).

```sh
make setup
uv run ptp create-admin admin
uv run ptp seed-demo
make run
```

`seed-demo` enables the 51 shipped SigmaHQ rules and runs 24 simulations. Twelve of them carry an injected fault, so that every verdict occurs that needs no real agent. It prints:

```
  DETECTED: 10
  DETECTED_LATE: 1
  EXECUTION_FAILED: 1
  MISSED_ALERT_NOT_RAISED: 1
  MISSED_NO_RULE: 5
  MISSED_RULE_FAILED: 1
  NOT_EXECUTED: 1
  POSSIBLY_DETECTED: 1
  PREVENTED: 1
  TELEMETRY_MISSING: 1
  TELEMETRY_PARTIAL: 1
```

## 1. Where detection breaks
The overview shows how many expectations pass each link of the chain, and which verdicts account for the losses. The two runs with telemetry gaps are not counted as misses.

![Overview](screenshots/overview.png)

The campaign page lists all results with the injected faults.

![Campaign](screenshots/campaign.png)

## 2. A collection gap is not a detection failure
**LSASS memory access** ran, but its host delivered no events. The verdict says that this proves nothing about the rules, and when the source was last seen. The suggestion is a Sysmon configuration, not a rule.

![Telemetry missing](screenshots/run-telemetry-missing.png)

## 3. A rule that failed, and why
**New Windows service** ran with a renamed `sc.exe`. The telemetry is complete and a rule for this behaviour is enabled, but it looks at the file name. The page shows the condition, what the rule wants and what the event has.

![Rule failed](screenshots/run-rule-failed.png)

Below it are the timeline and the suggestions, each tested on the run's events and on a benign baseline.

![Timeline and suggestion](screenshots/timeline-suggestion.png)

## 4. Accept, review, activate
**Accept as draft** opens the draft for editing. It is stored as version 2 and changes nothing yet.

![Accept a suggestion](screenshots/accept-suggestion.png)

The rule's page compares the versions. **Activate** makes version 2 count.

![Version comparison](screenshots/rule-diff.png)

In the same way, accept the drafts for *Code execution through rundll32*, *SSH key added for persistence* and *Beaconing over DNS*, and enable each on its page.

## 5. Run again and compare
**Run again** on the campaign repeats the same simulations, faults and seed. The comparison shows what changed.

![Comparison](screenshots/comparison.png)

The report states the same for people without an account.

![Report](screenshots/report.png)

## Also worth a look
The ATT&CK matrix separates "there is a rule" from "a run has shown that it works".

![Coverage](screenshots/coverage.png)

The test bench explains a rule's decision on any event, before the rule is stored.

![Test bench](screenshots/rule-bench.png)

## With a lab host
1. Lab and agents: register the host.
2. Simulations: open one, **Record a manual run**, act on the host, put the shown marker into the command line, **Finish run**.
3. Telemetry: upload the Sysmon export, or on the run's page **Fetch from Wazuh**. The run is judged again at once.
