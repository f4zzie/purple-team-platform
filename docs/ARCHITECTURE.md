# Architecture

One Python process serves the API and the built interface on one origin. A database holds everything. The lab agent is a separate Go program that calls the API.

```
browser ──────────┐
log shipper ──────┤ HTTP   backend/app/api ── services ── engine (pure Python)
lab agent (Go) ───┘                              │  └───── integrations ── Wazuh, GitHub (https)
                                                 └── SQLite or PostgreSQL
```

| Directory | Content |
|---|---|
| `engine/` | Normalisation, Sigma, correlation, verdicts, suggestions, coverage, synthetic scenarios. No HTTP, no database, no hidden clock |
| `integrations/` | Outbound HTTP with an allow-list, Wazuh client, Atomic Red Team parser, `agent/` in Go |
| `backend/app/` | `api/` (routes, roles), `services/` (transactions, audit), `models.py`, `cli.py` |
| `frontend/` | React and TypeScript; `src/api.ts` is the only place that calls the server |

Dependencies point one way: `api` to `services` to `engine`.

## From a log line to a verdict

1. **Normalise.** A parser turns each record into an event: original fields as Sigma knows them, an ECS-like view, category and service, event time, arrival time, raw record, parser and version. Records that cannot be parsed are counted and named. The id is derived from the content, so a repeated upload adds nothing.
2. **Correlate.** Events of the run's host are attributed to the run; the method and its confidence are stored.

   | Method | Confidence | Basis |
   |---|---|---|
   | marker | 1.0 | The run's marker, `ptp-` and 12 hex digits, occurs in the record |
   | agent PID | 0.95 | The process the agent reported |
   | process ancestry | 0.9 or 0.8 | Descendant of such a process, by GUID or by PID |
   | host window | 0.5 | Right host and time, nothing more |

   Only links of 0.8 and more can confirm a detection. Weaker ones are shown and named, but never counted.

   Once a run has a marker or an agent PID, evidence about processes must be linked by more than host and time. Records with another run's marker are never used. A measured clock error of the host is subtracted first.
3. **Check telemetry.** Each expectation is `satisfied`, `too_few`, `absent` (the source delivers, but not this event; the closest event and its differences are shown) or `feed_silent` (the source delivered nothing).
4. **Establish what happened.** The outcome of the execution is stored apart from the verdict:

   | Execution | Meaning |
   |---|---|
   | `EXECUTED` | The program ran and ended without an error |
   | `EXECUTION_FAILED` | It started, but ended with an error or ran out of time |
   | `PREVENTED` | A security control recorded that it blocked this very program |
   | `NOT_EXECUTED` | It never started: refused, dry run, expired, or no such program |
   | `UNKNOWN` | The agent took the job but never reported a result |

   An exit code alone is never prevention. `PREVENTED` needs a block record of a control (Defender, AppLocker, WDAC, Sysmon 27/28, fapolicyd, AppArmor, SELinux, or an ECS event of type `denied`) that a strong link ties to the run. Records of audit mode do not count. A block that cannot be tied to the run is shown as a finding and changes nothing.
5. **Judge.** In this order, the first broken link decides:

   ```
   result lost .............................. INSUFFICIENT_EVIDENCE
   program never started .................... NOT_EXECUTED
   blocked by a control, with proof ......... PREVENTED
   program failed, traces incomplete ........ EXECUTION_FAILED
   every required source silent ............. TELEMETRY_MISSING
   required events absent, source delivers ... TELEMETRY_PARTIAL
   alert with a strong link, in time ........ DETECTED
   alert with a strong link, too late ....... DETECTED_LATE
   fitting alert, weak link or too early .... POSSIBLY_DETECTED
   an enabled rule matches the events ....... MISSED_ALERT_NOT_RAISED
   a relevant enabled rule does not match ... MISSED_RULE_FAILED
   otherwise ................................ MISSED_NO_RULE
   ```

   A program that failed but left all expected traces is judged like any other and carries the flag `EXECUTION_FAILED`: the behaviour did take place. An alert that is older than the event it should be about (negative latency) never confirms anything.

   `TELEMETRY_PARTIAL` also covers the case that no expected event is there although a source delivered others: that points at a filter, not at a dead source. The summary states how many expectations were met.

   The rules are those that were enabled when the run started, in the versions of that time. So a later evaluation of an old run stays comparable. A miss that is judged before the time limit has passed carries the flag "provisional".
6. **Suggest.** See below.

### Conclusion
Reports, exports and the API add a coarser `conclusion` to each verdict: `PREVENTED`, `DETECTED` (also late), `POSSIBLY_DETECTED`, `NOT_DETECTED` (the three `MISSED_*`), `INSUFFICIENT_EVIDENCE` (also both `TELEMETRY_*`), `EXECUTION_FAILED`, `NOT_EXECUTED`.

### Alert quality
0 to 100 points, only for detections:

| Component | Points |
|---|---|
| Technique tag | 30 if the alert names the expected technique or a sub-technique, 18 for the parent, 0 otherwise |
| Severity fit | 25, 15, 5, 0 for a distance of 0, 1, 2, 3 or more levels from the expected severity |
| Entity context | 10 each for host, process and user |
| Duplicate noise | 15 divided by (1 + number of duplicates) |

Duplicates (same rule, host and entity) and incorrect alerts are listed separately and do not change the verdict.

### Figures
Detection rate = (detected + late) / judged. Possible detections are in the denominator but not in the numerator, so the rate is a lower bound. Expectations without complete telemetry or execution, and prevented ones, are not in the denominator; they are shown beside it. Time to alert and alert quality are averaged over confirmed detections only.

ATT&CK coverage follows the same rule: `validated_detected` needs a confirmed detection. A technique with nothing but weak evidence is `possibly_detected`, one that a control stopped is `validated_prevented`. The overview counts the latest verdict of each expectation, so repeating a run does not shift the rate. Synthetic and lab data never share a figure.

## Background jobs
`services/jobs.py` holds the queue, a table with the states queued, running, done and failed; `services/work.py` holds what the jobs do. One thread per server process works them off.

- Requests only store data and a job, in one transaction. The commit wakes the worker.
- A judgement reads and computes first and writes last. SQLite has one writer at a time, so signing in and ingesting go on while a run is judged.
- Evidence that arrives while a run is being judged creates a new job, because the running one has already read the old state.
- Every job can be repeated: judging replaces its own rows, telemetry is recognised by its id, and a campaign skips the runs it has.
- A run that is deleted meanwhile makes the job fail with a reason, not the server.

The time for one judgement grows in proportion to the events in the window. `scripts/benchmark_engine.py` measures it, [TESTING.md](TESTING.md) has the figures.

## Sigma
pySigma parses the YAML; validation, compilation and evaluation are our own. Supported: selections as maps and lists, keywords, `and`, `or`, `not`, parentheses, `1 of`, `any of`, `all of`, wildcards and escaping, `null`, and the modifiers `contains`, `startswith`, `endswith`, `all`, `cased`, `re` (with `i`, `m`, `s`), `cidr`, `base64`, `base64offset`, `utf16` and its variants, `windash`, `exists`, `fieldref`, `lt`, `lte`, `gt`, `gte`. Regular expressions run on RE2, whose run time is linear.

Refused with a reason: `expand`, look-around and back-references in regular expressions, aggregations and correlation rules, unknown modifiers. A rule that cannot be evaluated is never "no match".

The evaluator returns a tree with every condition, the wanted value and the event's value. That tree is what the run page shows.

## Suggestions
Rule-based, without a language model. Each names the events it rests on.

| Verdict | Suggestion |
|---|---|
| Telemetry missing or partial | The source to collect, or the filter to check, with a configuration snippet |
| Missed: no rule | Enable an existing rule that matches, or a new rule built from stable values of the observed events |
| Missed: rule failed | A revision that also accepts the original file name, if a rename caused it; or a new rule |
| Missed: alert not raised | Where to look between rule and SIEM |
| Detected late | Where delay arises |

A draft is replayed over the run's evidence and over a benign baseline of generated events. Only with a hit on the former and none on the latter is it labelled "validated offline". Accepting stores a **disabled** rule or an **inactive** version. The user switches it on. Nothing is deployed to a SIEM.

## Synthetic runs
A scenario generates the events of the behaviour, benign noise, and the alerts of a synthetic SIEM that applies the enabled rules. The seed fixes the behaviour, noise and delays; process GUIDs, PIDs and record numbers belong to the single run, because sharing them would let one run's events hide a gap in another. Faults can be injected: dropped sources, renamed program, late, duplicate, missing or unrelated alerts, clock error, failed execution.

## Agent protocol
The agent polls. A job is a signed text (Ed25519) that names a test id, the digest of its definition, the run's marker, a mode, an expiry and, for an execution, the signed authorisation. [SECURITY.md](SECURITY.md) lists what each side checks. Jobs expire after 15 minutes.

```mermaid
sequenceDiagram
    participant S as Server
    participant A as Agent
    participant D as Agent's disk
    A->>S: poll
    S-->>A: signed job
    A->>A: check signature, scope, digest, expiry
    A->>D: accepted
    A->>S: ack (instance)
    S-->>A: 204, or 409: do not execute
    A->>D: started
    A->>A: run the test once
    A->>D: result in the outbox, then finished
    loop until the server answers
        A->>S: result
    end
    S-->>A: accepted (or duplicate)
```

Every request can be repeated, because an answer can get lost after the server has done its work:

| What goes wrong | What happens |
|---|---|
| The answer to a poll is lost | The job was never acknowledged, so nothing ran. The server hands it out again |
| The server cannot be reached for the acknowledgement | Nothing is executed. The run ends as refused, `not_acknowledged` |
| Two copies of an agent use one token | The first acknowledgement gets the job, the other copy gets 409 |
| The permit is revoked after the job was fetched | The acknowledgement is refused, nothing is executed |
| The result cannot be delivered | It stays in the outbox beside the state file, also across restarts, and is sent again with growing pauses for 7 days |
| The answer to a result is lost | The same result is sent again; the server recognises it by its digest and stores nothing twice. A *different* result for the same job is refused |
| The agent is killed before the test starts | "Refused, interrupted": nothing was executed |
| The agent is killed while the test runs | "Unknown": the test may have done its work. It is not repeated |
| No result arrives | The run shows `no_result` and execution `UNKNOWN`, not a failed test. A result that arrives later replaces it |

A result is accepted late only if the test began before the job expired. Agents of version 1.0 know no acknowledgement; the server hands each job to them only once.
