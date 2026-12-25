# Limitations

## Not tested live
- **Wazuh**: the lookup was tested with a real Wazuh 4.14.12 in a small lab with one Linux host, and with a real Wazuh 5.0 that received the same lab's audit records from a 4.14.12 agent ([LAB.md](LAB.md)); not with an existing installation, other versions, or a daily volume. The list of agents from the manager was tested against an imitation and against the 5.0 manager's API.
- **Wazuh 5 sources other than auditd** are read with the Wazuh Common Schema's own field names, which follow ECS. Windows records from Wazuh 5 have not been tried.
- **Windows**: no Windows host was available. The Windows agent compiles; its process isolation was not run. Windows and Sysmon parsing was tested with the events that SigmaHQ publishes.
- **Agent execution**: only with harmless programs (`echo`, `false`, `id`, `uname`, `ps`, `lsblk`) on Linux. The other definitions were checked, not run.
- **macOS**, reverse proxies and browsers other than Chromium were not tested.

## Sigma
- No `expand`, no look-around or back-references, no aggregations, no correlation rules. Such rules are refused at import.
- Field mappings cover the categories used by the shipped rules and common Sysmon, Security, Linux and Wazuh fields. A rule for a source the platform does not know can be imported, but will show "reads a source this run lacks".
- A rule that matches here can still behave differently in a SIEM with another field mapping.

## Verdicts
- "Alert not raised" and "telemetry missing" are only as good as the import. If the SIEM's archive is not imported, a rule's silence looks like a gap.
- Events that reach Wazuh late are missing at first. Then the answer is "insufficient evidence"; look up the run again later.
- An uploaded Wazuh archive shows alerts from rule level 3 on, Wazuh's default. With another `log_alert_level`, upload `alerts.json` or use the lookup.
- The Wazuh lookup compares the agent name or the computer name with the run's host exactly.
- Without a marker in the command line, attribution rests on host and time. Such a run can reach "possibly detected", never "detected", even if the alert was real.
- Prevention is recognised only from the controls named in [ARCHITECTURE.md](ARCHITECTURE.md). A product that blocks without writing such a record, or whose record is not imported, shows up as "ran, but failed".
- Only AppArmor was tested with a control that really blocked a program. The other block records were tested with fixtures in the documented formats.
- A single denied file access (AppArmor, SELinux) is shown but not taken as proof that the program was stopped.
- Synthetic runs on one host in the same seconds share their window, as on a real host. A dropped source can then appear as "partial", because another run delivered it. A campaign spaces its runs apart.
- An event that is already stored as synthetic is not stored again as lab data, and the other way round.
- More than `PTP_EVENT_LOAD_LIMIT` events in a window are an error, not a partial judgement.

## Synthetic data
- Generated events imitate the fields that Sysmon, Windows and auditd write. They show how the evaluation works, not how a SIEM behaves.
- The benign baseline is generated and small, about 200 comparable events per platform. "No hits in the baseline" does not predict the false-positive rate of an environment.

## Suggestions
- Drafts follow fixed patterns for processes, files, registry, network, DNS and services. They need review; some behaviours get only advice.
- Nothing is deployed to a SIEM.

## Operation
- One background worker per server process judges one run after another. Meant for one team, not for continuous ingestion of a whole network. While it computes, other requests are answered, but share the processor with it.
- No deletion or retention of events in the interface, no single sign-on, no second factor, no notifications.
- Behind a proxy every client has the proxy's address, so sign-in limits per address apply to all together.
- An approver must be distinct from the execution initiator and simulation version author. Account separation cannot prove human independence.
- One tenant and project per database. Raw event and alert detail requires analyst or admin. Derived evidence can still be sensitive. See SECURITY.md.
- Revoking an authorisation stops every test that has not begun. A test that is already running continues to its time limit.
- If the lab host loses its disk, or somebody deletes the agent's state directory, results that were not delivered are lost and the run stays at `no_result`.
- The interface is in English only; times are shown in UTC.
