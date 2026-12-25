# Release status

**Prototype (0.2.0.dev1).** Good for learning, for the demo and for an isolated Linux lab. Do not use it as the only proof that a detection works.

| Area | State |
|---|---|
| Verdicts, correlation, coverage | Tested, with weak evidence kept apart. Judged correctly in the five cases of the sensor lab |
| Linux agent, auditd, AppArmor | Worked with real parts in one virtual machine ([LAB](LAB.md)) |
| Wazuh lookup | Worked with a real Wazuh 4.14.12 and one host, and with a real Wazuh 5.0 fed the lab's audit records. Not tried with an existing installation |
| Windows agent | Compiles. **Never run** |
| Sysmon | A parser, tested with events published by SigmaHQ. No live host |
| Atomic Red Team | Imported as descriptions. **The platform cannot run them** |
| Block records other than AppArmor | Tested with records in the documented formats only |
| Interface, roles, sessions, reports | Tested on SQLite and PostgreSQL, and in Chromium |
| Size | One run judged with up to 20,000 events |
| Many users, long operation | Not tested |

## Missing for a beta

1. The same lab with a Windows host, Sysmon and the Windows agent.
2. Use with an existing Wazuh and its daily volume.
3. Deletion of old events.

## Missing for a stable release

- Experience from several teams, with a review of wrong verdicts.
- An independent security review, above all of the agent.

See also [LIMITATIONS](LIMITATIONS.md) and [ROADMAP](ROADMAP.md).
