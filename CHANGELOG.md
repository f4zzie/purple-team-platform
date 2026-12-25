# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/). The project is a **prototype**: until 1.0 is declared stable, minor versions may change the API and the meaning of results.

## 0.2.0.dev1 (not released)

The version number was lowered on purpose: "1.0.0" promised a maturity that the project does not have.

### Read this before the update
- Before first startup, assign the tenant and project and review local accounts; the database binds to that pair. See docs/SECURITY.md.
- Raw event and alert detail now requires analyst or admin. Execution requires independent approval; old self-approved jobs are withheld at dispatch.
- Back up the database, then run `uv run ptp migrate`. Five migrations follow (`0003` to `0007`); the server refuses to start before that.
- Update the server before the lab agents. Agents of version 1.0 work with the new server, agents of version 1.1 not with an old one.
- Lab agents need a server secret of their own. With the development secret, registration, jobs and polls are refused. After a change of the secret, register the agents again.
- Stored verdicts are lowered where the evidence was weak. `ptp reevaluate` judges stored runs again with the present rules of evidence.
- Judging, campaigns and Wazuh lookups no longer finish within the request. `POST /runs/{id}/evaluate` and `POST /runs/{id}/wazuh` answer with 202; these, campaigns and telemetry uploads return a `job`, whose state is at `GET /jobs/{id}`.

### Added
- Verdicts `POSSIBLY_DETECTED`, `PREVENTED`, `EXECUTION_FAILED` and `INSUFFICIENT_EVIDENCE`, and a separate statement about the execution. Weak evidence is shown but never counts as detection, in the interface, reports, exports and coverage.
- "Prevented" needs a record of a security control that is linked to the test's own process. An exit code alone never suffices.
- Background jobs for judging, campaigns and Wazuh lookups: they survive a restart, equal requests share one job.
- Lab agent 1.1: acknowledgement before execution, results kept on disk until they are delivered, retries with growing pauses, a test runs at most once.
- A lab with a virtual machine, auditd, AppArmor and a real Wazuh (`lab/`, [docs/LAB.md](docs/LAB.md)). All five of its tests end as documented.
- Backup, restore and update instructions ([docs/OPERATIONS.md](docs/OPERATIONS.md)).
- CI: independent jobs, dependency, secret and image scans, traces of failed browser tests, Dependabot.

### Changed
- The lab runs Wazuh 5.0 (manager and indexer). Its rule is a Sigma rule in the indexer, run by a detector; the indexer is always part of the lab, and `lab/run.py indexer` and `--indexer` are gone. Without KVM the virtual machine is emulated instead of refused. See [docs/LAB.md](docs/LAB.md#wazuh-5).
- The Wazuh lookup and the Wazuh parser read Wazuh 5.x events and findings (Wazuh Common Schema) as well as Wazuh 4.x alerts and archives.
- Judging a run needs time proportional to its events, not to their square: 20,000 events in 1.1 s instead of 109 s.
- Container images are pinned to digests, Actions to commits. Both containers run without root, on a read-only file system, with limits.

### Fixed
- Select Go 1.27.5 for agent CI. The dependency checker requires Go 1.26 or newer.
- Sign-in limits are counted atomically and can no longer lock out a user from a known browser.
- Five defects in reading real Wazuh and auditd records: different events were merged, times were those of the analysis, what a control had refused was lost, enriched records were cut, and archive records of low rules counted as alerts. Import telemetry again if it came from Wazuh.
- Changes are committed before the answer is sent. Before, a client could be told that a lost write had succeeded.
- No database write lock is held while a run is judged.
- A request whose session ends at the same moment gets 401 instead of 500.

## First published state - 2026-12-23
Called 1.0.0 at that time.
