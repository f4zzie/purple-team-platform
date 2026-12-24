# Purple Team Detection Validation Platform

> **Release status: prototype.** It works end to end and is tested, but it has not been used in daily operation, on Windows hosts, or by several teams. Results may change between versions. See [Release status](docs/RELEASE_STATUS.md), [Limitations](docs/LIMITATIONS.md) and [Changelog](CHANGELOG.md).

When this behaviour happened in the lab, did we detect it, how fast, how well, and if not, **which link in the chain broke**?

A simulation declares the telemetry a behaviour must leave and the detection that must follow. The platform collects events and alerts of a run, judges every expectation, shows the evidence, and turns a miss into a reviewed rule draft. A second run then shows whether the draft helped.

![Overview](docs/screenshots/overview.png)

## What it tells apart

| Verdict | Meaning |
|---|---|
| Detected | Telemetry complete, matching alert in time |
| Detected late | Matching alert, but over the time limit |
| Missed: no rule | Telemetry complete, no enabled rule covers the behaviour |
| Missed: rule failed | A relevant rule exists but did not match; the failing condition and the event's value are shown |
| Missed: alert not raised | The rule matches the stored events, but the SIEM raised nothing |
| Telemetry partial | Some expected telemetry is absent, so nothing is claimed about detection |
| Telemetry missing | The source delivered nothing: a collection gap, not a detection failure |
| Possibly detected | An alert fits only by host and time; shown, but never counted |
| Prevented | A security control recorded that it stopped this very test |
| Insufficient evidence | It is unknown whether the test ran |
| Execution failed | The test ended with an error, and no control says that it blocked it |
| Not executed | The simulation did not run, so nothing was judged |

An alert counts as a detection only if it is tied to the run by more than host and time. An exit code alone never means "prevented".

```mermaid
flowchart LR
    S[Simulation] --> R[Run: synthetic, manual or agent]
    R --> T[Telemetry]
    T --> W[SIEM alerts]
    T --> C[Correlation]
    W --> C
    C --> V[Verdict with evidence]
    V --> K[Coverage and reports]
    V --> D[Reviewed rule draft]
    D --> R
```

## Start

Needs [uv](https://docs.astral.sh/uv/), Node 22 or newer, and about 600 MB of disk space.

```sh
make setup                          # packages, interface, .env, database
uv run ptp create-admin admin       # asks for a password
uv run ptp seed-demo                # optional: synthetic example data
make run                            # http://127.0.0.1:8101
```

With Docker and PostgreSQL instead: [docs/INSTALLATION.md](docs/INSTALLATION.md).

## What is in it

- 32 simulations for 13 tactics, 51 unmodified SigmaHQ rules, ATT&CK Enterprise 20.1, and descriptions of 1950 Atomic Red Team tests (no commands).
- A Sigma evaluator that explains each decision and refuses what it cannot evaluate.
- Three ways to run: **synthetic** (events are generated, nothing is executed), **manual** (you act on a lab host, the platform records the window), **agent** (a small Go program runs approved discovery tests).
- Import of Sysmon, Windows, auditd, Wazuh and mapped JSON logs; pull from a Wazuh indexer.
- ATT&CK matrix, snapshots, Navigator layers, campaign comparison, reports in HTML, JSON and CSV.

## Safety

The server cannot send a command; no message has a field for one. A test runs only if the owner of the lab host has put its definition and digest on that host and switched execution on, and an administrator has signed an authorisation for the host, technique and time. The default is a dry run. See [docs/SECURITY.md](docs/SECURITY.md). Use it only on systems you are authorised to test.

## Documentation

[Demo](docs/DEMO.md) | [Installation](docs/INSTALLATION.md) | [Configuration](docs/CONFIGURATION.md) | [Architecture](docs/ARCHITECTURE.md) | [Database](docs/DATABASE.md) | [API](docs/API.md) | [Security](docs/SECURITY.md) | [Testing](docs/TESTING.md) | [Test report](docs/TEST_REPORT.md) | [Sensor lab](docs/LAB.md) | [Operation](docs/OPERATIONS.md) | [Development](docs/DEVELOPMENT.md) | [Release status](docs/RELEASE_STATUS.md) | [Limitations](docs/LIMITATIONS.md) | [Roadmap](docs/ROADMAP.md) | [Specification](docs/SPECIFICATION.md) | [Changelog](CHANGELOG.md)

Licence: Apache-2.0. Third-party material: [NOTICE](NOTICE).
