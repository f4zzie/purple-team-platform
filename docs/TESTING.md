# Testing

| Command | Covers |
|---|---|
| `make test` | Engine, API, database and integration tests on SQLite, with coverage |
| `make test-postgres` | Database and API tests on PostgreSQL 18 in a throwaway container on port 5441 |
| `make test-agent` | The Go agent |
| `make test-ui` | Interface components (vitest) |
| `make e2e` | The interface in Chromium against the real server with a fresh database |
| `make lint`, `make audit` | ruff, mypy, TypeScript; bandit, pip-audit, npm audit, govulncheck, gitleaks |
| `uv run python lab/run.py up`, then `run` | The whole path with a real sensor and a real Wazuh, see [LAB.md](LAB.md). Not part of CI |
| `scripts/check_containers.sh` | User, file system, privileges and limits of the running containers |

CI (`.github/workflows/ci.yml`) runs these as independent jobs: lint, types, backend, postgres, integration, agent, interface, browser, dependencies, secrets, install, image. A failed browser test uploads its Playwright traces as the artifact `browser-traces`; open them with `npx playwright show-trace FILE`. No failed test is repeated automatically.

`make e2e` needs a Chromium: `npx playwright install chromium` in `frontend/`, or `PTP_CHROMIUM=/path/to/chromium`. It uses port 8101 (`PTP_PORT` changes it), so stop a running server first. `tests/integration/test_go_agent.py` uses the same port (`PTP_TEST_PORT`) and needs Go.

## What is tested
- **Verdicts** (`tests/engine/test_verdicts.py`): each verdict from hand-built events, and its neighbours: source silent or active, event absent, too few, another process, another run's marker, clock errors, late and early alerts.
- **Sigma**: hand-computed truth cases per construct; 93 real SigmaHQ rules with the events SigmaHQ recorded for them; comparison with an independent evaluator (`tests/support/sigma_oracle.py`); refusal of every unsupported construct.
- **The loop**: `test_the_loop_closes` in `tests/api/test_loop.py` through the API and `frontend/e2e/loop.spec.ts` through the interface: miss, suggestion, accepted draft (still no change), activation, re-run, improvement in the comparison and the report.
- **Refusals**: no field for a command in API, definitions or jobs; the agent's allow-list, digest, scope, expiry, replay, signature, authorisation and dry-run default, in Go and with the real binary against the real server. The only program these tests execute on the test machine is `echo`, and `false`, which does nothing but fail.
- **Access**: all routes without a session and with each role, CSRF, throttling, session rotation and expiry, upload limits, XML entities, YAML aliases, path traversal, formula injection.
- **Migrations**: up, down, up; equality with the models; data kept when going one step down.
- **Interface**: all pages with axe (WCAG 2.1 A and AA rules) in light and dark, no sideways scrolling at 390 pixels, keyboard use, loading, error and retry, script errors and policy violations fail any test.

- **Certainty** (`tests/api/test_certainty.py`, `tests/engine/test_prevention.py`): weak evidence stays visible and never counts, an error is not prevention, stored data is lowered by the migration.
- **Delivery to lab agents** (`integrations/agent/delivery_test.go`, `tests/api/test_lab.py`, `tests/integration/test_go_agent.py`): lost answers to every request, outages, a killed agent, expiry, revocation, two copies of an agent; the integration tests count how often the program really ran.
- **Background jobs** (`tests/api/test_jobs.py`): requests do not wait, equal requests share a job, late evidence is not missed, stops and crashes, deletion during the judgement, and signing in while a run is judged.

## Speed
`uv run python scripts/benchmark_engine.py` judges one run with 503 alerts and all 51 shipped rules. Measured on 2026-12-24 on a laptop with 4 cores (Python 3.12, other work running beside it), best of three ("before" at 8,000 and 20,000 events: once). Other load on the machine moves single figures; the growth is what counts:

| Events in the window | Busy host, before | after | Busy run, before | after |
|---|---|---|---|---|
| 1,000 | 0.17 s | 0.10 s | 0.40 s | 0.27 s |
| 4,000 | 2.07 s | 0.32 s | 2.63 s | 0.97 s |
| 8,000 | 8.14 s | 0.35 s | 14.5 s | 2.02 s |
| 20,000 | 108.6 s | 1.11 s | 112.6 s | 5.63 s |

"Before" is commit `d4208d4`, whose effort grew with the square of the events. In "busy host" the run's few events stand between unrelated ones, in "busy run" every event belongs to the run. The digest over verdicts, evidence, duplicates and incorrect alerts was the same in all eight pairs.

## Conformance with SigmaHQ
Not part of the suite, because it needs a checkout of the pinned commit:

```sh
uv run python scripts/sigma_conformance.py PATH_TO_SIGMA_CHECKOUT --oracle
```

It compiles every rule, checks SigmaHQ's own regression samples, and compares all rule and event pairs with the independent evaluator.
