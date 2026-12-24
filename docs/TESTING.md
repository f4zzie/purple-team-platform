# Testing

| Command | Covers |
|---|---|
| `make test` | Engine, API, database and integration tests on SQLite, with coverage |
| `make test-postgres` | Database and API tests on PostgreSQL 18 in a throwaway container on port 5441 |
| `make test-agent` | The Go agent |
| `make test-ui` | Interface components (vitest) |
| `make e2e` | The interface in Chromium against the real server with a fresh database |
| `make lint`, `make audit` | ruff, mypy, TypeScript; bandit, pip-audit, npm audit |

`make e2e` needs a Chromium: `npx playwright install chromium` in `frontend/`, or `PTP_CHROMIUM=/path/to/chromium`. It uses port 8101 (`PTP_PORT` changes it), so stop a running server first. `tests/integration/test_go_agent.py` uses the same port (`PTP_TEST_PORT`) and needs Go.

## What is tested
- **Verdicts** (`tests/engine/test_verdicts.py`): each verdict from hand-built events, and its neighbours: source silent or active, event absent, too few, another process, another run's marker, clock errors, late and early alerts.
- **Sigma**: hand-computed truth cases per construct; 93 real SigmaHQ rules with the events SigmaHQ recorded for them; comparison with an independent evaluator (`tests/support/sigma_oracle.py`); refusal of every unsupported construct.
- **The loop**: `test_the_loop_closes` in `tests/api/test_loop.py` through the API and `frontend/e2e/loop.spec.ts` through the interface: miss, suggestion, accepted draft (still no change), activation, re-run, improvement in the comparison and the report.
- **Refusals**: no field for a command in API, definitions or jobs; the agent's allow-list, digest, scope, expiry, replay, signature, authorisation and dry-run default, in Go and with the real binary against the real server. The only program these tests execute on the test machine is `echo`.
- **Access**: all routes without a session and with each role, CSRF, throttling, session rotation and expiry, upload limits, XML entities, YAML aliases, path traversal, formula injection.
- **Migrations**: up, down, up; equality with the models; data kept when going one step down.
- **Interface**: all pages with axe (WCAG 2.1 A and AA rules) in light and dark, no sideways scrolling at 390 pixels, keyboard use, loading, error and retry, script errors and policy violations fail any test.

## Conformance with SigmaHQ
Not part of the suite, because it needs a checkout of the pinned commit:

```sh
uv run python scripts/sigma_conformance.py PATH_TO_SIGMA_CHECKOUT --oracle
```

It compiles every rule, checks SigmaHQ's own regression samples, and compares all rule and event pairs with the independent evaluator.
