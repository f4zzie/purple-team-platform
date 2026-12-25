# Test report

Run on 2026-12-24 on Linux x86-64 with Python 3.12, Node 24, Go and PostgreSQL 18, for version 0.2.0.dev1. Nothing is estimated.

| Command | Result |
|---|---|
| `uv run pytest tests/engine tests/db tests/api tests/test_repository.py` | 859 passed, 0 failed, 0 skipped (SQLite) |
| `uv run pytest tests/integration` | 43 passed, 0 failed, 0 skipped, with the compiled Go agent |
| `uv run pytest tests/db tests/api` with `PTP_TEST_POSTGRES_URL` | 167 passed, 0 failed, 0 skipped, on PostgreSQL 18 |
| `cd integrations/agent && go vet ./... && go test -race -cover ./...` | ok, coverage 76.0 % |
| `npm test` in `frontend/` | 24 passed |
| `npm run build && npm run e2e` in `frontend/` | 16 passed, 3.2 min, Chromium headless |
| `lab/run.py up --indexer`, `run` on a lab built from nothing, Wazuh 4.14.12 | 5 of 5 as documented ([LAB.md](LAB.md)) |
| Wazuh 5.0 part of `lab/run.py up`, with a stand-in agent for the virtual machine | events and the `id` finding read as the five tests need ([LAB.md](LAB.md#what-was-checked-with-wazuh-5)); no whole `run` |
| `ruff check`, `ruff format --check`, `mypy`, `tsc --noEmit` | No findings |
| `make audit` | bandit: nothing of medium or high severity; pip-audit, npm audit, govulncheck: nothing known; gitleaks: no secrets in the history |

The pytest warning is a deprecation notice of FastAPI's test client.

## Sigma conformance
Measured on 2026-12-23 and not repeated since. Against SigmaHQ commit `7e5653f48a85fd2e12f79f2ead7451776e49dce0`:

- 3780 rules compiled, 27 refused, all for the `expand` modifier.
- 474 of SigmaHQ's regression samples checked, all matched by their rule.
- 468,397 rule and event pairs compared with an independent evaluator: 979 matches, 0 disagreements. The second evaluator was written for this project too, so a shared misunderstanding is possible; the hand-computed cases and SigmaHQ's samples guard against that.

## Checked by running the application
On 2026-12-23, before the changes of 0.2.0.dev1. CI repeats the installation from a clean copy and the containers for every pull request.

- **Clean copy**: tree without installed packages, build or database; `make setup`, `create-admin`, `seed-demo`, `serve` as in INSTALLATION.md; signed in; a call without a session gave 401.
- **Containers**: `docker compose up -d --build` with random secrets; both containers healthy; administrator created, demo seeded, signed in, campaign listed, on PostgreSQL. The application runs as an unprivileged user on a read-only file system.
- **Demo**: every verdict of that version occurred. After one revised and three new rules were accepted and switched on, the repeated campaign rose from 14 to 18 of 21 judged expectations (67 % to 86 %), with 4 improved and none worse.
- **Agent**: the compiled program against the running server, dry run and the `echo` test. The Windows program was compiled, not run.

Tried on 2026-12-24: backup and restore with SQLite and PostgreSQL as described in [OPERATIONS.md](OPERATIONS.md), and `scripts/check_containers.sh`.

## Not tested
A Windows or macOS host, an existing Wazuh installation, a reverse proxy, other browsers, load with many users. See [LIMITATIONS.md](LIMITATIONS.md).
