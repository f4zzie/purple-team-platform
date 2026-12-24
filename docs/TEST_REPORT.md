# Test report

Every line below was run on 2026-12-23 on Linux x86-64 with Python 3.12, Node 24, Go and PostgreSQL 18. Nothing is estimated.

| Command | Result |
|---|---|
| `uv run pytest --cov` | 786 passed, 0 failed, 0 skipped, 226 s. Coverage 93 % of engine, backend and integrations (6172 statements, 281 missed, with branches) |
| `make test-postgres` | 115 passed, 0 failed, 134 s (`tests/db` and `tests/api` on PostgreSQL 18) |
| `cd integrations/agent && go vet ./... && go test -cover ./...` | ok, coverage 63.5 % |
| `npx vitest run` in `frontend/` | 19 passed |
| `npx playwright test` in `frontend/` | 16 passed, 3.5 min, Chromium headless |
| `scripts/sigma_conformance.py CHECKOUT --oracle` | See below |
| `ruff check`, `ruff format --check`, `mypy`, `tsc --noEmit` | No findings |
| `make audit` | bandit: nothing of medium or high severity; pip-audit: no known vulnerabilities; npm audit: 0 vulnerabilities |

The one pytest warning is a deprecation notice of FastAPI's test client. Bandit's low-severity notes (7) were read and are not defects: a development key that production refuses, seeded random numbers for synthetic data, a type import, an assert.

## Sigma conformance
Against SigmaHQ commit `7e5653f48a85fd2e12f79f2ead7451776e49dce0`:

- 3780 rules compiled, 27 refused, all for the `expand` modifier.
- 474 of SigmaHQ's regression samples checked, all matched by their rule.
- 468,397 rule and event pairs compared with an independent evaluator: 979 matches, 0 disagreements. The second evaluator was written for this project too, so a shared misunderstanding is possible; the hand-computed cases and SigmaHQ's samples guard against that.

## Checked by running the application
- **Clean copy**: tree without installed packages, build or database; `make setup`, `create-admin`, `seed-demo`, `serve` as in INSTALLATION.md; signed in; a call without a session gave 401.
- **Containers**: `docker compose up -d --build` with random secrets; both containers healthy; administrator created, demo seeded, signed in, campaign listed, on PostgreSQL. The application runs as an unprivileged user on a read-only file system.
- **Demo**: every verdict occurs. After one revised and three new rules were accepted and switched on, the repeated campaign rose from 14 to 18 of 21 judged expectations (67 % to 86 %), with 4 improved and none worse.
- **Agent**: the compiled program against the running server, dry run and the `echo` test. The Windows program was compiled, not run.

## Not tested
A live Wazuh, a Windows or macOS host, a reverse proxy, other browsers, load with many users, the GitHub workflow itself (its file was only parsed). See [LIMITATIONS.md](LIMITATIONS.md).
