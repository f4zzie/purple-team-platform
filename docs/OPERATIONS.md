# Operation

The project is a prototype. These instructions were tried as written; [TEST_REPORT.md](TEST_REPORT.md) says when.

## What has to be saved
| What | Why |
|---|---|
| The database | Everything: runs, evidence, rules, users, audit log |
| `.env` | `PTP_SECRET_KEY`: the key that signs jobs is derived from it. With another secret, permits and registered agents are no longer valid. Keep it apart from the database backup |

Telemetry can contain secrets from command lines, so protect a backup like the database.

## Backup
SQLite, also while the server runs:

```sh
umask 077
uv run python -c "import sqlite3; sqlite3.connect('data/ptp.db').backup(sqlite3.connect('backup.db'))"
```

Docker and PostgreSQL:

```sh
umask 077
docker compose exec -T db pg_dump -U ptp -d ptp -Fc > backup.dump
```

## Restore
SQLite: stop the server, then

```sh
rm -f data/ptp.db data/ptp.db-wal data/ptp.db-shm
cp backup.db data/ptp.db
uv run ptp migrate
```

Docker and PostgreSQL. `--clean` replaces what is there:

```sh
docker compose stop app
docker compose exec -T db pg_restore -U ptp -d ptp --clean --if-exists --single-transaction < backup.dump
docker compose up -d
```

Afterwards sign in, open a run and compare the number of runs with that before. A backup that was never restored is only a hope.

## Update
1. Read [CHANGELOG.md](../CHANGELOG.md).
2. Stop the server (`Ctrl+C`, or `docker compose stop app`). A job that was running is taken up again after the start.
3. Back up the database.
4. Fetch the new code.
5. Without containers: `uv sync`, `cd frontend && npm ci && npm run build`, `uv run ptp migrate`, start. With Docker: `docker compose up -d --build`; the container migrates by itself.
6. Update the lab agents **after** the server.
7. Where the changelog says that the rules of evidence changed: `uv run ptp reevaluate`.

Going back: stop the server, fetch the old code, restore the backup. Do not rely on downgrading the schema; what newer columns hold would be lost.

## Limits of the containers
Both run without root, on a read-only file system, without capabilities to gain, and are bound to this machine. The defaults are 1 GB and 200 processes each; `PTP_APP_MEMORY` and `PTP_POSTGRES_MEMORY` change the memory, `PTP_PUBLISHED_PORT` and `PTP_POSTGRES_PORT` the ports. `scripts/check_containers.sh` checks the running containers.

## What to watch
- `GET /api/v1/health` answers 200 while the server and its database work.
- The page of a run shows the state of its job. A job that was interrupted three times is given up with its reason; start it again with **Evaluate again**.
- A lab agent that cannot deliver logs `no contact with the server`; results that the server refused lie as `*.rejected` in its outbox.
- Events, alerts and the audit log grow until you remove them; there is no retention yet.
