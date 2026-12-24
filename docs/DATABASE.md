# Database

SQLite by default, PostgreSQL by setting `PTP_DATABASE_URL`. Both use the same models and migrations. Tested with SQLite and PostgreSQL 18; other PostgreSQL versions were not tried.

`uv run ptp migrate` creates or updates the schema and loads the built-in content. `uv run ptp migrate --down 0001` goes back one step, `--down base` removes every table. The server refuses to start on an outdated schema.

| Migration | Content |
|---|---|
| `0001_initial` | All tables |
| `0002_audit_append_only` | Triggers that refuse to change or delete rows of `audit_log` |
| `0003_login_throttle` | Failed sign-ins, for the limits per account and address |
| `0004_certainty` | Outcome of the execution per run. Lowers stored verdicts that rested on weak links to `POSSIBLY_DETECTED`, and names failed and lost runs as such. `ptp reevaluate` judges stored runs again with the current rules of judgement |
| `0005_jobs` | Table `jobs` for the background jobs |
| `0006_agent_delivery` | `agent_jobs`: protocol, acknowledgement, instance and digest of the result |

## Tables

| Table | Holds |
|---|---|
| `users`, `sessions`, `login_throttle` | Accounts (Argon2id), sessions (SHA-256 of the cookie value), counters of password attempts |
| `audit_log` | Actor, action, object, outcome, details, address, request id |
| `lab_targets`, `authorizations`, `agents`, `agent_jobs` | Lab hosts, signed permits (exact text and signature), agents (token hash), jobs, acknowledgements and results |
| `jobs` | Background jobs: kind, key, state, attempts, result or error |
| `simulations`, `simulation_versions` | Definitions; versions are immutable |
| `atomic_tests` | Atomic Red Team descriptions and digests, no commands |
| `campaigns`, `runs`, `run_steps` | Runs with window, host, marker, options and the rule versions enabled at the start |
| `ingest_tokens`, `ingest_batches` | Tokens for log shippers (hash), and what each delivery contained |
| `events`, `alerts` | Normalised and raw record; `data_origin` is `synthetic` or `lab` |
| `run_events`, `run_alerts` | Attribution to runs with method, confidence and role |
| `verdicts` | One per run and expectation, with chain, evidence and explanation |
| `rules`, `rule_versions` | Sigma rules; versions are immutable, one is active |
| `suggestions` | Drafts, their validation and the decision |
| `coverage_snapshots` | State of every technique at a point in time |

Times are stored in UTC. There is no automatic deletion: events, alerts and the audit log grow until you remove the data. [OPERATIONS.md](OPERATIONS.md) covers backup, restore and updates.

Migration 0007 adds the single-row workspace_binding table. The first server
startup binds the whole database to its configured tenant and project. No
existing data is split or reassigned automatically. Read SECURITY.md first.
