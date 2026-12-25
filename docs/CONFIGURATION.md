# Configuration

Settings come from environment variables or from `.env` in the working directory; variables win. The API cannot read or change them. A change needs a restart.

| Variable | Default | Meaning |
|---|---|---|
| `PTP_ENV` | `production` (`dev` in `.env.example`) | `dev`: cookies without `Secure`, a missing secret is tolerated |
| `PTP_SECRET_KEY` | none | At least 32 random characters. The Ed25519 key that signs authorisations and jobs is derived from it: changing it invalidates every authorisation and every agent's `server_public_key` |
| `PTP_DATABASE_URL` | `sqlite:///./data/ptp.db` | Or `postgresql://user:password@host:port/name` |
| `PTP_HOST`, `PTP_PORT` | `127.0.0.1`, `8101` | Address to listen on |
| `PTP_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Accepted `Host` names, separated by commas |
| `PTP_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`; JSON lines on standard error |
| `PTP_SESSION_IDLE_MINUTES` | 60 | A session ends after this much inactivity |
| `PTP_SESSION_ABSOLUTE_HOURS` | 12 | A session ends after this time in any case |
| `PTP_LOGIN_MAX_FAILURES` | 5 | Attempts per name and address before the first wait. Other limits are multiples, see SECURITY.md |
| `PTP_LOGIN_WINDOW_MINUTES` | 15 | Quiet period after which failures are forgotten, and the longest wait |
| `PTP_MAX_UPLOAD_MB` | 20 | Largest telemetry upload |
| `PTP_EVENT_LOAD_LIMIT` | 20000 | Most events judged for one run. More is an error, not a cut-off list |
| `PTP_FRONTEND_DIR` | `frontend/dist` | Built interface |
| `PTP_WAZUH_INDEXER_URL`, `_USER`, `_PASSWORD` | empty | Wazuh indexer, https only. Read access to `wazuh-alerts-*` and `wazuh-archives-*` (Wazuh 4.x) or `wazuh-findings-v5-*` and `wazuh-events-v5-*` (Wazuh 5.x) is enough |
| `PTP_WAZUH_MANAGER_URL`, `_USER`, `_PASSWORD` | empty | Wazuh manager API, only for the list of agents |
| `PTP_WAZUH_CA_FILE` | empty | CA certificate for both. Certificate checks cannot be switched off |
| `PTP_POSTGRES_PASSWORD` | none | Read by `docker-compose.yml` only |

Wazuh 4.x stores events that raised no alert only if `<logall_json>yes</logall_json>` is set on the manager and Filebeat ships the archives. Without them, missing telemetry cannot be told from telemetry that raised no alert. Wazuh 5.x keeps every decoded event in `wazuh-events-v5-*`; events that no enabled integration decodes are dropped unless the policy indexes unclassified events.

## Lab agent (`agent.json`)

| Key | Default | Meaning |
|---|---|---|
| `server_url` | required | https; http only for this machine, or with `allow_insecure_http` |
| `agent_id`, `token_file`, `server_public_key` | required | Shown at registration |
| `ca_file` | system | CA certificate of the server |
| `tests_dir`, `allowlist_file`, `state_file` | required | Definitions, approved digests, and the ids of jobs already handled |
| `scope.hostnames` | required | Host names on which the agent may work; `*` is allowed inside a name, not alone |
| `scope.cidrs` | empty | If given, the host must also have an address in one of them |
| `execute` | `false` | Must be `true` before anything runs |
| `allow_root` | `false` | Permits execution as root |
| `max_timeout_seconds` | 60 (at most 600) | Upper limit for every test |
| `max_output_bytes` | 65536 (at most 1 MiB) | Output kept per test |
| `poll_seconds` | 10 | Pause between polls |

The agent keeps three things beside `state_file`: `<state_file>.lock` (one agent at a time), `<state_file>.outbox/` (results that the server has not confirmed; `*.rejected` are results it refused), and the state itself with the agent's instance id. Do not copy them to another host.

Unknown keys are an error. On Unix, the configuration, token and allow-list must not be writable by group or others.

## Project isolation (0007)

One installation serves one tenant/project database. PTP_TENANT_ID (local)
and PTP_PROJECT_ID (default) bind on first startup after migration. Set both
before first use. PTP_PROJECT_MEMBERS optionally restricts eligible local
accounts to a comma-separated list. See SECURITY.md before migrating.
