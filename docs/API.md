# API

Base path `/api/v1`, JSON in and out. The machine-readable schema is at `/api/v1/openapi.json` (sign-in needed).

## Signing in
`POST /auth/login` with `{"username", "password"}` as `application/json` sets the session cookie (`__Host-ptp_session`, or `ptp_session` with `PTP_ENV=dev`) and returns `{"user", "csrf_token"}`. Every request that is not `GET` must send that token in the header `X-CSRF-Token`; `GET /auth/me` returns it again.

Log shippers and lab agents use `Authorization: Bearer <token>` instead. Such a token opens only the routes marked with it below, and a session does not open those.

## Errors
Every error has one shape:

```json
{"error": {"code": "not_found", "message": "No such run", "details": null, "request_id": "..."}}
```

401 not signed in, 403 role or CSRF token, 404 unknown object, 409 conflict with the present state, 413 too large, 422 invalid input, 429 too many sign-in attempts (with `Retry-After`), 502 Wazuh or GitHub did not answer properly. Rejected input is described but not repeated in the answer.

429 with the code `busy` means that 100 jobs are waiting already.

## Background jobs
Judging a run, fetching from Wazuh and running a campaign can take longer than a request should. These routes store what is to be done and answer at once. The answer has a `job` (or `null` if nothing is to be done):

```json
{"id": "...", "kind": "evaluate", "state": "queued", "done": 0, "total": 1, "result": null, "error": "", "...": "..."}
```

Ask `GET /jobs/{id}` until `state` is `done` or `failed`; `error` says why it failed. Until then a run keeps its former verdict, or has none. The same request repeated before the job starts joins the waiting job. A job that is interrupted by a restart runs again, at most three times; a campaign continues with the first missing run.

## Lists
`limit` and `offset` page through `{"items", "total"}`. `origin` is `synthetic` or `lab`; the two are never mixed in one figure.

## Example

```sh
API=http://127.0.0.1:8101/api/v1
curl -s -c jar -H 'Content-Type: application/json' -d '{"username":"admin","password":"..."}' $API/auth/login
TOKEN=$(curl -s -b jar $API/auth/me | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
curl -s -b jar -H "X-CSRF-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"simulation_id": "win-user-discovery", "options": {"drop_feeds": ["*"]}}' $API/runs/synthetic
```

The answer is the run with its verdict, here `TELEMETRY_MISSING`, and the evidence for it.

## Routes
"Needs" is the minimum role (`viewer` < `analyst` < `admin`). The table is written by `scripts/build_api_doc.py`; a test fails when it is out of date.

<!-- routes: start -->
| Method | Path | Needs | Fields (query or body; * required) |
|---|---|---|---|
| POST | `/agent/jobs/{job_id}/ack` | agent token | instance* |
| POST | `/agent/jobs/{job_id}/result` | agent token | status*, reason, detail, exit_code, output, truncated, pid, launcher_pid, hostname*, started_at*, ended_at*, agent_time* |
| POST | `/agent/poll` | agent token | version*, hostname*, platform*, execute_enabled*, agent_time*, protocol, instance |
| GET | `/agents` | viewer |  |
| POST | `/agents` | admin | name*, target_id* |
| POST | `/agents/{agent_id}/revoke` | admin |  |
| GET | `/alerts` | viewer | origin, host, q, limit, offset |
| GET | `/alerts/{alert_id}` | analyst |  |
| GET | `/atomics` | viewer | q, technique, platform, limit, offset |
| POST | `/atomics/import` | admin | technique, source, commit |
| GET | `/atomics/{guid}/template` | analyst |  |
| GET | `/attack/matrix` | viewer | origin |
| GET | `/attack/navigator` | viewer | origin |
| GET | `/attack/snapshots` | viewer |  |
| POST | `/attack/snapshots` | analyst | name*, origin |
| GET | `/attack/snapshots/compare` | viewer | before*, after* |
| GET | `/audit` | admin | action, actor, since, limit, offset |
| POST | `/auth/login` | public | username*, password* |
| POST | `/auth/logout` | signed in |  |
| GET | `/auth/me` | signed in |  |
| POST | `/auth/password` | viewer | current*, new* |
| GET | `/authorizations` | viewer |  |
| POST | `/authorizations` | admin | statement*, target_ids*, techniques*, not_before*, expires_at* |
| POST | `/authorizations/{auth_id}/revoke` | admin |  |
| GET | `/campaigns` | viewer | limit, offset |
| POST | `/campaigns` | analyst | name*, description, seed, items* |
| GET | `/campaigns/compare` | viewer | before*, after* |
| GET | `/campaigns/{campaign_id}` | viewer |  |
| POST | `/campaigns/{campaign_id}/rerun` | analyst | name |
| GET | `/events` | viewer | origin, host, feed, since, until, limit, offset |
| GET | `/events/{event_id}` | analyst |  |
| GET | `/health` | public |  |
| GET | `/ingest-tokens` | admin |  |
| POST | `/ingest-tokens` | admin | name* |
| POST | `/ingest-tokens/{token_id}/revoke` | admin |  |
| GET | `/jobs` | viewer | state, limit, offset |
| GET | `/jobs/{job_id}` | viewer |  |
| GET | `/lab/public-key` | analyst |  |
| GET | `/meta` | viewer |  |
| GET | `/openapi.json` | viewer |  |
| GET | `/overview` | viewer | origin |
| GET | `/reports/campaign/{campaign_id}` | viewer | format, download |
| GET | `/reports/compare` | viewer | before*, after*, format, download |
| GET | `/reports/run/{run_id}` | viewer | format, download |
| GET | `/rules` | viewer | q, technique, enabled, origin |
| POST | `/rules` | analyst | source*, note |
| POST | `/rules/bulk` | analyst | ids*, enabled* |
| POST | `/rules/test` | analyst | source*, against*, run_id, platform, text, parser |
| POST | `/rules/validate` | analyst | source* |
| GET | `/rules/{rule_id}` | viewer |  |
| PATCH | `/rules/{rule_id}` | analyst | enabled, active_version |
| GET | `/rules/{rule_id}/diff` | viewer | a*, b* |
| GET | `/runs` | viewer | origin, simulation_id, verdict, limit, offset |
| POST | `/runs/agent` | analyst | simulation_id*, agent_id*, mode, authorization_id |
| POST | `/runs/external` | analyst | simulation_id*, target_id*, started_at, ended_at |
| POST | `/runs/synthetic` | analyst | simulation_id*, host, seed, options |
| GET | `/runs/{run_id}` | viewer |  |
| POST | `/runs/{run_id}/cancel` | analyst |  |
| POST | `/runs/{run_id}/evaluate` | analyst |  |
| POST | `/runs/{run_id}/finish` | analyst |  |
| POST | `/runs/{run_id}/wazuh` | analyst |  |
| GET | `/simulations` | viewer | origin, archived |
| POST | `/simulations` | analyst | source* |
| POST | `/simulations/validate` | analyst | source* |
| GET | `/simulations/{sim_id}` | viewer |  |
| POST | `/simulations/{sim_id}/archive` | analyst |  |
| GET | `/suggestions` | viewer | status, kind, limit, offset |
| POST | `/suggestions/{suggestion_id}/accept` | analyst | note, content |
| POST | `/suggestions/{suggestion_id}/dismiss` | analyst | note, content |
| GET | `/targets` | viewer |  |
| POST | `/targets` | admin | hostname*, platform*, description, lab_confirmed |
| PATCH | `/targets/{target_id}` | admin | active* |
| GET | `/telemetry/batches` | analyst | limit, offset |
| POST | `/telemetry/ingest` | ingest token | parser, mapping, host |
| GET | `/telemetry/parsers` | viewer |  |
| GET | `/telemetry/sources` | analyst |  |
| POST | `/telemetry/upload` | analyst | content*, parser, mapping, host, label |
| GET | `/users` | admin |  |
| POST | `/users` | admin | username*, password*, role* |
| PATCH | `/users/{user_id}` | admin | role, active, password |
| GET | `/verdicts` | viewer | origin, verdict, technique, limit, offset |
| GET | `/wazuh/agents` | analyst |  |
| GET | `/wazuh/status` | analyst |  |
<!-- routes: end -->
