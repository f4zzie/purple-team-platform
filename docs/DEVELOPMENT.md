# Development

`make setup`, then `make run` and, for the interface with live reload, `make dev` (http://127.0.0.1:5101, passes API calls to port 8101). `make lint` before a commit.

## Rules of the code
- The engine stays pure: no HTTP, no database, times and random generators are passed in.
- Schema changes are Alembic migrations. A test compares migrations and models.
- Every route names its role with `Viewer`, `Analyst` or `Admin` from `backend/app/deps.py`. A new write route must be added to the matrix in `tests/api/test_access.py`, otherwise that test fails.
- A new or changed route: `uv run python scripts/build_api_doc.py`.
- Every state change writes an audit entry in the same transaction.
- No figure is shown without its denominator, none is invented for an empty state.
- The interface has no inline styles in HTML, no inline scripts and loads nothing from other origins.

## Adding a simulation
Add a YAML file to `engine/simulations/definitions/` beside the others, or use **Write a definition** in the interface. A definition states the technique, the telemetry with Sigma-like conditions, the detection with a time limit, and optional synthetic steps. `tests/engine/test_library.py` checks every built-in definition: it must meet its own telemetry expectations and lose them when the source is dropped.

## Adding a test for the agent
Write a JSON file like those in `integrations/agent/tests`: absolute program path, fixed arguments, `{marker}` as the only placeholder, `"kind": "discovery"`. Only read-only discovery belongs there. Print its digest with `ptp-agent -digests tests`.

## Updating the bundled data
| Data | Command |
|---|---|
| ATT&CK | Download `enterprise-attack-<version>.json` from mitre-attack/attack-stix-data, then `scripts/build_attack_bundle.py FILE COMMIT` |
| Atomic Red Team | Check out the commit, set `COMMIT` in `integrations/atomic.py`, then `scripts/build_atomic_index.py ATOMICS_DIR COMMIT` |
| Sigma rules | Copy the files unchanged to `engine/rules/sigmahq`, set `SIGMAHQ_COMMIT` in `engine/rules/__init__.py`, then run `scripts/sigma_conformance.py CHECKOUT --oracle` |

Update `NOTICE` with every change of a source.
