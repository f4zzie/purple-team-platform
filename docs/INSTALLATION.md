# Installation

## Without containers
Needs: Linux or macOS, `uv` 0.5 or newer (it fetches Python 3.12), Node 22 or newer. Go 1.24 or newer only for the lab agent.

From the project's directory:

```sh
uv sync
cd frontend && npm ci && npm run build && cd ..
uv run ptp init                 # writes .env with a random secret key
uv run ptp migrate              # creates data/ptp.db and loads simulations, rules, ATT&CK and Atomic Red Team data
uv run ptp create-admin admin   # asks for a password of at least 12 characters
uv run ptp seed-demo            # optional: enables the shipped rules and runs a synthetic campaign
uv run ptp serve
```

Open http://127.0.0.1:8101 and sign in. `make setup` does the first four steps. For scripts, `ptp create-admin NAME --generate` prints a random password once, and a password can be piped to standard input.

Without `seed-demo` every shipped rule is disabled. Enable those you use on the Rules page.

## With Docker and PostgreSQL

```sh
cp .env.example .env
```

Set both values in `.env`; each can be the output of `openssl rand -hex 32`:

```
PTP_SECRET_KEY=...
PTP_POSTGRES_PASSWORD=...
```

```sh
docker compose up -d --build
docker compose exec app ptp create-admin admin
docker compose exec app ptp seed-demo          # optional
```

The application is at http://127.0.0.1:8101, PostgreSQL at 127.0.0.1:5441. Both are bound to this machine. `docker compose down` stops them; `docker compose down -v` also deletes the data.

## Behind a reverse proxy
Set `PTP_ENV=production` and add the public name to `PTP_ALLOWED_HOSTS`. The proxy must terminate TLS and pass the `Host` header on. In production the session cookie is `Secure`, so signing in works over https only (browsers make an exception for this machine itself).

## The lab agent
1. The server needs a secret of its own: run `uv run ptp init`, or set `PTP_SECRET_KEY`. With the development secret it refuses agents.
2. Build it: `make agent`, or for a Windows host `cd integrations/agent && GOOS=windows go build -o ptp-agent.exe .`
3. In the interface, under Lab and agents: register the host, then the agent. The page shows the token once and a ready `agent.json`.
4. On the lab host put `ptp-agent`, `agent.json`, a file `token`, and a directory `tests` with the definitions you approve (from `integrations/agent/tests`) into one directory that only the agent's user can write to.
5. Run `ptp-agent -digests tests` and store the entries you approve in `allowlist.json`.
6. Try it: `ptp-agent -config agent.json -once`. Without `-once` it keeps polling.

It performs dry runs until `"execute": true` is set in `agent.json`. It refuses to execute as root unless `allow_root` is set as well.

## Update and removal
Update: stop the server, back up the database, replace the code, then `uv sync`, build the interface, `uv run ptp migrate`. The server refuses to start on an outdated schema. Update the server **before** the lab agents: agents of version 1.0 keep working with a new server, but an old server refuses agents of version 1.1. Removal: delete the directory; nothing is stored elsewhere.
