# Security

The platform is for authorised defensive testing in an isolated lab.

## Execution on lab hosts
What must be true before a test really runs:

| Checked by the server | Checked again, independently, by the agent |
|---|---|
| Role analyst or admin | Job signed with the server key pinned in `agent.json` |
| Host registered, active, confirmed as lab | Addressed to this agent, not expired, not seen before |
| Agent's token belongs to that host | Own host name (and address, if set) inside the local scope |
| Authorisation signed, valid now, not revoked, covers host and technique; checked when the job is queued and when it is sent | Authorisation covers this host and the technique of the **local** definition, valid now |
| Test known, with its digest | Definition present locally, its digest equals the job's and is on the local allow-list |
| | `execute` is `true`, and the user is not root unless `allow_root` |

- No message carries a command. The agent decodes strictly: a job with an extra field is refused as malformed.
- The agent starts programs directly, never through a shell, with a small environment, a time limit, an output limit and cleanup, and stops the whole process group at the limit.
- Definitions shipped for the agent only read or print information (`id`, `uname`, `ps`, `ip addr`, `echo`, `whoami`, `systeminfo`, `ipconfig`).
- Atomic Red Team is imported as descriptions. Its commands are hashed and dropped.
- If the server is taken over, an attacker can trigger only what the owner of each host has allowed there.

## Application
- **Passwords**: Argon2id, 12 characters or more, no default account. Failed sign-ins are limited per name and address, per address, and per name.
- **Sessions**: random, stored as a hash, `HttpOnly`, `SameSite=Strict`, `Secure` and `__Host-` outside `dev`; idle and absolute expiry; renewed at sign-in; ended by a change of role, state or password.
- **CSRF**: a token in a header for every change.
- **Roles**: every route names its minimum role. A test lists all routes and calls each without a session and with every role.
- **Tokens** of agents and shippers are stored as hashes, shown once, and open only their own routes.
- **Input**: size limits before parsing, safe YAML without aliases that explode, XML without entities, bounded nesting, RE2 for regular expressions, bound SQL parameters.
- **Output**: strict content security policy without inline code, templates that escape, CSV cells that cannot become formulas.
- **Outbound requests**: only https to the pinned Atomic Red Team source and the configured Wazuh hosts; names that resolve to private addresses are refused except for the configured Wazuh hosts; redirects are checked again and lose credentials; certificates are always verified.
- **Audit log**: sign-ins and changes; database triggers refuse changes to it. An owner of the database can still remove the triggers.
- **Logs** hold no request bodies, passwords or tokens.

Uploaded telemetry can contain personal data and secrets from command lines. It is stored unchanged. Every signed-in user can read it.

## Checks
`make audit` runs bandit, pip-audit and npm audit; the latest results are in [TEST_REPORT.md](TEST_REPORT.md).

## Reporting a problem
Do not open a public issue with details of a vulnerability. Contact the maintainers of your copy privately.
