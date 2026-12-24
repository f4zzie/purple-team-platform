# Security

The platform is for authorised defensive testing in an isolated lab.

## Execution on lab hosts
What must be true before a test really runs:

| Checked by the server | Checked again, independently, by the agent |
|---|---|
| Role analyst or admin | Job signed with the server key pinned in `agent.json` |
| Host registered, active, confirmed as lab | Addressed to this agent, not expired, not seen before |
| Agent's token belongs to that host | Own host name (and address, if set) inside the local scope |
| Authorisation signed, valid now, not revoked, covers host and technique; checked when the job is queued, when it is sent, and when the agent acknowledges it | Authorisation covers this host and the technique of the **local** definition, valid now |
| Test known, with its digest | Definition present locally, its digest equals the job's and is on the local allow-list |
| | `execute` is `true`, and the user is not root unless `allow_root` |

- The key that signs jobs is derived from the server's secret. While the server runs without a secret of its own (possible with `PTP_ENV=dev`), that key is public. The server then refuses to register agents, to queue jobs for them and to hand jobs out, and an agent refuses a configuration with that key.
- A job is executed at most once: the agent writes each step to its disk first and asks the server for permission right before the start.
- No message carries a command. The agent decodes strictly: a job with an extra field is refused as malformed.
- The agent starts programs directly, never through a shell, with a small environment, a time limit, an output limit and cleanup, and stops the whole process group at the limit.
- Definitions shipped for the agent only read or print information (`id`, `uname`, `ps`, `ip addr`, `echo`, `whoami`, `systeminfo`, `ipconfig`).
- Atomic Red Team is imported as descriptions. Its commands are hashed and dropped.
- If the server is taken over, an attacker can trigger only what the owner of each host has allowed there.

## Application
- **Passwords**: Argon2id, 12 characters or more, no default account. Attempts are limited, see [Login limits](#login-limits).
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
`make audit` runs bandit, pip-audit, npm audit, govulncheck and gitleaks; the latest results are in [TEST_REPORT.md](TEST_REPORT.md).

## Reporting a problem
Do not open a public issue with details of a vulnerability. Use "Report a vulnerability" on the Security tab of the GitHub repository; only the maintainers see it.

## Login limits

Every attempt is counted in one atomic database statement **before** the password is checked, so parallel requests
cannot pass a limit together. A refused attempt is not checked, gets status 429 with `Retry-After`, and does not
prolong the wait. Known and unknown names get the same answers.

| Counted per | Free attempts | Longest wait |
|---|---|---|
| Name and address | 5 | 15 minutes |
| Address, all names | 20 | 5 minutes |
| Name, all addresses | 50 | 1 minute |
| Browser that signed in before | 5 | 15 minutes |

The first wait is 30 seconds and doubles with each further failure. A signed cookie marks a browser after a successful
login. It only selects its own counter, so strangers cannot lock out somebody who uses a known browser. It ends after
90 days or with a new password.

What remains: during a distributed attack on one name, its owner may have to wait up to a minute in a *new* browser.
Users who share the address of an attacker wait as well, if their browser is new. `ptp unlock NAME` on the host ends the
waits of a name. IPv6 addresses count per /64 network.
