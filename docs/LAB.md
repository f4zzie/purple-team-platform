# Sensor lab

Checks the platform with real parts instead of generated events. `lab/run.py` starts them on one Linux computer:

```mermaid
flowchart LR
    P[Platform] -->|signed job| A[Lab agent]
    subgraph VM[Virtual machine with its own kernel]
      A --> X[Test program]
      X --> D[auditd, AppArmor]
      D --> W1[Wazuh agent]
    end
    W1 --> M[Wazuh manager: decoding]
    M --> I[Wazuh indexer: events, rules, findings]
    I -->|lookup| P
```

## Independent approval required

Historical runs below predate the separation check. The runner no longer issues
its own permit. A separate human administrator must independently review the
isolated lab and issue a short-lived authorization covering the intended scope.
Supply its ID as APPROVAL_ID. Without it the runner stops before queuing work.
Do not share either account or automate the approver.

## Run it

Needs Docker 26 or later with Compose 2.23 or later, about 5 GB of memory or swap and 12 GB of disk space. The first start
downloads about 4 GB. KVM (`/dev/kvm`) is used when it is there; without it the virtual machine is emulated, which works but
makes `up` take about six times as long.

```sh
uv run python lab/run.py up
uv run python lab/run.py run --approval "$APPROVAL_ID"
uv run python lab/run.py down
```

## Wazuh 5

The lab runs Wazuh 5.0. Its manager only decodes; the indexer keeps every event (`wazuh-events-v5-*`), and its detectors
match them against Sigma rules and write a finding for each match (`wazuh-findings-v5-*`). The platform reads both, and
still reads `wazuh-alerts-*` and `wazuh-archives-*` of a Wazuh 4.x. What `up` does for 5.0:

- Certificates and the indexer's configuration go into the volume `ptp-lab-wazuh-files`, owned by root: Wazuh 5 refuses
  files that belong to anyone else.
- The indexer runs as a single node, so it needs no bootstrap checks and no raised limits on the host.
- The lab's one rule of its own (`lab/manager/rule.json`) is created in its own integration, promoted from draft to test
  to custom and given a detector that runs every minute. Everything else is Wazuh's standard content, which ships with
  the indexer, so the lab still needs no way out.
- The agent in the virtual machine stays at 4.14.12 and talks to the manager over the 4.x channel on port 1514, which
  Wazuh 5 keeps for 4.14 agents. Enrolment needs no password: only the lab's network reaches the manager.

## What it does to your computer

- Nothing outside its containers, volumes and `lab/state/`. The audit rules and the AppArmor profile are those of the virtual machine.
- The lab's network has no way out. Only the platform listens, on 127.0.0.1:8111.
- The tests print user, kernel, processes and disks, or do nothing (`false`). Secrets are random for every lab and deleted by `down`.

## The five tests

| Test | Really happens | Execution | Conclusion |
|---|---|---|---|
| `lab-detected` | `id` runs; the manager has a rule for it | `EXECUTED` | `DETECTED` |
| `lab-no-rule` | `uname` runs; no rule names the technique | `EXECUTED` | `NOT_DETECTED` |
| `lab-blind` | `ps` runs; the audit rules leave it out | `EXECUTED` | `INSUFFICIENT_EVIDENCE` |
| `lab-prevented` | AppArmor refuses to start `lsblk` | `PREVENTED` | `PREVENTED` |
| `lab-failed` | `false` ends with an error; all traces are there | `EXECUTION_FAILED` | `NOT_DETECTED` |

`run` compares the platform's answers with this table and fails on a difference. It prints and saves whatever the platform says; it does not
change events. The rule for `id` was written for this lab (`lab/manager/rule.json`); all other rules are Wazuh's own.
Under Wazuh 5 a finding can take up to two minutes after the event: the detector runs every minute, and `--settle` waits
20 seconds by default, so give it `--settle 120`.

## What the first runs found

The parsers had been tested with records written after the documentation. Real records differed, and the first run got only one of the five
right: `lab-blind`. It never claimed a detection or a miss that was not there, but it saw too little. Corrected, with genuine records as tests (`tests/fixtures/wazuh`):

- Different events were merged, because Wazuh's `id` is not unique: 211 records became 73 events.
- The time was that of Wazuh's analysis, about two seconds late, instead of that of the kernel.
- What AppArmor had refused was lost, so a real prevention was not recognised.
- auditd's "enriched" format was cut in the middle of a record.
- Archive records of rules below the alert level counted as alerts.

One run took place while Wazuh was down. The platform reported insufficient evidence, not missed detections. After Wazuh was back, a new
lookup corrected the eight affected results.

The table above was changed once: it first expected the conclusion `EXECUTION_FAILED` for `lab-failed`. By the rules in
[ARCHITECTURE.md](ARCHITECTURE.md), which are older than the lab, a failed program that left all its traces is judged like any other.

## What was checked with Wazuh 5

On 25 December 2026, without KVM and without access to the download of the virtual machine's image: `up`'s own code
started the 5.0 manager and indexer, set up the rule and its detector, and saw an agent connect. A 4.14.12 agent in a
container stood in for the virtual machine and read audit lines of the five tests from a file. The indexer held one event
per program start and one for AppArmor's refusal, and one finding, for `id` (T1033); the platform's lookup and parser
read them as the five tests need (`tests/fixtures/wazuh5`). Not checked there: the virtual machine itself and a whole
`run`. Run the lab once on a computer that can download the image before you rely on it.

## What it does not show

Windows, Sysmon, large volumes, other SIEMs, attackers. Sysmon is supported as a parser only. Atomic Red Team tests can be imported as descriptions, not run.
