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
    W1 --> M[Wazuh manager and rules]
    M --> I[Wazuh indexer]
    I -->|lookup| P
```

## Independent approval required

Historical runs below predate the separation check. The runner no longer issues
its own permit. A separate human administrator must independently review the
isolated lab and issue a short-lived authorization covering the intended scope.
Supply its ID as APPROVAL_ID. Without it the runner stops before queuing work.
Do not share either account or automate the approver.

## Run it

Needs Docker, KVM (`/dev/kvm`), about 3.2 GB of memory or swap and 10 GB of disk space. The first start downloads about 3 GB.

```sh
uv run python lab/run.py up --indexer
uv run python lab/run.py run --approval "$APPROVAL_ID"
uv run python lab/run.py down
```

Without `--indexer` the lab needs 2 GB, and `run` uploads the files of the manager instead of using the Wazuh lookup.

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
change events. The rule for `id` was written for this lab (`lab/manager/local_rules.xml`); all other rules are Wazuh's own.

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

## What it does not show

Windows, Sysmon, large volumes, other SIEMs, attackers. Sysmon is supported as a parser only. Atomic Red Team tests can be imported as descriptions, not run.
