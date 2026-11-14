# Development Orchestrator maintenance status

Operator authorization dated 2026-11-10 designates this existing linked worktree
as the maintenance workspace. Consolidation starts from bbc98b66bd0698c65a06ff99875073c9cc138ea4.
The checkout HEAD remains 769556d2e9a183da272e4f3a114eafe37165498b.
The working files are uncommitted maintenance changes. Managed deployment remains NO-GO.

The current execution entry point is python -B -m orchestrator.managed.
G1-G2-GOVERNANCE.md describes its source and operation binding.
G3 requires an explicit budget. INDEPENDENT-REVIEWER.md defines mandatory live
review and the separate G6 decision. Historical logical pilot acceptance has
no authority over this workflow. logical_pilot.py is retained historical source.

## Controlled source migration

1. Preserve the old source, index, untracked inputs and original evidence.
2. Obtain the Operator's exact destination and source selection.
3. Compare the destination file hashes, branch, HEAD and dirty state with that selection.
4. Prepare a new profile and inspect its source and exact operation identity.
5. Obtain fresh authorization for the new identities and a finite G3 budget.
6. Review protected code pins, executable pins, ACLs and runtime configuration.
   Applying protected configuration requires separate Operator approval.
7. Run authorized offline negative checks, then separately authorized live acceptance.
   Preserve separate G6 human acceptance and externally retained evidence anchors.

A missing original root prevents review-only continuation. Its evidence remains
historical. A new authorized task must bind the destination explicitly.
An existing path alone never proves source identity. The 22 old protected pins
remain unresolved until protected configuration is separately approved.
GOV-REC-01 implementation and acceptance remain incomplete.

## Historical documentation

The following material records the original same-commit recipe. It is retained
for provenance and is not an alternative authorized managed dispatch path.

# Development Orchestrator â€” Milestone 1

A standard-library Python 3.10+ CLI for a deterministic, read-only, two-worker
same-commit verification recipe. This is development tooling, not a HostsGuardian
product component. `development/orchestrator` keeps it associated with the first
project while separating reusable code from `hostsguardian.example.json`. It has no .NET,
GTK, production Engine, service-control or deployment dependency.

## Run

From this directory, copy `hostsguardian.example.json` to the ignored
`hostsguardian.local.json` and supply your own repository paths, SSH alias and
expected commit/branch. Example paths are not a ready-to-run machine configuration:

```powershell
python -m compileall -q orchestrator tests
python -m unittest discover -s tests -v
python -m orchestrator --config hostsguardian.local.json --artifacts C:/Temp/hostsguardian-orchestrator-evidence
```

The configuration explicitly selects the clean authoritative Windows checkout,
not the development worktree or the terminal's starting directory. The Linux
checkout is restricted to the configured development root. Git calls use
`--no-optional-locks`. Repository roots, exact origin URLs, expected branch and
full base SHA are validated before proceeding. An empty configured branch means
an explicitly expected detached HEAD (the observed Linux development checkout),
not any branch. Both repositories are checked
again after collection. An invariant mismatch stops dependent operations and
ends FAILED. No checkout, fetch, commit, index write or product command is part
of ORCH-TEST-001.

## Architecture

- `model.py`: generic task, operation, typed execution result, worker states and
  explicit validated state machine. Public task state is read-only; transitions
  and invalid attempts enter the ledger.
- `ledger.py`: append-only UTF-8 JSONL with flush/fsync per event; includes UTC
  timestamps, sequence, task/worker IDs, operations, results and task snapshots.
- `workers.py`: configured local Windows and SSH Linux workers, capability router,
  bounded subprocess execution, cancellation and approval policy.
- `recipe.py`: repository guard and same-commit recipe; final summary and SHA-256
  integrity manifest. No project names/paths or expected SHAs are embedded in core.
- `snapshot.py`: fixed six-command read-only Git probe; one SSH connection per
  repository snapshot, with no remote installation. Python 3 is required on Linux.
- `__main__.py`: CLI, Ctrl+C signal, live events and elapsed time, evidence directory
  creation and persisted operator transcript.
- `hostsguardian.example.json`: project-specific roots, origin, branch, SHA, worker alias
  and advertised capability requirements. Contains no authentication material.

Routing requires exactly one configured worker for each capability. Workers
expose OFFLINE, IDLE, BUSY, WAITING_FOR_HUMAN and ERROR. There is no discovery or
daemon. A future project supplies another JSON file with its own two repositories,
worker capabilities and expected commit, and uses the same recipe. This milestone
does not define an arbitrary workflow language.

## Lifecycle and observation

Normal history: PLANNING â†’ QUEUED â†’ WAITING_FOR_WORKER â†’ RUNNING (Windows) â†’
WAITING_FOR_WORKER â†’ RUNNING (Linux) â†’ VERIFYING â†’ COMPLETE. FAILED and CANCELLED
are terminal. TESTING is available for future test steps. WAITING_FOR_HUMAN blocks
approval-required operations; a later reviewed implementation may requeue it.
There is no automatic approval/resume executor in this milestone.

Output shows task identity, state, worker, operation, actual elapsed time,
stdout/stderr/exit result, reason and final artifact path. Heartbeats report waiting
elapsed time, never a percentage. Worker/result events are durable. Test counts in
ORCH-TEST-001 are verification counts, not product regression execution.

Each run gets a unique external directory: `config.json`, `events.jsonl`,
`operator.log`, `summary.json`, `SHA256SUMS.json`. No private keys or credentials
are read or copied into these artifacts. Git origin and SSH errors can contain
internal machine details, so evidence stays outside Git; review it before sharing.

```powershell
python -m orchestrator --show-ledger <run-directory>/events.jsonl
```

History can be inspected in a new process. It never replays a command. A crash
leaves the last durable state (possibly RUNNING); this is unfinished evidence,
not COMPLETE. Torn/corrupt JSONL fails visibly; it is not silently repaired.

## SSH execution boundary

The worker uses the existing `hostsguardian-linux-worker` alias, batch mode,
strict host-key checking, a bounded connect timeout and transport keepalives.
No key, password or host-key material is embedded. No host-key acceptance/change
is automatic. Arguments and cwd are quoted for the Linux shell.

Before a repository command is sent, a harmless readiness probe may retry within
the configured small bound (default two attempts; HostsGuardian three attempts)
for recognized connection timeout/refusal/no-route failures. Host-key/authentication
failures do not retry. Connection timeout is configurable within 1â€“30 seconds
(HostsGuardian: 10 seconds); attempts are restricted to 1â€“3. Each attempt has
recorded evidence. Exhaustion is FAILED
before repository dispatch; the Linux worker becomes OFFLINE.

The actual command is framed with per-call random START/END markers. Connection
loss, missing framing, timeout or cancellation after command dispatch is
UNCERTAIN, even when START was not received: it might have run. This command is
never retried automatically. A completed remote nonzero exit is FAILED; a completed
zero exit is SUCCESS. Exit 255 remains conservative UNCERTAIN. A later explicit
new read-only task is independent of any failed task; history is retained.

## Safety, human gates and cancellation

This MVP permits only the exact read-only Git operations used by its guard.
The snapshot operation expands only to those six fixed reads; configuration
cannot supply code or commands to that expansion.
Unknown commands and all other operation categories require a human gate,
including privileged actions, installation, services, deployment, production
policy/state, systemd/polkit, networking/DNS/firewall/router/DHCP and destructive
Git/force push. Labelling an arbitrary command "repository-read" cannot bypass
the allowlist. No privileged action is implemented.

Ctrl+C requests cancellation. Local subprocesses are terminated with bounded
pipe collection; descendant lifetime is not universally proven. SSH cancellation
terminates the local client; remote process termination is not proven and the
execution result stays UNCERTAIN. The task can be CANCELLED while containing
an UNCERTAIN remote result; the result must be inspected rather than assuming
that nothing ran. This is not exactly-once distributed execution.

## Boundaries and next milestone

Single process / single writer; no concurrent tasks, database server, dashboard,
RBAC, dynamic discovery, daemon, cloud service or general remote shell recipe.
Clean/unchanged checks are point-in-time evidence, not locks against external
writers. Only this same-commit recipe executes automatically. Large-output
streaming/backpressure, cross-process ledger locking, approval identity/signing,
crash resumption and a source-modifying recipe are deferred.

Reasoning remains on Lenovo in the current coding session. Linux is a deterministic
SSH execution worker, not a model host, and requires no Linux Codex installation.
There is no remote agent daemon or model-driven shell planning on Linux.

Milestone 2 should add one narrowly reviewed development-ticket recipe for
HG-001 (WPF Log newest-first): explicit disposable worktree, bounded allowed
edit/build/test steps, diff/result evidence and a human review gate before merge.
Do not apply that feature, merge, push or deploy as part of Milestone 1.


## G1-G2 / GOV-REC-01 technical maintenance, 2026-11-12

The managed CLI now validates that a candidate is an existing, uniquely registered
linked worktree with the exact reviewed branch and HEAD. Its --inspect result
includes registered worktree paths, the common Git directory and fresh profile,
source and operation identities. authorization_transferred=false is explicit.
This prepares a new binding without changing protected policy or granting authority.
After Operator review, supply a newly issued authorization for these exact identities.
A path replacement in an old authorization fails the existing identity checks.

After successful authorization preflight, managed execution takes a nonblocking
kernel lock in the common Git directory, retained until the entire managed CLI
operation finishes, including G5. A second managed CLI execution in this repository
returns ACTIVE_EXECUTION before dispatch. The file hostsguardian-managed.lock is
retained, contains no approval or ledger, and its existence does not mean a process
is running. Kernel lock ownership determines contention and is released on process
exit. A failed acquisition grants no authority.

This conservatively serializes all managed CLI operations sharing the repository,
even across different linked worktrees. Registered inactive worktrees and historical
archives are permitted. Duplicate registration is rejected. This is not a general
OS process inventory, durable failed-run quarantine or protection against direct
shell writers and direct Python worker callers. Trusted Git metadata remains part
of the boundary. Protected-role permission to the common-directory lock is
NOT_VERIFIED; failure to open it blocks dispatch and requires separately approved
ACL/runtime work. No protected configuration was migrated.

Targeted offline validation: 9 tests passed in 18.024 seconds. Cases cover an
existing workspace, missing root, incorrect HEAD, duplicate registration,
stale profile authorization, actual linked-worktree path migration with old
authorization, contention from a separate Python process, normal CLI contention,
and existing CLI/retired-entry regressions. Duplicate registration uses a mocked
Git listing. Source fixtures are temporary. No live Reviewer or G6 decision ran.
GOV-REC-01 has scoped workspace/exclusion implementation; full recovery acceptance
remains NOT_EVALUATED and managed GO remains blocked.
