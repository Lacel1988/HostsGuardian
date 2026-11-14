# G4 — post-execution revalidation

Scope: existing local managed `edit` and `diff-check` only, on the existing
`codex/orchestrator-g3` worktree at HEAD
`37715caae63e6622cf3bc56432a67802af3ec8b2`. The uncommitted G3 implementation is
retained and extended in place. No branch/worktree, project commit, push, product
code, deployment, cleanup, G5/G6 implementation or external dependency is added.

## What is verified

After the original double G1/G2 gate and before dispatch, a frozen operation plan
binds the very same immutable Operation object and payload hash, reviewed profile
and authorization (including exact components), root/origin/branch/HEAD baseline,
source hashes/status, index identity and linked Git directory/common directory.
Source identity is checked against the authorization again at capture. Expected
edit target SHA-256 values are derived using the existing prepare_edits/scoped_path
functions, including replacements, UTF-8 encoding and newly created files.

A worker SUCCESS is provisional. Before returning it, G4 reads each approved
target through the same canonical path/link/hardlink protection and verifies its
actual expected bytes. It takes another existing source snapshot, requires stable
workspace/origin/branch/HEAD, and compares every tracked/nonignored file outside
the approved target set with the original snapshot. Additions, deletions and
changes are rejected. Preexisting dirty, staged and untracked work is preserved
as baseline, not silently adopted as new changes. Git index/pointer identity must
remain unchanged. NUL-delimited Git status records (including rename/copy paths)
outside the approved target set must remain unchanged too.

For diff-check, the entire original source snapshot/status must remain identical.
The existing run_process function separately observes the actual argv, canonical
cwd, Result object identity, outcome, exit code and stdout/stderr hashes after
the subprocess returns. G4 requires exactly one matching observation from that
attempt. Worker text, a fabricated Result, another workspace/process or a mutated
result cannot substitute for that trusted runner observation. No second diff
execution, new worker or bypassing executor is introduced. G4 adds only bounded
read-only Git probes using the existing subprocess/snapshot pattern.

Postcondition verification must return typed, nonempty operation-bound evidence,
with G4 policy/boundary, source identity and policy version. G4_REVALIDATION is
recorded through the existing evidence/ledger callback before success is returned.
The CLI summary includes a separate revalidation decision; the existing G1/G2
dispatch decision is not relabeled as postcondition evidence. Final human/product
acceptance remains NOT_EVALUATED (G6), not inferred from source revalidation.

The same G3 ContextVar budget/deadline/cancellation covers capture, every probe,
hashing, verification and evidence publication. No deadline reset or attempt is
added by G4. Unavailable/malformed evidence, identity/post-state mismatch,
unapproved observed change, missing/tampered process observation, read/probe
failure, deadline expiration or cancellation causes terminal BLOCK. G4 never
retries, repairs or rolls back. Existing G3's narrowly classified pre-spawn retry
is retained; it precedes any possible successful execution/revalidation.

## Boundaries and remaining limitations

- Point-in-time checks reduce unnoticed drift; they are not locks or an OS
  sandbox. Changes may occur between the individual reads, and **after the last
  revalidation read or evidence observation, before final success publication**.
  ABA changes that restore observed bytes/status are not a complete write history.
- Tracked/nonignored source content, explicitly approved targets, observed Git
  status/index and pointer identity form the checked scope. Ignored unrelated
  input, executable identity, Git configuration, ACLs and all filesystem metadata
  remain outside the original source identity. No wider coverage is claimed.
- The Git executable/environment and deterministic in-process code remain trusted.
  Process observations are not signatures or protection against arbitrary Python
  mutation/direct internal calls; existing G1/G2 trusted-process/replay limits stay.
- Synchronous filesystem calls, process creation/termination and fsync cannot be
  interrupted at a hard real-time deadline. On regaining control, G3 rejects an
  overrun/late success. No transactional edits, rollback or crash resumption is
  added. A blocked edit may already have changed source; G4 leaves it for review.
- Evidence storage/publication is not transactional. A final nonzero CLI result
  or missing/failed evidence invalidates completion; isolated/provisional PASS
  text in an incomplete ledger/console is not final task acceptance.

## Tests and preservation

```powershell
python -B development/orchestrator/run-tests.py
python -B development/orchestrator/acceptance_g3.py
python -B development/orchestrator/acceptance_g4.py
git --no-optional-locks diff --check
```

G4 unit/negative tests use the real validator/managed worker in temporary linked
repositories. The independent G4 CLI driver has its own fixture construction and
does not import the unit fixture classes. Failure injection changes only temporary
source or mocks transport/evidence/failure timing, never removes the real guards
or revalidation to obtain a G4 PASS. No product/service/network operation runs.

Existing G1/G2/G3 FakeDispatcher unit fixtures explicitly mock the new G4 boundary
because their executor already returns synthetic results (including forged PASS
text). Their original guard/budget assertions remain active. They are **not** G4
evidence. Real G3 acceptance and all G4 tests exercise actual postconditions.
The inherited real-symlink privilege SKIP remains a SKIP, not a fresh security PASS.

G4-specific changes: `orchestrator/governance.py`, `orchestrator/workers.py`,
`orchestrator/managed.py`, `tests/test_governance.py`, `README.md`, plus the new
`tests/test_g4.py`, `acceptance_g4.py` and this document. The G3 budget, executor
checkpoints, Operation/Result, StateMachine/recipe and all G3 tests/acceptance are
retained.

## Final verification — 2026-11-03

- Full G1–G4 standard suite: **125 run, 124 passed, 1 inherited symlink SKIP**,
  zero failures/errors, **189.452 seconds**. All **24 new G4 tests passed**.
- Separate G4 CLI acceptance: **12/12 passed**, **30.547 seconds**, zero skips.
- Existing, byte-unchanged G3 acceptance: **7/7 passed**, **16.345 seconds**.
- `git --no-optional-locks diff --check`: PASS.
- Pre-G4 G3 content comparison: ten files byte-identical (including G3 budget,
  model/recipe/executor/checkpoints, G3 tests/acceptance and validation record),
  five incrementally extended files listed above. Original G3 assertions retained.
- **G4 scoped automated acceptance: PASS**, only for documented trusted-process
  managed edit/diff-check postconditions. No full concurrency/OS isolation or
  product/G6 human acceptance is implied. The historical SKIP remains a SKIP.
- HEAD/branch remain the original G3 base and `codex/orchestrator-g3`. G3 and G4
  changes are uncommitted/unstaged. Commit and push remain NOT AUTHORIZED.


## G4/R3 maintenance implementation, 2026-11-12

The managed CLI now stores preimage.json in the existing external run evidence
directory before dispatch. It contains the exact task, profile and operation,
the source snapshot, index bytes/hash, and original target bytes (including
preexisting untracked files). A second state read verifies the durable preimage.
No source write begins when this fails. Original ledger contents remain untouched
by recovery; postimage.json records observed state and the original ledger digest.

A worktree-specific hostsguardian-quarantine.json pointer in its Git directory
is published before dispatch. It binds the task, root, run path and preimage hash.
A crash leaves this pointer present. New managed CLI dispatch on that worktree
is denied even with a fresh authorization. Independent worktrees have independent
quarantine pointers. The existing common-repository kernel lock still serializes
concurrent managed and recovery writes; archives and stale lock files are not
active-process evidence.

| Observation | Result and next action |
|---|---|
| Failure before any change | Verified identical source/index allows marker removal; failure evidence remains |
| Partial write, G4 failure, or G5 failure/unavailable review | Changed source stays quarantined; inspect and obtain exact recovery approval |
| G3 cancellation/deadline | Marker already exists; evidence-only cleanup has a separate maximum 10-second cooperative budget and cannot dispatch |
| Process interruption before postimage | Marker and preimage allow inspection; restoration accepts only known before/expected target bytes |
| Foreign target or non-target changes, index/HEAD drift | Recovery blocks without resetting those changes; preserve and review the discrepancy |
| Corrupt or missing preimage/ledger binding | Recovery blocks; retain the evidence and repair provenance separately |
| Successful technical completion | Marker removal after evidence observation; G6 remains separate |
| Recovery interruption | Marker retained, authorization consumed; inspect partial state and issue a separate fresh decision |

The recovery module extends the existing run evidence, source snapshots, G3
budget and G1-G2 lock. It is not another scheduler or ledger. Quarantine applies
at the managed CLI boundary. Direct Python internals and external writers remain
outside the trusted-parent boundary, as in the existing governance model.

### Operator recovery procedure

Use the existing entry point with --recovery-inspect followed by the canonical
worktree root. The output includes the reason, observed-change flag and an
authorization_template. Inspection never restores files.

Review the exact task, root, original preimage hash, observed-state hash and ledger
hash. Set a nonempty id and operator_ref and an explicit bounded timeout_seconds.
The approval schema is hg-recovery-authorization-v1. Retain SHA-256 of its
canonical JSON bytes independently, using ledger.canonical encoding as UTF-8.
Then invoke managed with --recover pointing to the reviewed JSON and
--authorization-sha256 containing that canonical digest. This is a trusted
operator assertion model; a hash alone does not authenticate the human.

Recovery takes the existing lock, repeats all bindings and current-state checks,
checks every target using scoped_path, and requires unchanged index and non-target
files. Each target must equal its saved preimage or expected edit output.
Unrecognized partial/torn bytes require manual review rather than guessed restore.
Restoration writes existing preimages with file fsync and atomic per-file replace;
a file newly created by the failed operation is removed only with matching bytes
and explicit recovery authorization. Original untracked target contents survive.
The saved index is verified and preserved, never reset automatically.

A recovery-ID-specific receipt in the original run directory consumes the approval
before writes. Interrupted recovery can proceed only with a new separately approved
ID and fresh observed-state hash. Exact restored source/index is checked before
the marker is removed. Repeating a completed restore cannot change files.
The old G5 verdict and original ledger remain unchanged; no G5/G6 acceptance is issued.

The implementation provides process-interruption recovery under trusted filesystem
and parent assumptions. It does not certify power-loss durability of directory
metadata, eliminate external-writer TOCTOU races, or provision protected Windows
ACLs. Protected runtime activation and actual user-worktree recovery need separate
operator authorization. Historical validation results above retain their original scope.


### Verification scope refinements, 2026-11-13

Explicit target hashes supplement the Git snapshot, including ignored target files.
An ignored target change therefore cannot be mistaken for an unchanged workspace.
Recovery validates the original ledger chain and task/root/operation binding even
when interruption prevented postimage publication. Successful completion rechecks
the expected targets and non-target/index state before releasing quarantine.

The offline regression found that the common-repository lock was created before
rejecting an invalid evidence destination. The CLI now validates that destination
before lock acquisition, then repeats destination and quarantine checks under the
lock before creating the run. The lock regression supplies a complete valid request
so it specifically tests ACTIVE_EXECUTION rather than missing-input rejection.
The original invalid-destination zero-write assertions remain unchanged.

The 27 recovery cases include boundary simulations for process interruption and
Reviewer failure/inconclusive state; these are not a live Reviewer or an actual
power-loss experiment. Tests also exercise the real edit executor's second-file
write failure and the actual managed CLI's missing-G5 quarantine behavior.


### Final offline verification, 2026-11-13

- Final full offline suite: 311 run, 308 PASS, 0 FAIL, 0 ERROR, 3 SKIP;
  wall time 506.359 seconds. All 27 recovery tests passed. Python source hashes
  were unchanged during the run and verified again when closing the manifest.
- Targeted preflight/locking regression: 14/14 PASS, 35.234 seconds.
- Earlier affected G3/G4/G5/NO-GO regression: 91/91 PASS, 147.265 seconds.
- The initial full run had six evidence-write assertion failures; the corrected
  preflight ordering resolves them. Its log is retained. The first targeted
  rerun exposed an incomplete lock-test request; adding the required artifacts
  argument retains the ACTIVE_EXECUTION and no-dispatch assertions.
- SKIPs: one inherited Windows unprivileged symlink limitation (junction test
  passes), plus two explicitly retired historical logical-pilot tests.
- Evidence: g4-r3-20261112/full-offline-final.json and .txt in the existing
  external maintenance evidence directory; manifest.json records exact changed
  file hashes and verified preimage ZIPs. No actual user-worktree restore ran.
- G4/R3: scoped offline technical PASS under the documented trusted-parent
  boundary. G1/G2, G3 and GOV-REC-01 affected regressions pass. G5/G6 offline
  boundaries pass; live independent review and human acceptance remain pending.
- Managed GO remains BLOCKED. Protected runtime's 22 stale source pins and OS
  enforcement still require separately authorized environment recovery. No new
  mandatory policy, commit, live Reviewer or G6 acceptance is introduced.
