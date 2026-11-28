# HostsGuardian protected runtime source

The Windows runtime migration package uses these source files and the modules under
`orchestrator/`. Packaging replaces `@HG_WINDOWS_MACHINE_SID@` with the reviewed
local machine SID prefix and `@HG_PRIMARY_PARENT@` with the reviewed parent of the
primary checkout. These bindings and the approval records belong to the local
deployment package. Unbound templates do not authorize a Windows runtime launch.

Keep the package manifest, Git dependencies, machine-local policy, fixture evidence
and authentication material out of Git. Verify the local package against the
published source before reviewing its exact SHA-256 and authorizing installation.

## Protected edit candidate

The installed v1 policy permits the exact legacy Git diff check. The offline
v2 candidate adds a separately pinned policy with `allow_development: true`,
`development_components` (component to allowed path prefixes), and
`development_requirements` (requirement to applicable components). A request
for `owned-edits` still goes through the linked-worktree, source, payload, and
component checks. All approval inputs and the edit manifest must be directly in
the protected approvals directory and stay locked through execution. Git control
files and ignored outputs are excluded.

For a protected edit, the Reviewer packet contains the exact UTF-8
`owned-edits.json` bytes and a `before-files.json` map of the targets to
their original UTF-8 text or null for a new file. The packet binds the
pre-edit source identity, and G4 binds the observed postimage.

## Development tasks and session handoff

On the v2 candidate, use the installed protected launcher with
`--managed-task <absolute approved plan path>`. A
`hg-development-task-v1` plan has `id`, `goal`, `root`, `policy_identity`
(canonical governance digest of the installed policy), `initial_source_identity`,
`expires_utc` (Unix seconds), and ordered `steps`. Each step pins the
`profile`, `request`, `authorization`, `budget`, and `review_plan`
as an approved-directory filename and SHA-256. The native credential is
held for the task. Each step starts at the previous verified G4 source
and retains its own G5 completion. Each step authorization's source hash
must describe its expected preimage. The candidate accepts preplanned
steps. A distinct plan requires another authenticated task grant.
The first run checks `development_initial_source_identity` and
`development_initial_index_identity` from the protected policy. A
successful G4/G5 step records the source and logical Git index checkpoint
before clearing quarantine. A later plan cannot authorize drift by
supplying the changed source hash. `--workspace-status` reports the pins
and observed state through the protected entry point.

The protected v2 policy can supply `workspace_git` with the same Git
binding fields as the runtime manifest. The root must match the protected
policy, and the executable and dependency pins stay bound to the installed
inventory. The reviewed migration modes `Rebind` and `RollbackRebind`
apply and reverse the policy transaction against an already deployed,
identical runtime pin.

`--task-status <id>` reads a protected task receipt, including the current
step, source identity, and completed step certificate digests. It cannot
start a step or issue acceptance. An interrupted task keeps its identifier
and recorded evidence. `--task-decision ACCEPT|REJECT --task-id <id>
--expected-task-receipt <sha256>` requires a separate Windows authentication.
The G6 record references the pinned task receipt after re-verifying the ordered
step certificates and the final source. A task step cannot receive standalone G6.
Validate fresh-session use with the deployed launcher before declaring the
default path operational.

Project-check requests use `project-check KIND RELATIVE_TARGET CONTRACT_SHA256`.
The candidate recognizes `dotnet-build`, `dotnet-test`, `dotnet-run`, and
`python-test`. The runtime policy supplies the exact target list for each
kind and explicitly permits read access to the whole bound dependency
snapshot via `development_check_source_scope: "bound-worktree-read"`.
The contract digest includes the runtime and tool pins, selected .NET SDK,
and approved offline NuGet package hashes. The checks use an MXC source
export with read access and a separate writable output directory. The trusted
bootstrap waits for attachment to a Windows Job Object before starting
project code. The parent closes the job on completion, cancellation, or error.
The protected `project_check_limits` policy bounds captured output bytes.
The runtime observes staging size before launch, during polling, and after
completion. The staging check is a sampled limit, so writes between probes
can temporarily exceed it.
The runner's exit and output are evidence for the process. For a named
build, `release_outputs` pins paths under `artifacts/bin` and
`release_max_bytes` caps the promoted files. G4 records the manifest hash.
Completion verification rehashes the copied artifact bytes and checks their
source and operation identities.

For a v2 replacement, the reviewed package also pins the installed runtime
tree including ACLs. The migration journal records both runtime tree identities
and both policy preimages. The previous directory is retained beside the new
runtime. Rollback verifies both trees and handles interruption between the two
renames before restoring the original runtime and policy.

When v2 policy explicitly permits recovery, `--recovery-inspect` reads the
bound quarantine and `--recover <approved path> --authorization-sha256 <digest>`
requires a separate native credential. Existing targets restore through their
verified handles. Created targets are removed through handles after verifying
their bytes. The write-ahead intent records the pinned content, file identity,
and owner/group/DACL. A newly approved recovery can restore a recognized
partial overwrite on that same file. Unknown byte patterns or identity, ACL,
source, and index drift retain quarantine.

Native task and recovery acceptance, and permanent development integration
require protected deployment and live validation. The installed v1 policy remains
the operator's active boundary until the separately approved Apply.


## Versioned Windows releases

The stable entry point is
`C:\ProgramData\HostsGuardianGovernancePilot\runtime\Invoke-HostsGuardianRelease.ps1`.
Its default action is `--workspace-status`. Pass the existing runtime arguments
through `-RuntimeArguments @(...)` for task status, task execution, and G6.

The native Operator selects a complete version under `runtime\releases`.
The protected 64-bit machine registry value binds the release ID and manifest
SHA-256. Publication builds the private directory before changing the selector.
The Python entry independently checks the same selector under the shared runtime
exclusion. The retained legacy selection provides v1 source inspection only.

Publication and selection require native Operator consent. Task authorization and
the G1–G6 workflow still apply inside the selected development release.