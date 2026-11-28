# ADR-0001 — Single Active Repository

Date: 2026-11-28
Status: Accepted for P1/C development workspace migration

## Context

The previous active C: checkout was a linked worktree whose Git common directory lived on D:. Source availability on C: therefore did not imply independent Git operation. A separate prospective target already held historical, uncommitted material. These repositories must not be silently merged or overwritten.

## Decision

Use one independent primary development repository with its own local `.git` directory, created from the reviewed GitHub checkpoint `04aa35a0e8a5ded5216475b0652253b4e15e6685` (tree `da81bd3f1a5abc8947cba451ab96499153fdb97d`). Preserve the checkpoint branch and develop on `dev/v3`.

| Logical role | Current placement | Responsibility |
| --- | --- | --- |
| DevelopmentWorkspace / RepositoryRoot | Independent C: checkout | Editing, build, isolated tests and local Git |
| VersionControlRemote | GitHub, public | Reviewed source history and explicit branch pushes |
| ArchiveStorage / BackupStorage | D: | Historical repositories, private backups and preserved evidence |
| EngineRuntime | Vivo / Linux | Authorized DNS and management service |
| WpfRuntime | Lenovo / Windows | Authenticated control center |

Runtime machine labels describe roles; they are not trusted device identities or authorization inputs. Future requirements should bind to logical roles and reviewed identities rather than drive letters.

GitHub is not a backup of private runtime state. Credentials, certificates, user data, release packages and private evidence need separate preservation. Keeping a D: backup does not make it independent of other data on the same physical disk.

## Preservation and consequences

- The old C: worktree and D: repository retain their source content and history. They are preserved references, not additional active development roots.
- The previous target directory is renamed intact to a unique archive sibling; it is not imported into the new source tree.
- No shared object store, alternates, linked-worktree dependency or mandatory C–D synchronization is introduced.
- Build caches and production state are not copied into the new checkout.
- Exact machine-local paths, inventories, restore mapping and raw validation receipts remain in private session evidence.
- Restoration can preserve the new checkout under another unused name and rename the original target back. The old linked worktree and verified P1/B bundle/backup remain additional recovery sources. No destructive reset or force push is required.

This simplifies normal development and removes dependence on the historical D: Git administration. It does not authorize production deployment or later roadmap phases.

## Retained rules and compatibility work

The root `AGENTS.md` permits ordinary Git/.NET development and declares the Orchestrator retired. No active rule was found that blocks this authorized standalone migration.

Historical Orchestrator assumptions remain deliberately unchanged:

- `development/orchestrator/G1-G2-GOVERNANCE.md` requires a registered linked worktree, an exact branch/baseline and reviewed identities.
- `development/orchestrator/orchestrator/governance.py` rejects an unregistered/non-linked root and derives locking from the common Git directory.
- `development/orchestrator/RUNTIME-BOUNDARY.md` describes machine-bound packaging, a reviewed primary parent, protected approvals and linked-worktree checks.
- `development/orchestrator/New-HostsGuardianRelease.ps1` derives a packaging parent from the Git binding.

Those linked-worktree/common-directory assumptions conflict with a standalone repository if the retired runtime is reactivated unchanged. P1/C does not bypass them, alter GOV, activate the runtime, or revise historical gate grades.

**P7:** assess compatibility of preserved rules and implementation with logical repository/runtime roles.
**P8:** explicitly redesign the Orchestrator around the accepted architecture and reviewed security boundaries.
**P9:** perform controlled reintegration and acceptance; a second active repository is not inherently required.

## Security invariants

Preserve Engine authentication and RBAC, DeviceId and validated binding boundaries, policy semantics and revision checks, private data separation, protected approvals and audit evidence. Observation/inference does not authorize enforcement. Preserve Auditor state and historical decisions. Reactivation, deployment, service changes and policy changes require their applicable explicit authorization.
