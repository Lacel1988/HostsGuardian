# HostsGuardian V3 Architecture

The active source remains in the rc2 directory. See [Current State](CURRENT_STATE.md) for evidence and [ADR-0001](ADR-0001-single-active-repository.md) for the independent workspace. [Product Vision](PRODUCT_VISION.md) records future AiSeNa/one-hardware intent, not delivered intelligence or a platform decision. Orchestrator/Auditor is DETACHED / INACTIVE / DEFERRED INDEFINITELY; preserved source/GOV/evidence do not make it an acceptance gate or imply compatibility with that future architecture.

## Responsibilities

The [Windows-first assessment](WINDOWS_FIRST_ARCHITECTURE_ASSESSMENT.md) maps the RC.2 platform dependencies, service trust boundaries and isolated parity checks. The [storage and artifact concept](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md) covers proposed machine-local state, selectable optional data locations and installer lifecycle.

The proposed AiSeNa memory, intent and bounded-autonomy layers are specified as research, not deployed components, in the [intelligence architecture concept](AISENA_INTELLIGENCE_ARCHITECTURE_CONCEPT.md). Engine authorization and enforcement remain authoritative.

- **Linux Engine:** executes authorized DNS rules, owns policy persistence, user/session management, API authorization and policy audit.
- **Windows WPF Control Center:** presents Engine readback and authenticated user controls. It does not become an independent DNS enforcement service.
- **Linux monitoring:** observes diagnostics and evidence. It does not acquire policy decision authority.
- **AI analyst:** analyzes authorized data and suggests investigations. It must not gain independent write authority or bypass the Engine's authorization boundaries.

Clients send DNS queries directly to the Engine. WPF uses authenticated HTTPS management; DNS does not travel through the WPF process. Systemd controls the independent Linux service lifecycle. Shared Core contracts describe policy, identity and diagnostic state.

## Observed topology pipeline and P4/A research

The [P4/A investigation](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md) maps passive/kernel and bounded discovery evidence through the LAN session store, router-name/identity projection, Engine topology snapshot and Monitor validation/grid/Cairo view. The current builder performs full array/list projection, not DFS/BFS. Its access-evidence seam is not populated by the current status publisher; configured paths and DNS relationships must not be interpreted as discovered physical links.

P4/A-I source implements `IdentityProjectionIndex`: normalized registry MACs map to immutable owner sets and copied display metadata/groups. Each component's bounded single-entry cache keys policy object identity, instance and revision; readers keep their own immutable index while a later read publishes another. Observation MAC/address multiplicity is rebuilt for each read; no association, hostname TTL, capture generation or binding result is cached. Diagnostics and graph publication pin one policy read. Store readback copies mutable evidence/classification arrays and carries its observation generation. This is display/correlation infrastructure, never an enforcement authority.

Topology candidate resolution preserves registration/observation ordering, then applies node/link/network budgets together. Links require retained endpoints; membership requires a retained network, otherwise the membership is cleared. All candidate losses are counted; an existing parent can receive an access edge at the node ceiling. Optional schema-1 `Completeness` differentiates bounded-input omissions, store evictions, graph omissions, evidence/history and whole-graph unavailability. The 131072-byte publisher cap may remove the graph with an explicit reason, then compact LAN data. See the [contract and compatibility evidence](P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md#9-omission-szerződés-és-kompatibilitás).

The extended `benchmarks/p4a` harness remains outside production composition. Limits, policy admission and DNS hot paths are unchanged. Extended fixtures are not a capacity claim. Shared presence, actual switch/AP access collectors, delta processing and a new visual architecture remain future work under the [topology concept](TOPOLOGY_VISUALIZATION_CONCEPT.md).

## Domain Block List and policy

`DomainBlockList.Change` separates persisted list membership from the existing enforcement rules. Disabling a global entry removes its block while retaining its saved row; deletion is a distinct action. Device changes retain the existing Allow/Block priority rules. Inherited global blocking must remain visible in a device view. A switch's configured state, an Engine decision and a measured DNS response are separate evidence layers.

Schema v4 introduces saved-domain membership. Migration must preserve existing effective rules. Revision/instance-aware writes protect against stale mutation. Persistence and policy audit record successful commits; audit alone does not prove every client used the Engine resolver.

## Identity and authorization

LAN presence, registration, DeviceId, validated address binding and DNS enforcement are distinct. Device policy must use validated identity; never silently convert a device operation to a global one.

The Engine owns the userstore and uses Argon2id hashes, bounded login attempts and expiring sessions. First Admin initialization closes after success; the last active Admin is protected. Operators are constrained to assigned devices; Observers have system-wide read-only visibility and cannot read secret credential material. WPF visibility restrictions do not replace direct API authorization.

## Configuration boundary

The Engine entry point reads `HOSTSGUARDIAN_API_BIND`, `HOSTSGUARDIAN_CREDENTIAL_FILE`, `HOSTSGUARDIAN_CERTIFICATE_FILE`, `HOSTSGUARDIAN_CERTIFICATE_KEY_FILE`, `HOSTSGUARDIAN_POLICY_FILE`, `HOSTSGUARDIAN_USERS_FILE`, `HOSTSGUARDIAN_RBAC_REQUIRED` and `HOSTSGUARDIAN_MONITOR_STATUS_FILE`, with additional upstream and validation options in source. Values and secret files are environment-owned and excluded from publication.

For a **new** installation, `--initialize-admin <private-userstore-path>` prompts for a strong password. Use a local interactive terminal, never command-line password literals or chat. Existing production stores must not be initialized again.

Systemd unit/drop-in ownership, effective ExecStart, service User/Group access and sandbox write exceptions must be validated together. RC.2 finalization restored inherited `Restart=on-failure` through daemon-reload without restarting the Engine or writing policy. The private deployment/recovery runner is not a general public installer.

The [P4/A-I live recovery](P4AI-LIVE-ACCEPTANCE-REPORT.md) exposed a deployment failure: `umask 077` made a root-owned release parent 0700, causing systemd `200/CHDIR`; a generic readiness timeout hid the cause, and rollback met the systemd start limit. For future releases, stage and hash-check the immutable artifacts and root-private backup first; before stopping the old Engine, check every parent directory, WorkingDirectory and executable/readable artifact as the *effective service User/Group*. Set only the exact public release directories/files to their intended modes; never recursively relax backup, credential, policy or private data. Diagnose immediate systemd startup failures before DNS timeout. If rollback needs it, clear the specific start-limit state, then prove old service, DNS, policy and Validator readiness. Keep the backup private and test these cases in isolation before production. This is a deployment contract, not a change to product enforcement.

For a future Windows-first, one-hardware design, Windows Service, OS adapters and constrained local IPC/API are candidates. The existing Linux paths stay supported while an isolated prototype proves DNS binding, capture, identity, authorization, startup and rollback. The UI remains unprivileged; closing or restarting it must not stop Engine protection. Shared Engine-owned timestamped diagnostics, identity and topology contracts should feed WPF/Monitor and later AiSeNa views. Do not serialize a full snapshot on every render frame. These are research and acceptance constraints, not an approved migration or framework choice.

## Source entry points

Use the RC.2 projects listed in the root [README](../README.md). The import has a local `Directory.Build.props` boundary so older root version defaults are not inherited accidentally. Archived source bytes are tracked in the import manifest; the layout has now passed the builds and checks listed in [Validation](VALIDATION.md). This is buildability evidence, not a claim of bit-for-bit shipped binary reproduction.

The root `HostsGuardian.sln` is the official solution and includes only RC.2 projects. The preserved `legacy/HostsGuardian.PreRC2.sln` and root-level directories marked `README.LEGACY.md` are historical, not equal active implementations. The existing test-only historical WPF source checks retain their documented dependency without making that GUI a current build target.
