# Current State — V3 development baseline

## Current checkpoint — 2026-12-05, P4/A-I source acceptance

The active branch is dev/v3. The previously accepted scoped Monitor, validator restart, scheduled-policy/control/cleanup and direct RBAC results remain recorded in [scoped acceptance](P3C-LIVE-ACCEPTANCE.md). The retained production Engine/WPF release is HG-2.3.1-p3b-rc.2cbadb411c16; the separate Monitor correction is 0.4.2+p3c.781aa6f6eb3b. Neither release changed in the final maintenance.

The exact approved validator-only recovery candidate is now installed. IPC/passive capture and fresh IPv4 DeviceId binding passed before and after the single authorized Engine restart. Automatic category mode persisted across that restart; the original manual type was restored through fresh CAS. Full original policy content matched independent on-disk readback, with monotonic revisions and preserved saved names. No new runtime mechanism or product build was needed. See [final maintenance and closure](P3C-FINAL-MAINTENANCE-CLOSURE.md) and the preserved [residual source validation](P3C-FINAL-RESIDUAL-VALIDATION.md).

P3/C remains PASS and closed within its accepted scope. The accepted [P4/A investigation](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md) and its 207400 samples are preserved. The separately authorized P4/A-I source now implements revision-scoped immutable identity indexes, per-read reverse indexes, closed bounded topology references, explicit omission metrics and network-aware Monitor redraw. See the [implementation report](P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md) for native Linux/Windows acceptance, measurements and candidate provenance. This source is not deployed; production was not contacted for functional or capacity testing. Existing limits, binding conditions and DNS enforcement remain unchanged.

[Product Vision](PRODUCT_VISION.md) is the durable AiSeNa strategy, with separate [interaction](AISENA_VISUAL_INTERACTION_CONCEPT.md) and [topology](TOPOLOGY_VISUALIZATION_CONCEPT.md) concepts. AiSeNa intelligence, voice, one-hardware migration and a new GUI remain planned. Historical DNS rejections, topology history marking, shared presence and infrastructure/coverage limits remain open in [Roadmap](ROADMAP.md), [Backlog](IDEAS_BACKLOG.md) and [Known Limitations](KNOWN_LIMITATIONS.md). P4/B and P5–P9 implementation have not begun. Orchestrator/Auditor is **DETACHED / INACTIVE / DEFERRED INDEFINITELY**, not a development or product-acceptance dependency; source/GOV/evidence are preserved. Engine security remains compulsory.

For the subsequent rollout and current release roles, see the [P4/A-I live and residual report](P4AI-LIVE-ACCEPTANCE-REPORT.md). The [Windows-first assessment](WINDOWS_FIRST_ARCHITECTURE_ASSESSMENT.md) uses that later runtime evidence.

## Historical checkpoint sections

The dated statements below describe their original checkpoint; they do not supersede the current summary above.

Updated: 2026-11-28, P1/C.

## Source and release identities

The active development branch is `dev/v3`, starting from the P1/B checkpoint:

- Commit: `04aa35a0e8a5ded5216475b0652253b4e15e6685`
- Tree: `da81bd3f1a5abc8947cba451ab96499153fdb97d`
- Parent: `e0708a1a328aa70bcfff5d527631496ca8405c71`
- Historical branch: `codex/p1-checkpoint-20261128-e0708a1`

The checkpoint contains 672 tracked files and preserves the 97 reviewed development changes. P1/C changes the workspace arrangement and project documentation; it does not rewrite that checkpoint or make `master` the current V3 development branch.

The separately documented deployed release is `HG-2.3.1-v3-sync-e0708a1a-b88ad05aff18`, informational version `2.3.1-hybrid-v3-sync+e0708a1a.b88ad05aff18`, policy schema 4. Its original SDK was .NET 9.0.301. The release record, source manifest, packages, switch/build scripts and test evidence remain preserved privately.

## P2 — isolated device category acceptance, 2026-11-28

[The P2 report](P2-DEVICE-CLASSIFICATION-REPORT.md) records automatic-mode reset through the existing Admin category editor, separate automatic/user presentation and removal of a superseded row for the same observation ID. Identity, binding, RBAC and policy contracts remain unchanged. Fresh isolated evidence: 377 full regression groups, 63 binding groups, 117 HTTPS/RBAC checks, 21/35 WPF binding/fingerprinting checks, 99 actual WPF checks, separate Engine/WPF process restart, and 7 migration checks / 30 equivalent decisions. Full Release rebuild: 0 errors, 7 inherited warnings. Counts overlap.

The historical live SmartBox and duplicate Lenovo cases remain unverified as specific incidents. No production deployment or P3 execution occurred. Final commit/remote publication evidence accompanies the handoff; this section is functional validation evidence.

## Capabilities and acceptance boundaries

| Area | Current implementation/evidence | Remaining boundary |
| --- | --- | --- |
| Core / Engine | Shared policy and identity; independent UDP/TCP DNS, HTTPS, persistence and diagnostics | Fresh P1/C regression is isolated Windows evidence |
| WPF | Login, animation, device details, block list, role-aware controls and authoritative readback | Actual isolated WPF tests pass; no new production/native multi-monitor acceptance |
| Hybrid identity | Provisional observations, fingerprinting, explicit registration, infrastructure discovery, validated DeviceId binding | Inferred category/hostname/IP never substitutes for authorized identity |
| Policy | Schema 4, global/device rules, saved membership and schedule models | A bounded live per-device case was demonstrated on November 17; live scheduling remains pending |
| Authentication / RBAC | Engine-owned Argon2id and sessions; Admin/Operator/Observer boundaries | Fresh isolated roles pass; production Operator/Observer sessions remain unverified |
| AI / monitoring | Diagnostic and analyst contracts and historical development material | AiSeNa and service-aware policy are planned; no completed AI service or newly accepted GTK4 monitor is claimed |
| Development Orchestrator | Retained source and historical GOV/Auditor evidence | DETACHED / INACTIVE; no normal-development dependency |

The November 17 switch-over record documents automatic rollback on the initial attempt and successful retry, UDP/TCP DNS, global policy, authenticated infrastructure readback, device-name saving, validated binding and a scoped block/unblock with a control query. Name persistence after production restart and live scheduled device rules were still pending. **Current production installation/process state remains UNVERIFIED in P1/C.** Earlier RC.2 “COMMITTED / PARTIAL GO” records retain their historical scope; they are not a new V3 acceptance decision.

## Workspace and local configuration

The canonical checkout is independent and uses its own Git directory, without alternates or D: object-store dependencies. Exact local paths and restore mapping are in the private P1/C report. See [ADR-0001](ADR-0001-single-active-repository.md).

Open the root `HostsGuardian.sln` from that checkout in Codex/VS Code. Active projects remain under `rc2/`; old root projects and the legacy solution remain historical source references. The `rc2/Directory.Build.props` boundary prevents accidental inheritance of the legacy root version defaults. Migration-checks remains part of the active solution.

No production configuration, credentials, certificates, user data or old build cache was required for restoration. Normal dependency restore succeeded. No project-path or global SDK/NuGet configuration change was required.

## Fresh P1/C validation

Windows, SDK 9.0.301, .NET/ASP.NET Core/Windows Desktop 8.0.17:

- Release solution build: PASS, 0 errors and 7 warnings.
- Full regressions: 375 groups PASS, equal to the historical 375-group reference.
- Additional binding automation: 63 groups PASS.
- HTTPS/RBAC integration: 100 checks PASS.
- WPF binding/fingerprinting: 21/29 checks PASS.
- Actual WPF with isolated HTTPS Engine: 96 checks PASS.
- Synthetic schema 3→4 migration/rollback copy: 7 checks PASS, 30 equivalent decisions.

Counts overlap and are not a unique-test total. Detailed scope is in [Validation](VALIDATION.md). Historical November WPF counts refer to different dated evidence; the current checkout's 96-check run is reported separately.

## Integrity and reproducibility

| Layer | P1/C conclusion |
| --- | --- |
| Source content | Exact checkpoint commit/tree; 672 tracked files. 195 raw checkout differences were verified as CRLF/LF only |
| Preserved release artifacts | Package manifests verified: Engine 9/9, WPF 7/7, diagnostic 14/14 |
| New build | Ordinary Release build succeeds at the canonical path; remains a development candidate |
| Bit-identical release reproduction | Not attempted or claimed in P1/C; historical equality required fixed publish-obj path, SDK and release flags/version |
| Functional equivalence | Existing isolated suites pass; bounded to exercised behavior |
| Installed/running system | Not reverified or changed |

New Engine/WPF DLLs have a development informational version and new generated-file paths. The migration build also differs from the historical RID-specific publish/PathMap/CI invocation. Its differing hashes cannot establish source corruption or isolate the effect of the path alone.

The release script and fixed-path reproduction record document the original SDK, versions and flags. The checkout has no global.json or package lock file; reproducibility across arbitrary future SDK/dependency resolution is not guaranteed. The shared source manifest does not cover every build input (notably the build props boundary and migration-checks). Preserve the complete checkpoint and build evidence as well.

## Next work

P1/C does not authorize P1/D or P2. Continue those only after a separate decision. P7 compatibility analysis, P8 Orchestrator redesign and P9 controlled reintegration must use ADR-0001. Historical AI branches are not automatically merged; reviewed privacy residue remains in public history.

## P3/B — 2026-11-29

See [P3/B corrections and release candidate report](P3B-CORRECTIONS-REPORT.md). Shared Engine router-name projection and bounded capacity diagnostics passed isolated Windows/native Linux checks. New release packaging and verified WPF launcher are prepared; no production switching occurred. Earlier P3-not-started statements describe their original checkpoint.

## Historical P3/C checkpoint before final maintenance

See [Monitor name correction](P3C-MONITOR-NAME-CORRECTION.md) and [scoped live acceptance](P3C-LIVE-ACCEPTANCE.md). That checkpoint retained full-phase REVISE while persistence/reset acceptance was pending. The final maintenance subsequently passed and superseded that status; the current summary above and [closure](P3C-FINAL-MAINTENANCE-CLOSURE.md) are authoritative for the accepted P3/C scope.
