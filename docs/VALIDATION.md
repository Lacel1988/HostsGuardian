# Validation — V3 workspace migration and historical records

## Development resource preference — 2026-12-05

The user prefers Sol as the default developer model, with Medium or High reasoning according to complexity. Extra High or Astra is reserved for justified escalation, repeated blocking or independent critical review. Use the lowest resource level sufficient for the required quality; claim no token-saving ratio without measurement. This records a working preference, not a new governance mechanism or an assertion that the current session's model was changed. Engine security, relevant checks and explicit task scope remain unchanged. Long-term context starts at [Product Vision](PRODUCT_VISION.md) and [Roadmap](ROADMAP.md).

## P4/A-I — 2026-12-05, source acceptance

See the [implementation report](P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md) for precise source/release identities, contract scopes, caveats and preserved baseline reproductions.

| Check | Result |
| --- | --- |
| Windows Release solution build | 0 errors; 7 inherited warnings |
| Windows full regression, including new groups | 390 groups PASS |
| Final indexed projection checks | 11 groups PASS on Windows and native Linux |
| Native Linux fingerprint/discovery and binding suites | 62 / 64 groups PASS |
| Monitor Python on Windows | 99 tests OK; 27 GTK/POSIX-dependent skips |
| Native Linux Monitor Python/GTK/Cairo | 99 tests OK; no skips; actual network-name-only redraw |
| WPF binding/fingerprint projection | 21 / 35 checks PASS |
| Existing research model oracle suite | 6 tests PASS |
| New method-level benchmark integrity | 147600 raw samples, 738 timing cases; hashes/P50/P95/P99 verified |
| Preserved P4/A evidence | 207400 raw samples, 1037 timing cases; byte-identical result directory |
| Native Monitor package and extracted direct-launch smoke | PASS; no install or service action |
| Actual RC artifacts | 50 manifest hashes / 4 assembly versions / 4 launcher checks PASS; native RC DLLs 11 groups; published WPF 21/35 checks |

The final defensive array-copy/saturating-compaction refinements were rechecked with the relevant 11-group suite after the full run. Counts overlap; native Linux is functional evidence, not a second-platform performance run. Windows GTK skips were resolved by native tests rather than relaxing assertions. The Linux stage contains only reviewed source and isolated synthetic fixtures; production services/configuration and limits were not touched. Native full Windows-specific source/history checks were not claimed. Raw logs and test images remain private. Public synthetic timing data and measured source blobs are retained in the [new manifest](../benchmarks/p4a/results/20261205-implementation/manifest.json).

The commands remain the ordinary solution build, regression `--indexed-projection-tests`, `--fingerprint-tests`, `--binding-automation-tests`, WPF `--verify-binding-identity` / `--verify-fingerprinting`, and `python -m unittest discover -s linux-monitor -v`. The benchmark [README](../benchmarks/p4a/README.md) separates historical P4/A expectations from corrected implementation mode. No live DNS throughput, historical-incident cause, long-term concurrency, new GUI or AiSeNa acceptance follows from these checks.

## P2 — 2026-11-28, newly executed isolated checks

See the [P2 report](P2-DEVICE-CLASSIFICATION-REPORT.md) for findings, exact boundaries, intermediate failures and changed components.

| Check | Result |
| --- | --- |
| Full Release solution rebuild | PASS; 0 errors, 6 CA1416 + 1 CS4014 inherited warnings |
| Fingerprint/discovery targeted suite | 61 groups PASS |
| Full Core/Engine regression | 377 groups PASS |
| Binding automation | 63 groups PASS |
| Pinned loopback HTTPS/RBAC | 117 checks PASS |
| WPF binding / fingerprint projection | 21 / 35 checks PASS |
| Actual WPF against isolated HTTPS | 99 checks PASS |
| Separate Engine fixture process and new WPF process | PASS; category readback, retained disabled domain, unchanged policy-file hash |
| Synthetic schema 3→4 / rollback copy | 7 checks PASS; 30 equivalent decisions |

The existing commands below apply. P2 additionally ran `--fingerprint-tests`, WPF `--verify-fingerprinting` / `--verify-binding-identity`, and the existing `--resume-wpf-fixture` plus `--verify-block-list-restart` modes with a category assertion. Start a new WPF fixture and its client together: name registration intentionally rejects neighbour evidence older than 30 seconds. Never relax that product boundary for a test. The two new Core groups, 17 HTTPS checks, six WPF projection checks and three integrated WPF checks are included in these overlapping totals.

Raw logs, generated credentials, process receipts and screenshots remain private outside Git. Baseline reset rejection was reproduced before the fix. Earlier WPF attempts failed due to aged fixture evidence and new-test modal timing; a later run also failed an existing keyboard-focus check. The final build passed all 99 checks and process restart when run without another WPF test process; the transient focus failure cause remains unverified. No expectations or product timeouts were weakened. No production or native Linux test was performed.

## P1/C — 2026-11-28, newly executed

The independent canonical checkout started at commit `04aa35a0e8a5ded5216475b0652253b4e15e6685`, tree `da81bd3f1a5abc8947cba451ab96499153fdb97d`. A GitHub clone and full Git fsck passed before and after promotion. Its own Git directory has no alternates or common-directory dependency on the old worktrees.

| Check | Environment | Result |
| --- | --- | --- |
| Full active solution, Release | Windows, SDK 9.0.301 | PASS; 0 errors, 7 warnings |
| Full Core/Engine/policy/discovery suite | Windows, .NET 8.0.17 | 375 groups PASS |
| Separate binding-automation suite | Windows | 63 groups PASS |
| Pinned loopback HTTPS/RBAC integration | Windows | 100 checks PASS |
| WPF binding identity / fingerprinting | Windows Desktop 8.0.17 | 21 / 29 checks PASS |
| Actual WPF with private loopback HTTPS Engine | Windows | 96 checks PASS |
| Synthetic schema 3→4 migration and rollback copy | Windows | 7 checks PASS; 30 equivalent policy decisions |

The full regression count matches the historical 375-group reference. The separate suites overlap; do not sum them as unique tests. Earlier 351/79/44 consolidation counts below and the November 16 WPF 91-check record belong to older snapshots/evidence. The present V3 suites include later identity/infrastructure checks. No test expectation or product logic was changed during P1/C.

The seven build warnings are six CA1416 platform-analysis warnings in Core AdminService and one CS4014 unawaited-call warning in WPF EngineUI. They are recorded, not suppressed or fixed as part of migration.

### Isolation and execution

Commands ran from the complete canonical checkout:

```sh
dotnet build HostsGuardian.sln -c Release --nologo
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --no-build
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --no-build -- --binding-automation-tests
dotnet run --project rc2/tests/IntegrationChecks.csproj -c Release --no-build -- <private-output-directory>
dotnet run --project rc2/migration-checks/MigrationChecks.csproj -c Release --no-build -- <synthetic-schema3.json> <new-private-output-directory>
```

The existing WPF executable verification modes `--verify-binding-identity`, `--verify-fingerprinting` and `--verify-rbac` were used. The integrated run used the existing `--wpf-fixture` server, synthetic credentials and an ephemeral loopback HTTPS port. The owned fixture and WPF processes exited after validation. Raw fixtures, logs and screenshots are private local evidence outside Git.

The migration input was synthetic: one device, a global rule and a device rule. Seven assertions and 30 decision comparisons passed without input writes. No old Engine DLL or real userstore was supplied; optional previous-binary/userstore checks were not run. This is an offline fixture rollback copy, not a production rollback.

No native Linux rerun, production Engine/WPF restart, live DNS-policy change, Orchestrator activation or production deployment occurred.

### Preservation and reproducibility

The old target's 1,933 files matched the P1/B inventory and backup before intact archival renaming. The clone's 672-file tree matched the checkpoint. Its 195 raw checkout byte differences against the old worktree were verified as CRLF/LF only.

Preserved release package SHA-256 manifests passed: Engine 9/9, WPF 7/7, diagnostic 14/14. The source manifest and build/switch scripts retained their recorded hashes.

The historical release `HG-2.3.1-v3-sync-e0708a1a-b88ad05aff18` used informational version `2.3.1-hybrid-v3-sync+e0708a1a.b88ad05aff18`, SDK 9.0.301, deterministic/CI flags, PathMap, explicit RIDs and a fixed publish-obj path. Historical same-path rebuilds matched; changed generated-file paths did not.

P1/C performed an ordinary Release development build at the new path, with a development informational version. Differing DLL hashes are expected from these changed inputs and are not a source-integrity failure. This run does not isolate path effects or establish bit-identical release reproduction. No historical release package was overwritten. There is no repository SDK or dependency lock guaranteeing arbitrary future resolution.

---

## Historical RC.2 consolidation record

The following sections preserve the earlier consolidation evidence. “Newly run” in that historical record referred to that consolidation, not P1/C.

### Historical baseline validation

## Newly run for this consolidation

| Check | Environment | Result |
| --- | --- | --- |
| RC.2 Engine build | Windows and native Linux | PASS; platform-analysis warnings retained, no errors |
| RC.2 WPF build | Windows | PASS |
| Corrected full source/regression suite | Windows and native Linux | 351 groups PASS in each environment |
| Isolated pinned HTTPS authentication/RBAC/Domain Block List suite | Windows and native Linux | 79 checks PASS in each environment |
| Actual WPF against isolated loopback HTTPS Engine | Windows | 44 checks PASS |
| Disabled list membership after new WPF process | Windows | PASS |
| Historical WPF regression suite, including cleaned notification fixture | Windows | PASS; separate from RC.2 WPF acceptance |
| Offline synthetic schema3→4 migration/rollback | Windows and native Linux | 7 checks PASS, 9 equivalent decisions; no source policy writes |

All mutation tests use synthetic private fixtures and loopback endpoints. No production Engine/WPF was deployed or restarted, no production policy/userstore was modified, and no router setting was changed. Raw runtime fixtures and credentials remain outside the publication tree.

## Initial failure and corrected interpretation

The first standalone Linux regression run failed at source-root discovery because archived tests searched upward for an unshipped solution. The first Windows run found the historical root solution instead. That initial result is not evidence that RC.2 source isolation was correct.

The approved consolidation adds a test-only resolver and records the affected file hashes. The Engine architecture scan now selects its own RC.2 project. Two legacy WPF static source checks explicitly use the retained historical files in the full repository checkout, and are labelled historical. Existing assertions are preserved. The corrected suites then passed on both systems; the first Linux failure remains in private evidence.

## Historical evidence, not new acceptance

Prior live evidence established Admin login, WPF animation/Dashboard, global DNS block/restore, policy-content restoration and controlled COMMIT without Engine restart or policy write during finalization. The previous failed-domain audit and polling limitation remain recorded. These were not rerun as production tests here.

New tests do not establish full LAN coverage, native DPI/multi-monitor acceptance, production Operator/Observer sessions, selective live device enforcement, a native GTK4 GUI or full production AI acceptance. Status remains **COMMITTED / PARTIAL GO**. Source buildability is verified; bit-for-bit equality with shipped binaries is not claimed.

## Archive formatting

Git whitespace review reports existing blank-at-EOF/trailing-space lines in imported archive members. Their provenance hashes confirm these are inherited formatting, not new semantic edits. They are retained rather than introducing an unrelated formatting rewrite. This does not turn whitespace review into a clean PASS; executable build/security/regression gates are reported separately.

## Final master-integration verification

The official root solution now selects only RC.2 projects. The full Windows solution build is rechecked, together with fresh Windows/native-Linux Engine regressions, pinned HTTPS/RBAC/Block List checks, synthetic migration checks, and actual Windows WPF/restart tests. Source inputs retain the same derived hashes; raw evidence is private. Remote branch protection and active rules are checked before a normal fast-forward; no forced update or protection bypass is allowed.

## P3/B — 2026-11-29

See [P3/B corrections and release candidate report](P3B-CORRECTIONS-REPORT.md). Shared Engine router-name projection and bounded capacity diagnostics passed isolated Windows/native Linux checks. New release packaging and verified WPF launcher are prepared; no production switching occurred. Earlier P3-not-started statements describe their original checkpoint.

## P3/C targeted Monitor correction

See [Monitor name correction](P3C-MONITOR-NAME-CORRECTION.md) and [scoped live acceptance](P3C-LIVE-ACCEPTANCE.md). The separately authorized Monitor package is installed; targeted validator restoration, direct RBAC checks and device-only scheduled-policy acceptance passed with cleanup. Engine/WPF artifacts remain unchanged. Full P3/C is REVISE: topology history labels, unverified persistence/reset cases and wider operational/coverage limits remain distinct.
