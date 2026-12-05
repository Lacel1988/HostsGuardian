# HostsGuardian — V3 development

**English | [Magyar](README.hu.md)**

HostsGuardian combines an independent Linux DNS Engine, shared .NET Core policy and identity models, and a Windows WPF Control Center. Authorized users manage DNS rules through authenticated HTTPS; the Engine owns enforcement and persistent state.

**Current checkpoint, 2026-12-05:** [P4/A-I source and RC acceptance](docs/P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md) records indexed identity, graph integrity and explicit omission/redraw corrections, Windows/native Linux checks and 147600 new synthetic samples. No production deployment occurred. [Product Vision](docs/PRODUCT_VISION.md) defines future central AiSeNa interaction and one-hardware goals with open technology choices. Current production evidence and remaining limits are in [Current State](docs/CURRENT_STATE.md); the P1/C statements below retain their dated historical scope.

**Development baseline:** `dev/v3`, derived from the preserved P1/B checkpoint `04aa35a0e8a5ded5216475b0652253b4e15e6685`. The P1/C workspace migration and its verification builds are not a production release.

**Documented deployed release:** `HG-2.3.1-v3-sync-e0708a1a-b88ad05aff18`, with live functional evidence dated **2026-11-17**. The currently installed/running production state was **not reverified** during P1/C on 2026-11-28.

## Start here

- [Current state and evidence boundaries](docs/CURRENT_STATE.md)
- [Architecture and configuration](docs/ARCHITECTURE.md)
- [Single Active Repository decision](docs/ADR-0001-single-active-repository.md)
- [Validation results](docs/VALIDATION.md)
- [AiSeNa product vision](docs/PRODUCT_VISION.md) · [Visual interaction](docs/AISENA_VISUAL_INTERACTION_CONCEPT.md) · [Topology concept](docs/TOPOLOGY_VISUALIZATION_CONCEPT.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md) · [Roadmap](docs/ROADMAP.md)
- [Earlier release history](docs/RELEASE_HISTORY.md) · [Historical provenance/privacy review](docs/RELEASE_PROVENANCE.md)

## Capabilities and evidence

- **DNS and policy:** UDP/TCP processing, global and device rules, revision-aware writes/readback, persistence, audit, and schema 4 saved-domain membership independent of enforcement.
- **Identity:** hybrid fingerprinting, provisional discovery, infrastructure evidence, explicit registration and DeviceId binding. An observed hostname, address or inferred device category does not authorize device policy.
- **Management security:** pinned HTTPS, Engine-owned Argon2id authentication, expiring sessions, and Admin/Operator/Observer authorization with device-scoped access.
- **Windows control center:** login and shield/unlock animation, Dashboard, device details, Domain Block List and authoritative Engine readback.
- **Diagnostics:** shared evidence and monitoring projections retain freshness, uncertainty and scope.

The November 17 record demonstrates global DNS policy, an authenticated infrastructure API, device-name saving, validated DeviceId binding, and one device-scoped block/unblock case over UDP/TCP with a control query. This is bounded historical evidence, not universal client coverage. Live scheduled device rules, name persistence after production restart, and production Operator/Observer sessions remain separate acceptance work.

## Architecture

| Component | Responsibility |
| --- | --- |
| Core | Shared policy, identity, security and diagnostic contracts/services |
| Linux DNS Engine | Executes authorized rules; owns DNS, policy persistence, HTTPS management and authorization |
| Windows WPF | Presents readback and authenticated controls; never becomes a DNS gateway |
| Linux monitoring | Observes runtime evidence without independent policy authority |
| AiSeNa / AI direction | Future central visual/interaction product; intelligence, voice and unified GUI remain planned; Engine execution boundaries stay mandatory |

Clients send DNS directly to the Engine. Systemd owns the Linux service lifecycle. **Orchestrator/Auditor: DETACHED / INACTIVE / DEFERRED INDEFINITELY**; no development/build/test/consolidation/GUI/AiSeNa/final-acceptance dependency. P8/P9 remain optional historical roadmap entries, compatibility and later disposition undecided. Source/GOV/evidence are preserved; Engine security remains mandatory.

## Develop and validate

Use the single independent canonical checkout and open its root `HostsGuardian.sln` in the editor/Codex workspace. Its Git administration is local to that checkout. GitHub stores reviewed source history; private backups preserve runtime data and historical artifacts. A second active repository or C–D synchronization is not required.

Active projects remain under `rc2/source`; the directory name records their origin, not the current feature level. The root solution also includes `rc2/tests` and `rc2/migration-checks`. Root-level projects marked `README.LEGACY.md` and `legacy/HostsGuardian.PreRC2.sln` remain historical; some source-inspection regressions require the complete checkout.

P1/C was built with **.NET SDK 9.0.301** and .NET 8 runtimes. WPF requires Windows Desktop support. The Engine targets .NET 8 and supports Linux; this migration's fresh executions were on Windows.

```sh
dotnet build HostsGuardian.sln -c Release
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --no-build
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -c Release --no-build -- --binding-automation-tests
# Engine-only build on Linux:
dotnet build rc2/source/HostsGuardian.DnsEngine/HostsGuardian.DnsEngine.csproj -c Release
```

Fresh isolated P1/C validation, **2026-11-28**:

| Suite | Result |
| --- | --- |
| Full solution Release build | PASS; 0 errors, 7 warnings |
| Full Core/Engine/policy/discovery regression | 375 groups PASS |
| Additional binding automation | 63 groups PASS |
| HTTPS/RBAC integration | 100 checks PASS |
| WPF binding / fingerprinting | 21 / 29 checks PASS |
| Actual WPF against isolated HTTPS Engine | 96 checks PASS |
| Synthetic schema 3→4 migration and rollback copy | 7 checks PASS; 30 equivalent decisions |

Suites overlap; their counts are not a unique-test total. See [Validation](docs/VALIDATION.md) for scope, warnings and reproduction limits.

## Installation and data boundaries

Provision deployment credentials, TLS material, private authentication storage and policy separately. Use the existing connection/bootstrap workflows; never initialize an existing userstore again. Preserve systemd restrictions and verify service-user access. Deployment, restart, rollback and directing clients to a resolver require their own authorization and acceptance.

No private runtime data, production credentials, user data or old build caches are needed to build this checkout. Migration fixtures and detailed local evidence are outside the repository.

## Limits and plans

DNS rules affect queries reaching the Engine. Caches, existing connections, IPv6 resolver selection and alternative DNS/DoH affect application behavior. One blocked domain does not establish complete service blocking.

**Service-Aware DNS Policy and AiSeNa remain planned work.** The separate AI branch is not automatically merged. Historical release artifacts and source manifests remain preserved; an ordinary build at a new path is not a claim of bit-identical release reproduction. Public history retains previously reviewed privacy residue; it has not been rewritten.

## License

See [LICENSE.txt](LICENSE.txt) and the licenses of the declared package dependencies.
