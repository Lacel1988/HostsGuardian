# Roadmap — Planned Work

## Current planning gate — 2026-12-05

The long-term direction is [HostsGuardian Evolution – AiSeNa Product Vision](PRODUCT_VISION.md), with separate [visual/interaction](AISENA_VISUAL_INTERACTION_CONCEPT.md) and [topology](TOPOLOGY_VISUALIZATION_CONCEPT.md) concepts. Backend reliability → architectural consolidation → a unified visual product/AiSeNa integration is a strategic direction, not a rigid serial mandate. One-hardware operation, unified installation and a central GUI are goals; platform, framework, migration order and intelligence architecture remain open. No migration or new GUI is authorized by these documents.

Orchestrator/Auditor: **DETACHED / INACTIVE / DEFERRED INDEFINITELY**. Retain source, GOV and historical evidence without activation, removal or redesign. It is not a dependency of normal development, build/test, one-hardware consolidation, GUI/AiSeNa or final product acceptance. Compatibility with the evolution architecture is unproven. A later optional review may retain, simplify, redesign, partially reuse or retire it; no outcome is predetermined. Engine authentication/RBAC/binding/policy/audit/privilege boundaries remain mandatory.

### Evolution mapping of the preserved P0-P9 phases

| Phase | Strategic role |
| --- | --- |
| P0-P3 | Preserved functional, security and validation foundation. |
| P4/A and P4/A-I | Research, shared data contracts and justified indexed-identity/integrity improvements. Full delta remains an optional later optimization, not a separate mandatory phase. |
| P4/B | Topology visualization and unified surface requirements; implementation after accepted visual reference and architecture decision. A complete interim Linux Monitor rewrite is not required by default. |
| P5 | Infrastructure discovery and supported network sensing. |
| P6 | AiSeNa intelligence and text/voice interaction, subject to measurable capability decisions. |
| P7 | Architecture/security audit and consolidation requirements, not an Orchestrator prerequisite. |
| P8-P9 | Preserved historical Orchestrator redesign/reintegration ideas; deferred indefinitely and not mandatory development or product-acceptance gates. |

P3/C remains PASS and closed within its accepted scope; evidence remains in [closure](P3C-FINAL-MAINTENANCE-CLOSURE.md). The [P4/A investigation](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md), separately authorized [P4/A-I implementation](P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md) and [limited live acceptance](P4AI-LIVE-ACCEPTANCE-REPORT.md) are recorded separately. The P4/A-I RC is deployed on Vivo and the Windows launcher; client binding, native redraw and capacity claims remain limited by the live report. P4/B/P5 implementation and platform migration require separate authorization. Orchestrator/Auditor was not activated.

### Proposed Windows-first and visual engineering sequence

The [platform assessment](WINDOWS_FIRST_ARCHITECTURE_ASSESSMENT.md) defines the isolated Windows prototype gates. The [storage and artifact concept](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md) and [adaptive storage pilot](AISENA_ADAPTIVE_STORAGE_AND_COMPRESSION_RESEARCH.md) record parallel research. Prototype implementation and deployment require separate acceptance.

Adaptive Storage & Memory Infrastructure remains a planned capability. Preserve configurable data locations, per-class quotas, retention policy and migration/rollback, with a Storage & Memory Settings view for usage, quotas, retention and maintenance. SQLite and codec selection remain open until later .NET validation with representative read/write, recovery and resource workloads. [Storage & Memory concept](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md)

After the limited P4/A-I live acceptance: map Windows/Linux platform dependencies; build an isolated Windows Engine/Validator feasibility prototype; prove one-hardware functional/security parity and rollback; prepare at least three P4/B visual PoCs/mockups; obtain the user's design and technology choice; then implement a unified GUI architecture and measure Visual Performance Engineering. This is a proposed order, not an automatic migration. Lenovo 2560×1600 desktop-first is the initial visual target, with DPI and other desktop resolutions separately tested. The Linux capability remains; no mandatory Linux hardware should be needed for the eventual unified product. Monitor/UI replacement and full delta processing are not prerequisites without evidence. The visual renderer must allow decorative effects to be disabled and paused without stopping Engine, topology, intelligence or voice/text functions. Compare 60 FPS active target and optional 120 FPS against frame pacing, energy and concurrent DNS behavior before fixing thresholds.

### P4/A — Investigation, algorithms, scaling and DNS admission

Investigation completed: no DFS/BFS in the builder/layout; exact bounded Core and separate extended models measured at 10–1000 devices. P4/A-I now implements the authorized registry index, explicit omission/ref-closure and network-aware invalidation, with separate new measurements. A delta/full-rebuild hybrid remains optional future optimization. The policy byte budget makes larger fixtures direct stress inputs, not accepted production policy. DNS admission/backpressure needs a separate actual Engine/loopback experiment; historical 86 rejections remain OPEN. No production stress or limit increase occurred.

### P4/B — Original visualization and visual acceptance

Create an original UniFi-inspired concept covering explicit historical hostname, stable layout, grouping, semantic zoom and minimap. Preserve physical/logical/DNS and evidence boundaries. Obtain visual-reference acceptance before implementation. This is a plan, not completed UI work.

### P4-P5 — Shared Engine-owned presence

One authoritative presence projection should feed WPF Devices/Details and Monitor Topology/Device DNS. Separate online/offline/unknown from activity, Last Seen from Last Online, and Wi-Fi/Ethernet/unknown access. Planned access-line convention: Wi-Fi dashed, Ethernet solid, unknown dotted; evidence quality needs its own independent visual indicator. Missing observation must not prove offline status.

### P5 — Infrastructure and identity coverage

Plan multi-vendor router/AP discovery, evidence-based SmartBox categorization, IPv6 device identity and alternate DNS paths. Do not equate a name, vendor or router capability with an accepted physical identity. Preserve all earlier ideas below and in [Backlog](IDEAS_BACKLOG.md).

## Historical roadmap checkpoints

The dated phase statements below remain historical evidence and are superseded for current status by the gate above.

Updated for the V3 development baseline, 2026-11-28. This page describes future work, not completed product capabilities. Current evidence belongs in [Current State](CURRENT_STATE.md).

## Development foundation and phase boundaries

P1/B preserved the reviewed source checkpoint locally and on GitHub. P1/C establishes one independent canonical development repository, validates builds and isolated regressions, and updates the project description and [Single Active Repository ADR](ADR-0001-single-active-repository.md).

P1/D and P2 require separate authorization and their detailed approved scope. They are not executed automatically by P1/C. Preserve historical worktrees, backups, release artifacts and evidence; do not make a second active repository or C–D synchronization a prerequisite.

Historical P0-P9 planning included P7 legacy compatibility, P8 Orchestrator redesign and P9 reintegration. Those records are retained; the current strategic gate above supersedes their formerly mandatory interpretation. No GOV or historical evidence is rewritten. RBAC, DeviceId, policy and privacy requirements remain in force independently of Orchestrator status.

## P2 implementation record

The separately authorized P2 implementation and isolated validation are recorded in the [P2 device classification report](P2-DEVICE-CLASSIFICATION-REPORT.md). It adds automatic-mode reset and clearer category evidence presentation using existing contracts; it does not introduce new classification scoring or alter DeviceId/policy authority. Historical live SmartBox/Lenovo validation remains open. P3 and later phases were not started and require their own scope and operational authorization.

## Product acceptance still required

Retain the November 17 bounded live device-policy evidence without generalizing it to all clients. Separately validate live scheduled device rules, device-name persistence after production restart, production Operator/Observer sessions and broader intended-environment acceptance. These tasks need their own production authorization.

## Service-Aware DNS Policy

Investigate evidence-based grouping of the domains used by a service. Define catalog provenance, scope, review/rollback behavior and measurable DNS/application acceptance before implementation. Do not infer service-wide blocking from a single domain or silently change current priorities.

## AiSeNa

The [intelligence architecture concept](AISENA_INTELLIGENCE_ARCHITECTURE_CONCEPT.md) records optional P6/A–P6/I internal research slices, a neuro-symbolic hypothesis, memory/intent/voice candidates and cross-cutting Engine security gates. This does not start P6 or impose a fixed sequence.

The [product vision](PRODUCT_VISION.md) defines AiSeNa as the future central visual and interaction element of the whole product. [The interaction concept](AISENA_VISUAL_INTERACTION_CONCEPT.md) preserves abstract geoid identity, vertical navigation, Hungarian/English text/voice/click interaction and three later visual alternatives. These are intended capabilities, not delivered intelligence or a framework decision. The Engine retains execution authority and required approvals; no automatic policy authority or AI deployment is approved here.

## Monitoring and user experience

Validate Activity, Security Insights and analyst projections in the intended environment. Establish the actual Linux monitoring surface and native-environment acceptance before making GUI claims. Preserve the approved WPF login and animation and avoid parallel control planes.

## Separate AI branch

The prior AI development branch is divergent, unmerged work. Review its contracts and tests independently; do not treat it as an automatic continuation of the active V3 baseline.

## P3/B and preserved future work

P3/B corrects shared router-name projection, measures bounded capacity and prepares a versioned release candidate. Production switching remains a separate operation. See [P3/B report](P3B-CORRECTIONS-REPORT.md), [ideas backlog](IDEAS_BACKLOG.md) and [research log](RESEARCH_LOG.md). P4–P9 implementation has not begun.
