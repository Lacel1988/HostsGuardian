# Roadmap — Planned Work

## Current planning gate — 2026-12-05

P3/C is PASS and closed for the accepted scope after its authorized final maintenance; prior scoped evidence and capability limits are preserved in [closure](P3C-FINAL-MAINTENANCE-CLOSURE.md). The separately authorized P4/A investigation and isolated benchmark are complete; [the report](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md) separates measured results, model assumptions and unverified production behavior. Product changes and P4/B/P5 implementation require a new scope decision. Orchestrator/Auditor remains outside normal development and was not activated.

### P4/A — Investigation, algorithms, scaling and DNS admission

Investigation completed: no DFS/BFS in the current builder/layout; exact bounded Core and separate extended models measured at 10–1000 devices. Carry forward a semantics-preserving registry index, explicit truncation/eviction and referential closure, network-aware invalidation, and a possible delta/full-rebuild hybrid. The policy byte budget makes the larger registration fixtures direct stress inputs, not accepted production policy. DNS admission/backpressure needs a separate actual Engine/loopback experiment; the historical 86 rejections remain OPEN. No product implementation, production stress or limit increase is implied.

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

The Development Orchestrator stays DETACHED / INACTIVE through P0–P7. P7 assesses legacy compatibility, P8 redesigns the Orchestrator, and P9 performs controlled reintegration. Existing GOV, RBAC, DeviceId, policy and privacy requirements remain in force.

## P2 implementation record

The separately authorized P2 implementation and isolated validation are recorded in the [P2 device classification report](P2-DEVICE-CLASSIFICATION-REPORT.md). It adds automatic-mode reset and clearer category evidence presentation using existing contracts; it does not introduce new classification scoring or alter DeviceId/policy authority. Historical live SmartBox/Lenovo validation remains open. P3 and later phases were not started and require their own scope and operational authorization.

## Product acceptance still required

Retain the November 17 bounded live device-policy evidence without generalizing it to all clients. Separately validate live scheduled device rules, device-name persistence after production restart, production Operator/Observer sessions and broader intended-environment acceptance. These tasks need their own production authorization.

## Service-Aware DNS Policy

Investigate evidence-based grouping of the domains used by a service. Define catalog provenance, scope, review/rollback behavior and measurable DNS/application acceptance before implementation. Do not infer service-wide blocking from a single domain or silently change current priorities.

## AiSeNa

AiSeNa is a proposed development direction. Define its scope and acceptance criteria before claiming an integration. Preserve the boundary that AI analyzes and suggests; authorized users decide and the Engine executes. No AI deployment or automatic policy authority is approved by this documentation.

## Monitoring and user experience

Validate Activity, Security Insights and analyst projections in the intended environment. Establish the actual Linux monitoring surface and native-environment acceptance before making GUI claims. Preserve the approved WPF login and animation and avoid parallel control planes.

## Separate AI branch

The prior AI development branch is divergent, unmerged work. Review its contracts and tests independently; do not treat it as an automatic continuation of the active V3 baseline.

## P3/B and preserved future work

P3/B corrects shared router-name projection, measures bounded capacity and prepares a versioned release candidate. Production switching remains a separate operation. See [P3/B report](P3B-CORRECTIONS-REPORT.md), [ideas backlog](IDEAS_BACKLOG.md) and [research log](RESEARCH_LOG.md). P4–P9 implementation has not begun.
