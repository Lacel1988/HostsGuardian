# Development ideas backlog

## Current status — 2026-12-05

Strategic context: [product vision](PRODUCT_VISION.md), [AiSeNa visual/interaction concept](AISENA_VISUAL_INTERACTION_CONCEPT.md) and [topology concept](TOPOLOGY_VISUALIZATION_CONCEPT.md). Preserve backend → consolidation → unified visual/AiSeNa direction, one-hardware capability and unified installation as goals without choosing a platform or migration path. Existing components are not discarded solely because of that vision.

Orchestrator/Auditor: **DETACHED / INACTIVE / DEFERRED INDEFINITELY**. P8/P9 remain historical ideas, not mandatory phases or product-acceptance gates. Normal development, build/test, one-hardware consolidation, the GUI, AiSeNa and final acceptance do not depend on it. Compatibility is not presumed. Optional later outcomes include retention, simplification, redesign, partial reuse or permanent retirement, with none predetermined. Preserve its source/GOV/evidence; no activation, removal or transformation. Engine security/execution boundaries remain compulsory.

P3/C remains PASS and closed; evidence is preserved in [final maintenance and closure](P3C-FINAL-MAINTENANCE-CLOSURE.md). The [P4/A investigation](P4A-NETWORK-GRAPH-SCALABILITY-REPORT.md) is followed by separately authorized [P4/A-I source acceptance](P4AI-INDEXED-IDENTITY-GRAPH-INTEGRITY-REPORT.md) and [limited live acceptance](P4AI-LIVE-ACCEPTANCE-REPORT.md): immutable identity indexing, graph integrity, omission and redraw fixes are deployed, while client binding, native redraw and capacity claims remain open. P4/B/P5 and Orchestrator/Auditor activation have not begun. Backlog entries are planning records, not authorization.

Windows-first research backlog: map Engine/Validator OS dependencies, DNS and capture equivalents, Windows Service and authenticated IPC/API candidates, one-machine install/update/rollback and Linux parity. Isolated prototype before migration; GUI closure must leave the Engine running. AiSeNa visual backlog: three distinct user-reviewed concepts for the Lenovo 16:10 desktop, optional Immersive/Minimal/Classic profiles over common components, decorative renderer pause in Settings, Ambient Monitoring and Deep Diagnostics from Engine-owned timestamped data, and an offline-capable restricted frontend. Compare React/TypeScript, Motion, Three/R3F, WebGL, Cytoscape/Sigma, ECharts, WPF+WebView2, Avalonia+Skia, Tauri/Electron, Qt/QML and Blazor Hybrid without treating any as selected. Measure active 60 FPS/optional 120, 1% low, p95/p99 frame-time, CPU/GPU/memory/energy, large graph and concurrent DNS/voice. Investigate snapshot serialization/compaction before any delta redesign. The [live report](P4AI-LIVE-ACCEPTANCE-REPORT.md) retains the unresolved binding, client-policy, redraw and historical DNS-reject checks.

This is a planning list, not an approval process. P3/B records these ideas; it does not implement P4–P9.

## P4/A — Network graph and algorithms

P4/A-I implements the justified normalized-MAC revision indexes, consistent truncation, explicit omission counters and network-aware render invalidation. Retain measurement-driven index/allocation optimization, full-snapshot serialization cost and a possible delta/full-rebuild combination as further opportunities. Delta is optional optimization, not a mandatory strategic phase. The historical 86 rejected requests remain OPEN. Admission models and coroutine tests do not substitute for actual Engine backpressure acceptance. Production operations and limit changes remain separately scoped.

Inspect actual graph construction and algorithms before selecting DFS/BFS; do not assume DFS exists. Compare incremental processing, data-query and cache optimization. Benchmark discovery duration, accuracy, CPU, memory and network cost. Review actual 64-observation, 128-node, 256-link and 64-network limits. Use synthetic 10, 50, 100, 250, 500 and 1000-device scenarios; measure omissions rather than silently increasing limits.

## P4/B — Topology visualization V2

Carry the explicit historical-hostname marker through the shared projection and every intended view. This remains deferred UI work, not a P3/C source correction. Stable layout, grouping, semantic zoom and minimap need an accepted visual reference before implementation.

Develop an original hierarchical visual concept inspired by UniFi. Approve a visual reference before implementation. Consider compound layout, semantic zoom, minimap, pan/zoom, search/filter, collapsible groups, Focus Mode, Device Inspector, Stable Layout, Topology Diff and fullscreen. Distinguish physical, logical and DNS relationships, and proven, inferred and unknown links.

## P4–P5 — Shared device presence

Planned access-mode strokes: Wi-Fi dashed, Ethernet solid, unknown dotted. Evidence quality must have a separate marker rather than reusing the access-style meaning. The common Engine-owned result must be shared by WPF Devices/Details and Monitor Topology/Device DNS.

Consider one Engine-owned Presence model: Online, Offline and Unknown, with Idle as a separate activity dimension, Last Seen, Last Online and connection/disconnection history. Distinguish Wi-Fi, Ethernet and unknown access. Separate LAN presence from DNS activity. Keep offline registered devices visible. Use one shared determination for WPF Devices/Details and Monitor Topology/Device DNS. Missing observations do not prove offline state. Do not introduce numeric confidence scoring solely for this feature.

## P5 — Infrastructure evidence

Include evidence-based automatic SmartBox classification, IPv6 device-level identity and alternative DNS paths. A router hostname is not enough to establish physical identity or a device class.

Multi-vendor, capability-based read-only router/AP/gateway discovery; IPv4, IPv6, DNS, DHCP and mDNS evidence. Measure source freshness and accuracy.

## P6 — AiSeNa

The [intelligence architecture concept](AISENA_INTELLIGENCE_ARCHITECTURE_CONCEPT.md) supplies the research and measurement questions for neural, symbolic and episodic memory, task-scoped knowledge, LLM-independent intent/voice, bounded autonomy and adversarial learning. Candidate models and P6/A–P6/I slices remain unselected; no production AI or model installation is authorized by this backlog.

Second-level evidence-based analysis and explainable recommendations; future central visual/interacting AiSeNa, not only a chatbot panel. Preserve neuro-symbolic approaches, symbolic/adaptive knowledge, episodic memory, parameter adaptation, Hungarian/English voice/text and resource-aware local options as research directions. No full-size local or mandatory external LLM, learning mechanism, Whisper choice or C#/Python split is finalized; see [product vision](PRODUCT_VISION.md). No intelligence implementation occurs in P4/A-I.

## Existing ideas and technical debt

Adaptive Storage & Memory Infrastructure retains configurable storage locations, quotas, retention and Storage & Memory Settings. Validate SQLite and codec candidates in .NET before selecting either technology. [Storage lifecycle](STORAGE_AND_ARTIFACT_LIFECYCLE_CONCEPT.md) · [Adaptive storage and compression pilot](AISENA_ADAPTIVE_STORAGE_AND_COMPRESSION_RESEARCH.md)

Service-Aware DNS Policy; WPF device-details refresh; WPF focus-test stability; CA1416 and CS4014 warnings; SDK/dependency lock; reproducible release builds. P7 carries architecture/security/consolidation audit. Historical P8 redesign and P9 controlled reintegration remain optional, deferred ideas under the strategic status above. No prior idea/evidence is deleted. Delta/full-rebuild switching and DNS admission remain measurement-driven technical opportunities; the historical 86 rejects stay OPEN.
