# Development ideas backlog

This is a planning list, not an approval process. P3/B records these ideas; it does not implement P4–P9.

## P4/A — Network graph and algorithms

Inspect actual graph construction and algorithms before selecting DFS/BFS; do not assume DFS exists. Compare incremental processing, data-query and cache optimization. Benchmark discovery duration, accuracy, CPU, memory and network cost. Review actual 64-observation, 128-node, 256-link and 64-network limits. Use synthetic 10, 50, 100, 250, 500 and 1000-device scenarios; measure omissions rather than silently increasing limits.

## P4/B — Topology visualization V2

Develop an original hierarchical visual concept inspired by UniFi. Approve a visual reference before implementation. Consider compound layout, semantic zoom, minimap, pan/zoom, search/filter, collapsible groups, Focus Mode, Device Inspector, Stable Layout, Topology Diff and fullscreen. Distinguish physical, logical and DNS relationships, and proven, inferred and unknown links.

## P4–P5 — Shared device presence

Consider one Engine-owned Presence model: Online, Idle, Offline and Unknown, with Last Seen, Last Online and connection/disconnection history. Distinguish Wi-Fi, Ethernet and unknown access. Separate LAN presence from DNS activity. Keep offline registered devices visible. Use one shared determination for WPF Devices/Details and Monitor Topology/Device DNS. Missing observations do not prove offline state. Do not introduce numeric confidence scoring solely for this feature.

## P5 — Infrastructure evidence

Multi-vendor, capability-based read-only router/AP/gateway discovery; IPv4, IPv6, DNS, DHCP and mDNS evidence. Measure source freshness and accuracy.

## P6 — AiSeNa

Second-level evidence-based analysis and recommendations; no autonomous policy execution.

## Existing ideas and technical debt

Service-Aware DNS Policy; WPF device-details refresh; WPF focus-test stability; CA1416 and CS4014 warnings; SDK/dependency lock; reproducible release builds. P7 assesses legacy Orchestrator compatibility, P8 redesigns its roles, P9 controls reintegration. The retired Orchestrator remains inactive during current work.
