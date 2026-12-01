# P3/C final maintenance and closure

Checkpoint: 2026-12-01. Final classification: **PASS for the accepted P3/C scope, closed with the capability limits and technical debt below**. The previously missing helper deployment and automatic-category persistence cases passed in the separately authorized production maintenance window. This supersedes the REVISE checkpoint in the earlier reports; their evidence and original scope remain historical records. It does not assert universal device identity, resolver coverage or long-term resilience.

## Validator deployment and live acceptance

The exact approved candidate `HG-validator-p3c-recovery.9ea8679260a8` was installed in a protected versioned directory. Payload SHA256: `9ea8679260a8ec44b383a0bcd5cd8accafd33208f2743323b3afbddea85760ed`. Archive SHA256: `2c6f3fd646ea28eec41d88f1922bfb388da8512ca2943b00c62c4ec0f995a1a6`. A unique private backup was verified before changes; the previous helper was retained. The validator unit changed only its helper path. Arguments, interface, passive-only behavior, capabilities, resource/security boundaries and socket ownership/mode/inode were preserved. One daemon reload and one validator restart were performed; rollback was prepared and was not needed.

Authenticated IPC and passive capture reached READY with a nonempty capture instance and positive interface generation. Real, small UDP/TCP requests from the approved client established a fresh validated IPv4 DeviceId binding before and after the Engine restart. Existing freshness, unique MAC/interface correlation, conflict and authorization checks were retained. No production interface fault was induced. This smoke check complements the preserved isolated recovery tests; it does not prove arbitrary production fault recovery or sustained-load behavior.

## Category reset and restart persistence

The original saved name, alias, manual type and complete policy were recorded. A fresh CAS changed only the designated registered device's type to an explicit empty string. API and WPF readback confirmed automatic mode; Monitor showed Unknown with insufficient evidence, which is an acceptable automatic result. The saved name remained authoritative and the historical observed hostname stayed separate.

Exactly one authorized Engine restart was performed while automatic mode was saved. The new Engine process restored the same automatic policy at the same revision. IPv4 UDP/TCP and IPv6 loopback UDP/TCP DNS, existing global filtering, verified management TLS, a new Admin session and fresh passive binding passed. The user signed into WPF again after the expected loss of its in-memory session. Fresh WPF and Monitor readback confirmed persistence.

The original manual type was then restored with a fresh CAS. WPF list/details and Monitor Device/DNS/topology showed the restored manual category and saved name; the WPF detail retained the separate automatic suggestion. Full API policy content and an independent on-disk comparison matched the original policy. Revisions progressed monotonically through reset and restoration; revision/audit history was not restored from backup. No other rule, override, device, profile or schedule was changed, and no inferred device was registered.

## Final services and preserved evidence

The maintenance receipt completed with PASS and all three UI gates acknowledged. Independent readback confirmed active Engine/validator services, READY passive capture, no pending unit reload, unchanged validator restrictions and the exact installed payload. Monitor remained healthy and its graphical process continued running. Engine/WPF/Monitor releases and protected artifact, security and userstore hashes were preserved. No new product build, account, router configuration, limit increase, full policy/userstore restore, GOV change or Orchestrator/Auditor activation occurred.

The [earlier scoped live acceptance](P3C-LIVE-ACCEPTANCE.md), [Monitor correction](P3C-MONITOR-NAME-CORRECTION.md) and [residual source validation](P3C-FINAL-RESIDUAL-VALIDATION.md) remain valid within their documented boundaries. Scheduled policy/control/cleanup, 25 direct RBAC checks and the earlier regression suites were not unnecessarily repeated. The maintenance controller's isolated input/framing and guard checks were operational checks, not new product acceptance counts. Initial launcher preflight failures were inspected and corrected before the successful mutation attempt; no blind maintenance rerun followed a production mutation. Private receipts, backups and UI evidence remain outside Git. Only sanitized documentation is published.

## Known limits and P4-P5 handoff

- Explicit historical-hostname marking is still absent from the topology projection. P4/B owns that presentation debt and requires visual-reference acceptance before implementation.
- Shared Engine-owned presence and consistent Last Seen/Last Online semantics remain P4-P5 work. Binding is short-lived; an expired binding shown later by WPF is not evidence that the measured fresh binding failed. Missing observations do not prove offline status.
- Historical DNS rejections remain unexplained. Admission/backpressure, algorithm inspection and synthetic scaling belong to P4/A; this maintenance neither raised limits nor performed a production stress test.
- IPv6 DNS service is verified, but passive IPv6 device identity remains unsupported. Infrastructure/router evidence, SmartBox physical identity/classification, alternate resolver paths and exclusive client DNS coverage remain unproven P5 capabilities.
- The accepted RBAC run proved allowed reads and actual server-side denials, account disablement and session revocation. A successful Operator policy write was outside its policy-preserving scope. Disabled test account records remain auditable because physical deletion is unsupported.
- Long-term production resilience and capacity are not established by this short maintenance window or by overlapping isolated suites.

These are retained limitations, not completed features. P4/A requires separate authorization. No P4 implementation was started; Orchestrator/Auditor remains DETACHED / INACTIVE. Work stops at this closure.
