# Known Limitations

## P2 category evidence boundary

The [P2 report](P2-DEVICE-CLASSIFICATION-REPORT.md) verifies manual category persistence/reset and evidence separation in isolated tests, including an Engine/WPF process restart. It does not establish the cause or live repair of the historical SmartBox incident. Generic media capabilities still cannot distinguish TV from streaming box. Automatic classification remains observation/session evidence; user category is persistent metadata.

A superseded WPF row for the same observation ID is removed after fresh Engine association. Distinct missing observations retain their ten-minute lifecycle even if names or addresses match. Without the old observation IDs/timestamps, the historical double Lenovo row cannot be classified as this bug or expected retention. Neither implies validated binding.

## Production acceptance

Historical RC.2 records retain their COMMITTED / PARTIAL GO scope. The November 17 V3 release record additionally demonstrates one device-scoped UDP/TCP block/unblock case with a control query. It does not establish universal client coverage. Production Operator/Observer sessions, live scheduled device rules and device-name persistence after production restart remain separate acceptance work. Current production state was not reverified during P1/C; isolated passes do not substitute for live acceptance.

## DNS coverage and application behavior

- Policy applies only to DNS queries that reach the Engine and match its rules.
- Cached addresses and existing application connections may outlive a new DNS block.
- IPv6 resolver selection, alternative DNS and DoH can provide other paths; bypass must be proved rather than assumed.
- Blocking one domain does not establish complete blocking of a multi-domain service.
- Passive LAN/identity evidence is incomplete; missing observations do not prove absence or bypass.

## WPF, monitoring and AI

One historical live WPF run missed a short disabled interval between polls; the observer correctly stopped. Audit and later persistent-state/DNS checks provided complementary evidence, but not every historical intermediate revision has its own API/DNS sample. New isolated WPF checks do not erase that record.

Activity, Security Insights and the AI analyst require further intended-environment acceptance. Analyst contracts do not establish a fully deployed AI service. A newly accepted standalone GTK4 monitoring GUI is not established by this archive. Native DPI/multi-monitor acceptance was not rerun during source consolidation.

## Source packaging and history

The active V3 checkpoint derives from RC.2; its preserved release references and current validation are distinguished in [Current State](CURRENT_STATE.md). Full-checkout regressions include two explicitly historical WPF source checks; the portable RC.2 Engine check now resolves its own source correctly. The imported layout builds and tests successfully with that documented dependency. Bit-for-bit binary reproducibility and portable one-command deployment are not claimed.

An older personal test-display label remains in public Git ancestry. The P1/B checkpoint received a scoped publication review; history is preserved. [Provenance](RELEASE_PROVENANCE.md) records this residual exposure and the intentional deltas.

## P3/C targeted Monitor correction

See [Monitor name correction](P3C-MONITOR-NAME-CORRECTION.md) and [scoped live acceptance](P3C-LIVE-ACCEPTANCE.md). The separately authorized Monitor package is installed; targeted validator restoration, direct RBAC checks and device-only scheduled-policy acceptance passed with cleanup. Engine/WPF artifacts remain unchanged. Full P3/C is REVISE: topology history labels, unverified persistence/reset cases and wider operational/coverage limits remain distinct.
