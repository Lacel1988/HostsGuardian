# P3/C Monitor name correction

## Cause and scope

The shared Engine projection already supplies identity.observedHostname and observedHostnameHistorical. The Monitor list model used only the primary network hostname and registered friendlyName; its detail view could show the projected name while its list still showed Unknown device.

The correction consumes the Engine-projected hostname for unconfirmed, nonconflicting rows. User-confirmed names keep precedence. An explicitly empty Engine projection remains Unknown; primary evidence must not override a conflict/expiry decision. Older payloads without that field retain the existing primary-name fallback. No Monitor router discovery, TTL inference, identity registry, binding or classifier is introduced.

The view-only nameHistorical field preserves the Engine marker. Zero-TTL previous observations are visibly labelled in list, details and diagnostic text. New snapshots clear expired names. IdentityState, DeviceId, category, DNS attribution/counts, presence and coverage are unchanged. An observed name never asserts a registered identity or online state.

## Validation

96 tests pass natively on Linux with GTK, including six new model groups and two new GTK groups. On Windows, 96 discovered with 26 platform/GUI skips; these totals overlap. The new model tests fail against the unchanged prior model (two methods: one assertion failure and two subtest missing-field errors), demonstrating the regression before the correction.

Coverage includes current/historical projected names, raw TTL preservation, zero-DNS LAN devices, user alias precedence, empty/conflicting/expired names, changed observation IDs, mixed DNS identity, invalid history markers, legacy fallback, list/detail rendering and selection retention. GTK tests use synthetic fixtures and mocked service control. Production data are not test fixtures.

## Release boundary

The correction source is commit 781aa6f6eb3b2b1db50a8568a616dea7f22973d5. Its separate Monitor-only package 0.4.2+p3c.781aa6f6eb3b was subsequently installed under explicit authorization with verified rollback inputs and a controlled GUI restart. Engine and WPF release artifacts remain unchanged. Original release artifacts and manifest were not edited.

Isolated correction and scoped production Device/DNS acceptance: PASS. The topology's explicit history marker remains open. See [scoped live acceptance](P3C-LIVE-ACCEPTANCE.md) for the distinct validator, role, scheduled-policy and residual results. Documentation updates do not change the correction package's source identity. Full P3/C is REVISE; no P4–P9 implementation or Orchestrator activation is included.
