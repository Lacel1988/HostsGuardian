# P3/C Monitor name correction

## Cause and scope

The shared Engine projection already supplies identity.observedHostname and observedHostnameHistorical. The Monitor list model used only the primary network hostname and registered friendlyName; its detail view could show the projected name while its list still showed Unknown device.

The correction consumes the Engine-projected hostname for unconfirmed, nonconflicting rows. User-confirmed names keep precedence. An explicitly empty Engine projection remains Unknown; primary evidence must not override a conflict/expiry decision. Older payloads without that field retain the existing primary-name fallback. No Monitor router discovery, TTL inference, identity registry, binding or classifier is introduced.

The view-only nameHistorical field preserves the Engine marker. Zero-TTL previous observations are visibly labelled in list, details and diagnostic text. New snapshots clear expired names. IdentityState, DeviceId, category, DNS attribution/counts, presence and coverage are unchanged. An observed name never asserts a registered identity or online state.

## Validation

96 tests pass natively on Linux with GTK, including six new model groups and two new GTK groups. On Windows, 96 discovered with 26 platform/GUI skips; these totals overlap. The new model tests fail against the unchanged prior model (two methods: one assertion failure and two subtest missing-field errors), demonstrating the regression before the correction.

Coverage includes current/historical projected names, raw TTL preservation, zero-DNS LAN devices, user alias precedence, empty/conflicting/expired names, changed observation IDs, mixed DNS identity, invalid history markers, legacy fallback, list/detail rendering and selection retention. GTK tests use synthetic fixtures and mocked service control. Production data are not test fixtures.

## Release boundary

The active P3/B Engine/WPF/Monitor release remains unchanged. A separately identified Monitor-only correction package is prepared after the source commit, with source identity and hashes kept in private release evidence. Installing it requires separate authorization and a controlled GUI restart; no Engine restart is needed for this UI correction.

Isolated correction: PASS. Installation and production acceptance of this correction: NOT EXECUTED. The ongoing live E2E acceptance, validator diagnostics, role-test and timed-policy proposals are recorded privately; they are not inferred from isolated Monitor tests. No P4–P9 implementation or Orchestrator activation is included.
