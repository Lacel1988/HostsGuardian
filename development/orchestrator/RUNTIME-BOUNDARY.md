# HostsGuardian protected runtime source

The Windows runtime migration package uses these source files and the modules under
`orchestrator/`. Packaging replaces `@HG_WINDOWS_MACHINE_SID@` with the reviewed
local machine SID prefix and `@HG_PRIMARY_PARENT@` with the reviewed parent of the
primary checkout. These bindings and the approval records belong to the local
deployment package. Unbound templates do not authorize a Windows runtime launch.

Keep the package manifest, Git dependencies, machine-local policy, fixture evidence
and authentication material out of Git. Verify the local package against the
published source before reviewing its exact SHA-256 and authorizing installation.
