# HostsGuardian development

This file applies to the current worktree and its descendants. Work directly in this checkout using the project's ordinary Git and .NET commands.

- Preserve unrelated working-tree changes. Confirm the component and scope of a change before editing.
- Use the RC.2 projects referenced by the root solution. Build affected projects and run the relevant tests.
- Preserve the product's authentication and RBAC checks, DNS and policy enforcement, API boundaries and data privacy. Use isolated fixtures for tests that write configuration or policy. Keep credentials, user data and production configuration out of source and test artifacts.
- Obtain explicit authorization for production deployment, service changes, pushes and merges.
- The retired Development Orchestrator and its historical documentation are retained for reference. It is inactive and does not participate in normal development. Reactivation requires a new, explicit user instruction.

## Direct commands from the worktree

```powershell
dotnet build rc2/source/HostsGuardian.Wpf/HostsGuardian.DesignPrototype.csproj
dotnet build rc2/source/HostsGuardian.DnsEngine/HostsGuardian.DnsEngine.csproj
dotnet run --project rc2/source/HostsGuardian.RegressionTests/HostsGuardian.RegressionTests.csproj -- --fingerprint-tests
```
