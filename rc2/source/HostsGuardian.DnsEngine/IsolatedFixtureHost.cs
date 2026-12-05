using System.Globalization;
using System.Net;
using System.Reflection;

namespace HostsGuardian.DnsEngine;

internal static class IsolatedFixtureHost
{
    internal static async Task<int> RunAsync(string[] args, CancellationTokenSource shutdown)
    {
        if (args.Length != 5 || args[1] is not ("ipv4" or "ipv6") ||
            !TryPort(args[2], out var dnsPort) || !TryPort(args[3], out var apiPort) ||
            !TryPort(args[4], out var upstreamPort) || dnsPort == apiPort)
        {
            EngineLog.Failure("Fixture", "Usage: --isolated-fixture <absolute-data-root> <ipv4|ipv6> <dns-port> <https-port> <upstream-port>");
            return 1;
        }
        if (upstreamPort == dnsPort || upstreamPort == apiPort)
        {
            EngineLog.Failure("Fixture", "The upstream must use a separate loopback port");
            return 1;
        }

        var root = ValidateRoot(args[0]);
        var settings = EngineSettings.FromConfig(new EngineConfig
        {
            DnsListenPort = dnsPort,
            EnableIpv6Dns = args[1] == "ipv6",
            ApiBindIp = "127.0.0.1",
            ApiPort = apiPort,
            UpstreamDnsIpv4 = "127.0.0.1",
            UpstreamDnsPort = upstreamPort,
            UpstreamTimeoutMs = 150,
            UpstreamRetryCount = 1,
            PolicyFilePath = FixtureFile(root, "stage1-policy.json"),
            CredentialPath = FixtureFile(root, "stage1-management-token"),
            CertificatePath = FixtureFile(root, "stage1-certificate.pem"),
            CertificateKeyPath = FixtureFile(root, "stage1-private-key.pem")
        }) with { FixtureDnsAddress = args[1] == "ipv6" ? IPAddress.IPv6Loopback : IPAddress.Loopback };

        var rules = new RuleStore(Guid.NewGuid().ToString("N")[..8]);
        await using var dns = new DnsProxyServer(rules, settings);
        var persistence = new PolicyPersistence(settings.PolicyFilePath);
        _ = FixtureFile(root, "stage1-policy.json.audit.jsonl");
        var policy = new PolicyApplicationService(rules, persistence, dns.PolicyState);
        policy.InitializeForStartup();
        var restored = dns.PolicyState.GetSnapshot();
        if (restored is not { FilteringEnabled: true, Revision: > 0 })
        {
            EngineLog.Failure("Fixture", $"Startup refused: policy {restored.RestoreState}");
            return 1;
        }

        var userPath = FixtureFile(root, "stage1-users.json");
        _ = FixtureFile(root, "stage1-users.json.lock");
        using var users = OpenUsers(userPath);
        if (users is null) return 1;

        var processor = dns.RequestProcessor;
        await using var api = new ApiServer(policy, settings, dns.RuntimeStatus, processor.Bindings,
            processor.Observations, processor.Activity, users, userAuthorizationRequired: true);
        var monitor = new LocalMonitorStatusPublisher(dns.RuntimeStatus, FixtureFile(root, "stage1-status.json"),
            () => policy.ReadFullPolicy().Policy, processor.Bindings.Read);
        var version = typeof(IsolatedFixtureHost).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        EngineLog.Information("Fixture", $"Stage 1 {version}; PID {Environment.ProcessId}; DNS {settings.FixtureDnsAddress}; Validator absent");

        if (Console.IsInputRedirected)
            _ = Task.Run(() => StopOnInputAsync(shutdown), shutdown.Token);
        var monitoring = monitor.RunAsync(shutdown.Token);
        try { return await new EngineLifetime(api, dns).RunAsync(shutdown.Token); }
        finally
        {
            shutdown.Cancel();
            await monitoring;
            monitor.PublishOnce();
        }
    }

    private static bool TryPort(string argument, out int port) =>
        int.TryParse(argument, NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is >= 1024 and <= 65535;

    private static string ValidateRoot(string argument)
    {
        if (!Path.IsPathFullyQualified(argument)) throw new ArgumentException("Fixture data root must be absolute");
        var root = new DirectoryInfo(argument);
        if (!root.Exists || !root.Name.StartsWith("stage1-", StringComparison.Ordinal) ||
            (OperatingSystem.IsWindows() && root.Root.Name.StartsWith(@"\\", StringComparison.Ordinal)))
            throw new ArgumentException("An existing local stage1-* data directory is required");
        for (var directory = root; directory is not null; directory = directory.Parent)
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Fixture data path contains a link or reparse point");
        return root.FullName;
    }

    private static string FixtureFile(string root, string name)
    {
        var path = Path.Combine(root, name);
        var file = new FileInfo(path);
        if (file.LinkTarget is not null || (file.Exists && (file.Attributes & FileAttributes.ReparsePoint) != 0))
            throw new IOException("Fixture file is linked");
        return path;
    }

    private static UserDirectory? OpenUsers(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var users = new UserDirectory(path);
                if (users.Initialized) return users;
                users.Dispose();
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
            System.Text.Json.JsonException or ArgumentException or InvalidOperationException or FormatException) { }
        EngineLog.Failure("Fixture", "Startup refused: the initialized fixture user store is unavailable");
        return null;
    }

    private static async Task StopOnInputAsync(CancellationTokenSource shutdown)
    {
        try { await Console.In.ReadLineAsync(shutdown.Token); }
        catch (OperationCanceledException) { return; }
        catch (IOException) { }
        finally
        {
            try { shutdown.Cancel(); }
            catch (ObjectDisposedException) { }
        }
    }
}
