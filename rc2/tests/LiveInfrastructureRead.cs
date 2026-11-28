using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;

/// <summary>Temporary, HTTPS-only Linux diagnostic. Uses real network observations and no production files.</summary>
internal static class LiveInfrastructureRead
{
    internal static async Task Run(string directory, string[] addresses)
    {
        if (addresses.Length is < 1 or > 16 || addresses.Any(a => !IPAddress.TryParse(a, out _)))
            throw new ArgumentException("Supply up to 16 addresses for the report");
        if (!OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        if (Directory.Exists(directory)) throw new IOException("Diagnostic directory must be new");
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var users = new UserDirectory(Path.Combine(directory, "users.json"));
        users.InitializeAdmin(password);
        var management = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=local infrastructure diagnostic", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var endpoint = new TcpListener(IPAddress.Loopback, 0);
        endpoint.Start();
        var port = ((IPEndPoint)endpoint.LocalEndpoint).Port;
        endpoint.Stop();
        var config = new EngineConfig
        {
            ApiBindIp = "127.0.0.1", ApiPort = port, DnsListenPort = 53053,
            CredentialPath = Path.Combine(directory, "management"),
            CertificatePath = Path.Combine(directory, "cert.pem"),
            CertificateKeyPath = Path.Combine(directory, "key.pem"),
            PolicyFilePath = Path.Combine(directory, "diagnostic-policy.json")
        };
        File.WriteAllText(config.CredentialPath, management);
        File.WriteAllText(config.CertificatePath, cert.ExportCertificatePem());
        File.WriteAllText(config.CertificateKeyPath, key.ExportPkcs8PrivateKeyPem());
        var settings = EngineSettings.FromConfig(config);
        var rules = new RuleStore("live-router-diagnostic");
        await using var dns = new DnsProxyServer(rules, settings);
        var policy = new PolicyApplicationService(rules, new PolicyPersistence(config.PolicyFilePath), dns.PolicyState);
        await using var api = new ApiServer(policy, settings, dns.RuntimeStatus, users: users);
        await api.StartAsync(stop.Token);
        var pinned = Convert.ToBase64String(cert.RawData);
        using var https = new HttpClient(new HttpClientHandler
        {
            UseProxy = false, AllowAutoRedirect = false, UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, errors) => ManagementSecurity.ValidateCertificate(peer, pinned, errors)
        }) { BaseAddress = new Uri($"https://127.0.0.1:{port}") };
        var session = await users.Login("admin", password, stop.Token);
        https.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", management);
        https.DefaultRequestHeaders.Add(UserDirectory.SessionHeader, session.SessionToken);
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var monitor = api.Infrastructure.MonitorAsync(dns.RequestProcessor.Bindings, stop.Token, refreshMulticast: _ =>
        {
            completed.TrySetResult();
            return Task.CompletedTask;
        });
        try
        {
            await completed.Task.WaitAsync(stop.Token);
            using var infra = JsonDocument.Parse(await https.GetStringAsync("/v3/infrastructure", stop.Token));
            using var discovery = JsonDocument.Parse(await https.GetStringAsync("/v2/discovery", stop.Token));
            var output = from address in addresses
                let row = discovery.RootElement.EnumerateArray().FirstOrDefault(d =>
                    d.GetProperty("evidence").EnumerateArray().Any(e => e.GetProperty("address").GetString() == address))
                select new { address, observed = row.ValueKind == JsonValueKind.Object,
                    hostname = row.ValueKind == JsonValueKind.Object ? row.GetProperty("identity").GetProperty("observedHostname").GetString() : null,
                    historical = row.ValueKind == JsonValueKind.Object && row.GetProperty("identity").GetProperty("observedHostnameHistorical").GetBoolean(),
                    macObserved = row.ValueKind == JsonValueKind.Object && row.GetProperty("evidence").EnumerateArray()
                        .Any(e => e.GetProperty("address").GetString() == address && e.GetProperty("mac").GetString()?.Length > 0) };
            Console.WriteLine(JsonSerializer.Serialize(new { api = "pinned HTTPS with temporary Admin",
                infrastructure = infra.RootElement.GetProperty("discoveryState").GetString(), devices = output }));
        }
        finally { stop.Cancel(); await monitor; }
    }
}
