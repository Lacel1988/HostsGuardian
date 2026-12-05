using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;

internal static class EngineStage1Tests
{
    private const string Blocked = "blocked.stage1.invalid";
    private const string Allowed = "allowed.stage1.invalid";
    private const string Negative = "negative.stage1.invalid";
    private const string Timeout = "timeout.stage1.invalid";
    private const string Retry = "retry.stage1.invalid";
    private const string Truncated = "truncated.stage1.invalid";
    private const string DeviceOnly = "device.stage1.invalid";
    private static readonly Guid Device = Guid.Parse("36f9fac0-905f-442f-8ee8-ff9ba199a346");
    private static readonly Guid OtherDevice = Guid.Parse("266fa9c1-599c-4c87-8159-c523a2cf2838");
    private static readonly byte[] Answer = [192, 0, 2, 42];
    private static readonly byte[] Sinkhole = [0, 0, 0, 0];
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    internal static async Task RunAsync(string artifacts, string engine)
    {
        artifacts = Path.GetFullPath(artifacts);
        engine = Path.GetFullPath(engine);
        Check(Directory.Exists(artifacts) && File.Exists(engine), "Build output and artifact directory are required");
        var root = Path.Combine(artifacts, "stage1-" + Guid.NewGuid().ToString("N"));
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(root);
        else Directory.CreateDirectory(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try { await RunFixtureAsync(root, artifacts, engine); }
        finally
        {
            Check(Path.GetDirectoryName(Path.GetFullPath(root)) == artifacts &&
                (File.GetAttributes(root) & FileAttributes.ReparsePoint) == 0, "Unsafe fixture cleanup path");
            Directory.Delete(root, recursive: true);
        }
    }

    private static async Task RunFixtureAsync(string root, string artifacts, string engine)
    {
        string FileAt(string name) => Path.Combine(root, "stage1-" + name);
        var policyPath = FileAt("policy.json");
        var policy = PolicyCanonicalization.Canonicalize(new FullDnsPolicy(4, [Blocked],
            [new(Device, "Fixture endpoint", "02:00:00:00:00:11", "fixture", "Synthetic"),
             new(OtherDevice, "Fixture control", "02:00:00:00:00:12", "fixture", "Synthetic")],
            [new(Device, DeviceOnly, DeviceDomainRuleState.Block)]));
        new PolicyPersistence(policyPath).Commit(new(1, [Blocked]) { Policy = policy }, false);
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var usersPath = FileAt("users.json");
        using (var users = new UserDirectory(usersPath)) users.InitializeAdmin(password);
        var tokenFile = FileAt("management-token");
        var keyFile = FileAt("private-key.pem");
        WritePrivate(tokenFile, token);
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Stage 1 Loopback Fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        var certFile = FileAt("certificate.pem");
        WritePrivate(certFile, certificate.ExportCertificatePem());
        WritePrivate(keyFile, key.ExportPkcs8PrivateKeyPem());
        using var http = Client(certificate);
        using var untrustedHttp = new HttpClient(new HttpClientHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(4) };
        await using var upstream = new FixtureResolver();
        var cases = new List<object>();
        var measurements = new List<object>();
        var lifecycle = new List<object>();
        var (dnsPort, apiPort) = Ports(upstream.Port);
        var origin = new Uri($"https://127.0.0.1:{apiPort}");
        http.BaseAddress = untrustedHttp.BaseAddress = origin;
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var ct = deadline.Token;
        var statePath = FileAt("status.json");
        var hashBefore = Hash(policyPath);
        string firstInstance;
        string firstSession;
        string hashAfter;

        FixtureProcess Start(string name, IPAddress address, int? upstreamPort = null) =>
            new(engine, root, artifacts, name, address, dnsPort, apiPort, upstreamPort ?? upstream.Port);
        void Pass(string name) { cases.Add(new { name, result = "PASS" }); Console.WriteLine("PASS " + name); }

        async Task<string> Login(string username, string role)
        {
            var result = await Send(http, "/v1/auth/login", token, null, new { username, password }, 200, ct);
            Check(result.GetProperty("role").GetString() == role, "Login role mismatch");
            var session = result.GetProperty("sessionToken").GetString() ?? throw new InvalidOperationException("No session");
            var read = await Send(http, "/v1/auth/session", token, session, null, 200, ct);
            Check(read.GetProperty("authenticated").GetBoolean() && read.GetProperty("role").GetString() == role, "Session role mismatch");
            return session;
        }

        async Task Dns(IPAddress address, bool tcp, string name, ushort qtype, int rcode, byte[]? answer, int ttl,
            bool record = true)
        {
            var query = Query(name, qtype);
            var reply = await Exchange(address, dnsPort, tcp, query, ct);
            ValidateReply(query, reply, rcode, answer, ttl);
            if (record) cases.Add(new { family = address.AddressFamily.ToString(), transport = tcp ? "TCP" : "UDP",
                name, qtype, rcode, answer, responseHex = Convert.ToHexString(reply) });
        }

        async Task Measure(FixtureProcess process, IPAddress address, bool tcp, string session, bool recover = false)
        {
            const int sampleCount = 1000;
            var before = await Diagnostics(http, token, session, ct);
            var samples = new double[sampleCount];
            var query = Query(recover ? Truncated : Allowed, 1);
            process.Process.Refresh();
            var cpuStart = process.Process.TotalProcessorTime;
            var interval = Stopwatch.StartNew();
            for (var i = 0; i < 50; i++) ValidateReply(query, await Exchange(address, dnsPort, tcp, query, ct), 0, Answer, 60);
            for (var i = 0; i < samples.Length; i++)
            {
                var start = Stopwatch.GetTimestamp();
                var reply = await Exchange(address, dnsPort, tcp, query, ct);
                samples[i] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                ValidateReply(query, reply, 0, Answer, 60);
            }
            Array.Sort(samples);
            process.Process.Refresh();
            var cpuMs = (process.Process.TotalProcessorTime - cpuStart).TotalMilliseconds;
            var elapsedMs = interval.Elapsed.TotalMilliseconds;
            var after = await Diagnostics(http, token, session, ct);
            var errors = after.Counters.Failed - before.Counters.Failed;
            var timeouts = after.Counters.UpstreamTimeouts - before.Counters.UpstreamTimeouts;
            var drops = after.Counters.CapacityDropped - before.Counters.CapacityDropped;
            var recoveries = after.UpstreamTcpRecovery!.Succeeded - before.UpstreamTcpRecovery!.Succeeded;
            Check(recoveries == (recover ? sampleCount + 50 : 0) && after.UpstreamTcpRecovery.Active == 0,
                "Unexpected TCP recovery count or outstanding connection");
            Check(errors == 0 && timeouts == 0 && drops == 0, "Baseline observed unexpected DNS failures");
            measurements.Add(new { family = address.AddressFamily.ToString(), transport = tcp ? "TCP" : "UDP", recover,
                samples = sampleCount, warmup = 50, p50Ms = samples[499], p95Ms = samples[949], p99Ms = samples[989],
                errors, timeouts, drops, recoveries, cpuMs, elapsedMs, process = process.Process.Id });
        }

        async Task CheckTopology(FixtureProcess process, string instance)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(7));
            LocalMonitorSnapshot? snapshot = null;
            do
            {
                try { snapshot = JsonSerializer.Deserialize<LocalMonitorSnapshot>(File.ReadAllBytes(statePath), Json); }
                catch (IOException) { }
                if (snapshot?.ProcessId == process.Process.Id && snapshot.Status.RuntimeState == "Running") break;
                await Task.Delay(50, timeout.Token);
            } while (true);
            Check(snapshot.Status.InstanceId == instance && snapshot.Validator is null, "Snapshot provenance mismatch");
            var topology = snapshot.Topology ?? throw new InvalidOperationException("Topology missing");
            Check(topology.Completeness?.WholeGraphUnavailable == false, "Graph unavailable");
            var nodes = topology.Nodes.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
            var networks = topology.Networks.Select(n => n.Id).ToHashSet(StringComparer.Ordinal);
            Check(nodes.Count == topology.Nodes.Length && topology.Links.All(e => nodes.Contains(e.From) && nodes.Contains(e.To)) &&
                topology.Nodes.All(n => n.NetworkId is null || networks.Contains(n.NetworkId)), "Dangling topology reference");
            Check(topology.Nodes.Any(n => n.DeviceId == Device), "Fixture identity missing in topology");
            cases.Add(new { topologyNodes = nodes.Count, topologyLinks = topology.Links.Length,
                topologyNetworks = networks.Count, validator = "Absent", snapshot.SchemaVersion });
        }

        await using (var process = Start("ipv4", IPAddress.Loopback))
        {
            var startupMs = await process.ReadyAsync(ct);
            VerifyDnsPort(IPAddress.IPv6Loopback, dnsPort);
            var resources = await IdleAsync(process.Process, ct);
            try { using var response = await untrustedHttp.GetAsync("/health", ct); throw new InvalidOperationException("Untrusted certificate accepted"); }
            catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.SecureConnectionError) { }
            await Send(http, "/health", null, null, null, 401, ct);
            await Send(http, "/health", token, null, null, 401, ct);
            firstSession = await Login("admin", "Admin");
            var initial = await ReadPolicy(http, token, firstSession, ct);
            firstInstance = initial.InstanceId;
            Check(initial.Revision == 1 && initial.Policy.GlobalBlockedDomains.SequenceEqual([Blocked]), "Initial policy mismatch");
            foreach (var role in new[] { "Operator", "Observer" })
                await Send(http, "/v1/users", token, firstSession,
                    new { name = role.ToLowerInvariant(), role, devices = role == "Operator" ? new[] { Device } : [], password }, 200, ct);
            var op = await Login("operator", "Operator");
            var observer = await Login("observer", "Observer");
            await Send(http, "/v1/users", token, op, null, 403, ct);
            await Send(http, "/v1/users", token, observer, null, 403, ct);
            var scoped = await ReadPolicy(http, token, op, ct);
            Check(scoped.Policy.Devices.Select(d => d.DeviceId).SequenceEqual([Device]) &&
                scoped.Policy.GlobalBlockedDomains.IsEmpty && scoped.Policy.Overrides.All(o => o.DeviceId == Device),
                "Operator readback leaked policy outside the assigned device");
            await Send(http, "/v2/diagnostics", token, op, null, 403, ct);
            await ReadPolicy(http, token, observer, ct);
            await Send(http, "/v2/discovery/refresh", token, firstSession, new { }, 404, ct);
            await Send(http, "/v2/bindings/replace", token, firstSession, new { }, 404, ct);
            await Send(http, "/v1/analyst", token, firstSession, new { }, 404, ct);
            Pass("HTTPS trust, authentication, sessions and isolated endpoint boundaries");

            var beforeBlocked = upstream.Count(Blocked);
            foreach (var tcp in new[] { false, true })
            {
                await Dns(IPAddress.Loopback, tcp, Allowed, 1, 0, Answer, 60);
                await Dns(IPAddress.Loopback, tcp, Blocked, 1, 0, Sinkhole, 60);
                await Dns(IPAddress.Loopback, tcp, Blocked, 28, 0, null, 0);
                await Dns(IPAddress.Loopback, tcp, Negative, 1, 3, null, 0);
                await Dns(IPAddress.Loopback, tcp, DeviceOnly, 1, 0, Answer, 60);
            }
            Check(upstream.Count(Blocked) == beforeBlocked, "Blocked query reached upstream");
            var mapped = await Send(http, "/v2/bindings", token, firstSession, null, 200, ct);
            Check(mapped.GetProperty("observations").GetArrayLength() == 0, "Unexpected binding without Validator");
            var decision = await Send(http, $"/v2/effective-policy?address=127.0.0.1&domain={DeviceOnly}", token, firstSession, null, 200, ct);
            Check(decision.GetProperty("deviceId").ValueKind == JsonValueKind.Null &&
                decision.GetProperty("identityState").GetString() == "Unknown" && !decision.GetProperty("blocked").GetBoolean(),
                "Absent Validator did not fall back to global policy");
            Pass("IPv4 UDP/TCP contents and absent Validator fallback");

            var forbidden = new FullPolicyReplace(1, initial.Policy, firstInstance);
            await Send(http, "/v2/policy/replace", token, observer, forbidden, 403, ct);
            var global = new { expectedInstanceId = firstInstance, expectedRevision = 1, domain = Blocked, blocked = false };
            await Send(http, "/v1/access/global-rule", token, op, global, 403, ct);
            await Send(http, "/v1/access/global-rule", token, observer, global, 403, ct);
            object DeviceRule(Guid id) => new { expectedInstanceId = firstInstance, expectedRevision = 1,
                deviceId = id, domain = "operator.stage1.invalid", state = "Block" };
            await Send(http, "/v1/access/device-rule", token, op, DeviceRule(OtherDevice), 403, ct);
            Check(Hash(policyPath) == hashBefore, "Denied write changed the policy file");
            await Send(http, "/v1/access/device-rule", token, op, DeviceRule(Device), 200, ct);
            var conflict = await Send(http, "/v1/access/global-rule", token, firstSession, global, 409, ct);
            Check(conflict.GetProperty("category").GetString() == "RevisionConflict", "Stale CAS not rejected");
            var update = await Send(http, "/v1/access/global-rule", token, firstSession, global with { expectedRevision = 2 }, 200, ct);
            Check(update.GetProperty("revision").GetInt64() == 3, "Admin CAS revision mismatch");
            var next = await ReadPolicy(http, token, firstSession, ct);
            Check(next.Revision == 3 && next.Policy.GlobalBlockedDomains.IsEmpty &&
                next.Policy.Overrides.Any(o => o.DeviceId == Device && o.Domain == "operator.stage1.invalid"), "CAS readback mismatch");
            hashAfter = Hash(policyPath);
            Check(hashAfter != hashBefore && new PolicyPersistence(policyPath).Load().Policy?.Revision == 3, "Policy commit not persisted");
            await Dns(IPAddress.Loopback, false, Blocked, 1, 0, Answer, 60);
            Pass("Admin and scoped Operator CAS, Observer denial, committed readback and global unblock");

            await Dns(IPAddress.Loopback, false, Timeout, 1, 2, null, 0);
            await Dns(IPAddress.Loopback, false, Retry, 1, 0, Answer, 60);
            foreach (var tcp in new[] { false, true })
                await Dns(IPAddress.Loopback, tcp, Truncated, 1, 0, Answer, 60);
            Check(upstream.Count(Timeout) == 2 && upstream.Count(Retry) == 2 && upstream.Count(Truncated) == 2 &&
                upstream.TcpConnections == 2, "Unexpected retry or upstream TCP behavior");
            await RejectMalformed(IPAddress.Loopback, dnsPort, ct);
            var diagnostic = await Diagnostics(http, token, firstSession, ct);
            Check(diagnostic.InstanceId == firstInstance && diagnostic.Counters.UpstreamTimeouts == 3 &&
                diagnostic.Counters.UpstreamRetries == 2 && diagnostic.Counters.Servfail == 1 &&
                diagnostic.Counters.Rejected == 2 && diagnostic.Counters.CapacityDropped == 0, "Diagnostic counters mismatch");
            Check(diagnostic.UpstreamTcpRecovery is { UdpTruncated: 2, Attempts: 2, Succeeded: 2, Active: 0 },
                "HTTPS recovery telemetry mismatch");
            cases.Add(new { failureCounters = diagnostic.Counters, upstreamTcpConnections = upstream.TcpConnections,
                tcpRecovery = diagnostic.UpstreamTcpRecovery });
            await CheckTopology(process, firstInstance);
            Pass("Timeout/retry, upstream TCP recovery, malformed DNS and topology/diagnostics");

            await Measure(process, IPAddress.Loopback, false, firstSession);
            await Measure(process, IPAddress.Loopback, false, firstSession, recover: true);
            await Measure(process, IPAddress.Loopback, true, firstSession);
            lifecycle.Add(new { name = "ipv4", startupMs, resources, shutdown = await process.StopAsync(ct) });
        }
        VerifyReleased(IPAddress.Loopback, dnsPort, apiPort);
        Check(Hash(policyPath) == hashAfter, "Shutdown changed persisted policy");

        await using (var process = Start("ipv6", IPAddress.IPv6Loopback))
        {
            var startupMs = await process.ReadyAsync(ct);
            VerifyDnsPort(IPAddress.Loopback, dnsPort);
            var resources = await IdleAsync(process.Process, ct);
            await Send(http, "/health", token, firstSession, null, 401, ct);
            var admin = await Login("admin", "Admin");
            var restored = await ReadPolicy(http, token, admin, ct);
            Check(restored.InstanceId != firstInstance && restored.Revision == 3 && restored.Policy.GlobalBlockedDomains.IsEmpty &&
                Hash(policyPath) == hashAfter, "Policy/instance state on restart");
            var stale = await Send(http, "/v2/policy/replace", token, admin, new FullPolicyReplace(3, restored.Policy, firstInstance), 409, ct);
            Check(stale.GetProperty("category").GetString() == "InstanceConflict", "Prior instance CAS was accepted");
            await Send(http, "/v1/access/global-rule", token, admin,
                new { expectedInstanceId = restored.InstanceId, expectedRevision = 3, domain = Blocked, blocked = true }, 200, ct);
            foreach (var tcp in new[] { false, true })
            {
                await Dns(IPAddress.IPv6Loopback, tcp, Allowed, 1, 0, Answer, 60);
                await Dns(IPAddress.IPv6Loopback, tcp, Blocked, 1, 0, Sinkhole, 60);
                await Dns(IPAddress.IPv6Loopback, tcp, Blocked, 28, 0, null, 0);
                await Dns(IPAddress.IPv6Loopback, tcp, Negative, 1, 3, null, 0);
            }
            var status = await Send(http, "/dns/status", token, admin, null, 200, ct);
            Check(status.GetProperty("ipv6UdpState").GetString() == "Listening" &&
                status.GetProperty("ipv6TcpState").GetString() == "Listening", "Incorrect IPv6 status");
            var decision = await Send(http, $"/v2/effective-policy?address=::1&domain={DeviceOnly}", token, admin, null, 200, ct);
            Check(decision.GetProperty("identityState").GetString() == "UnsupportedAddressFamily", "IPv6 binding was implied");
            await Measure(process, IPAddress.IPv6Loopback, false, admin);
            await Measure(process, IPAddress.IPv6Loopback, true, admin);
            lifecycle.Add(new { name = "ipv6", startupMs, resources, shutdown = await process.StopAsync(ct) });
        }
        VerifyReleased(IPAddress.IPv6Loopback, dnsPort, apiPort);
        Pass("IPv6 UDP/TCP contents, restart invalidates sessions/CAS, and ports are released");

        await using (var process = Start("resolver-loop", IPAddress.Loopback, dnsPort))
            await process.RefusedAsync("upstream must use a separate loopback port", ct);
        VerifyReleased(IPAddress.Loopback, dnsPort, apiPort);
        using (var occupied = BoundSocket(IPAddress.Loopback, dnsPort, false))
        {
            await using var process = Start("occupied-udp", IPAddress.Loopback);
            await process.RefusedAsync("Startup or lifetime failed", ct);
        }
        using (var occupied = BoundSocket(IPAddress.Loopback, dnsPort, true))
        {
            await using var process = Start("occupied-tcp", IPAddress.Loopback);
            await process.RefusedAsync("Startup or lifetime failed", ct);
        }
        using (var occupied = BoundSocket(IPAddress.Loopback, apiPort, true))
        {
            await using var process = Start("occupied-https", IPAddress.Loopback);
            await process.ReadyAsync(ct, degraded: true);
            await Dns(IPAddress.Loopback, false, Blocked, 1, 0, Sinkhole, 60);
            await process.StopAsync(ct);
        }
        VerifyReleased(IPAddress.Loopback, dnsPort, apiPort);
        Pass("Self-resolver and UDP/TCP port conflicts are refused without orphan listeners");

        var policyCopy = policyPath + ".backup";
        File.Move(policyPath, policyCopy);
        await using (var process = Start("missing-policy", IPAddress.Loopback))
            await process.RefusedAsync("policy Missing", ct);
        File.WriteAllText(policyPath, "{");
        await using (var process = Start("corrupt-policy", IPAddress.Loopback))
            await process.RefusedAsync("policy Invalid", ct);
        File.Move(policyCopy, policyPath, overwrite: true);
        await using (var locked = new FileStream(policyPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        await using (var process = Start("locked-policy", IPAddress.Loopback))
            await process.RefusedAsync("policy Unavailable", ct);
        VerifyReleased(IPAddress.Loopback, dnsPort, apiPort);

        File.Move(usersPath, usersPath + ".backup");
        await using (var process = Start("missing-users", IPAddress.Loopback))
            await process.RefusedAsync("user store is unavailable", ct);
        WritePrivate(usersPath, "{");
        await using (var process = Start("corrupt-users", IPAddress.Loopback))
            await process.RefusedAsync("user store is unavailable", ct);
        File.Move(usersPath + ".backup", usersPath, overwrite: true);
        await using (var locked = new FileStream(usersPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        await using (var process = Start("locked-users", IPAddress.Loopback))
            await process.RefusedAsync("user store is unavailable", ct);
        foreach (var (name, path, corrupt) in new[] { ("missing-credential", tokenFile, false),
            ("invalid-credential", tokenFile, true), ("missing-certificate", certFile, false),
            ("invalid-certificate", certFile, true), ("missing-private-key", keyFile, false) })
        {
            File.Move(path, path + ".backup");
            if (corrupt) WritePrivate(path, "Invalid Stage 1 fixture");
            await using (var process = Start(name, IPAddress.Loopback))
            {
                await process.ReadyAsync(ct, degraded: true);
                await Dns(IPAddress.Loopback, false, Blocked, 1, 0, Sinkhole, 60);
                using var freeHttps = BoundSocket(IPAddress.Loopback, apiPort, true);
                await process.StopAsync(ct);
            }
            File.Move(path + ".backup", path, overwrite: true);
        }
        VerifyReleased(IPAddress.Loopback, dnsPort, apiPort);
        Pass("Missing, corrupt or locked policy and users; missing or invalid management material is diagnosed");

        await File.WriteAllTextAsync(Path.Combine(artifacts, "stage1-evidence.json"),
            JsonSerializer.Serialize(new { platform = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
                engineSha256 = Hash(engine), lifecycle, measurements, cases }, new JsonSerializerOptions(Json) { WriteIndented = true }), ct);
    }

    private static HttpClient Client(X509Certificate2 certificate)
    {
        var pin = certificate.GetCertHash(HashAlgorithmName.SHA256);
        var handler = new HttpClientHandler
        {
            UseProxy = false, AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, peer, _, errors) => peer is not null &&
                (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) == 0 &&
                peer.GetCertHash(HashAlgorithmName.SHA256).SequenceEqual(pin)
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    }

    private static async Task<JsonElement> Send(HttpClient http, string path, string? token, string? session,
        object? body, int expected, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, path);
        if (body is not null) request.Content = JsonContent.Create(body);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (session is not null) request.Headers.Add(UserDirectory.SessionHeader, session);
        using var response = await http.SendAsync(request, ct);
        Check((int)response.StatusCode == expected, $"{path}: expected HTTP {expected}, got {(int)response.StatusCode}");
        var bytes = await response.Content.ReadAsByteArrayAsync(ct);
        return bytes.Length == 0 ? default : JsonSerializer.Deserialize<JsonElement>(bytes, Json);
    }

    private static async Task<EngineDiagnosticsSnapshot> Diagnostics(HttpClient http, string token, string session, CancellationToken ct) =>
        (await Send(http, "/v2/diagnostics", token, session, null, 200, ct)).Deserialize<EngineDiagnosticsSnapshot>(Json)!;
    private static async Task<FullPolicyRead> ReadPolicy(HttpClient http, string token, string session, CancellationToken ct) =>
        (await Send(http, "/v2/policy", token, session, null, 200, ct)).Deserialize<FullPolicyRead>(Json)!;

    private static async Task<object> IdleAsync(Process process, CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(3), ct);
        process.Refresh();
        var cpu = process.TotalProcessorTime;
        var start = Stopwatch.GetTimestamp();
        await Task.Delay(TimeSpan.FromSeconds(8), ct);
        process.Refresh();
        var elapsed = Stopwatch.GetElapsedTime(start).TotalSeconds;
        return new { idleSeconds = elapsed, cpuMs = (process.TotalProcessorTime - cpu).TotalMilliseconds,
            cpuPercentOfOneCore = (process.TotalProcessorTime - cpu).TotalSeconds / elapsed * 100,
            workingSetBytes = process.WorkingSet64 };
    }

    private static byte[] Query(string name, ushort type)
    {
        var query = new List<byte> { 0x5a, 0x19, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in name.Split('.'))
        {
            query.Add((byte)label.Length);
            query.AddRange(Encoding.ASCII.GetBytes(label));
        }
        query.AddRange([0, (byte)(type >> 8), (byte)type, 0, 1]);
        return query.ToArray();
    }

    private static byte[] Response(byte[] query, int rcode, byte[]? answer, bool truncated = false)
    {
        var bytes = new byte[query.Length + (answer is null ? 0 : 16)];
        query.CopyTo(bytes, 0);
        bytes[2] = truncated ? (byte)0x83 : (byte)0x81;
        bytes[3] = (byte)(0x80 | rcode);
        if (answer is not null)
        {
            bytes[7] = 1;
            new byte[] { 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 }.CopyTo(bytes, query.Length);
            answer.CopyTo(bytes, query.Length + 12);
        }
        return bytes;
    }

    private static void ValidateReply(byte[] query, byte[] reply, int rcode, byte[]? answer, int ttl)
    {
        Check(reply.Length == query.Length + (answer is null ? 0 : 16) &&
            reply.AsSpan(0, 2).SequenceEqual(query.AsSpan(0, 2)) && reply[2] == 0x81 && reply[3] == (0x80 | rcode) &&
            reply.AsSpan(4, 8).SequenceEqual(new byte[] { 0, 1, 0, answer is null ? (byte)0 : (byte)1, 0, 0, 0, 0 }) &&
            reply.AsSpan(12, query.Length - 12).SequenceEqual(query.AsSpan(12)), "DNS header/question or section lengths differ");
        if (answer is not null)
        {
            var record = reply.AsSpan(query.Length);
            Check(record[..6].SequenceEqual(new byte[] { 0xc0, 0x0c, 0, 1, 0, 1 }) &&
                BinaryPrimitives.ReadInt32BigEndian(record[6..10]) == ttl &&
                BinaryPrimitives.ReadUInt16BigEndian(record[10..12]) == answer.Length && record[12..].SequenceEqual(answer),
                "DNS answer type, TTL or RDATA differs");
        }
    }

    private static async Task<byte[]> Exchange(IPAddress address, int port, bool tcp, byte[] query, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(3));
        var to = new IPEndPoint(address, port);
        if (!tcp)
        {
            using var client = new UdpClient(address.AddressFamily);
            client.Connect(to);
            await client.SendAsync(query.AsMemory(), deadline.Token);
            return (await client.ReceiveAsync(deadline.Token)).Buffer;
        }
        using var connection = new TcpClient(address.AddressFamily);
        await connection.ConnectAsync(address, port, deadline.Token);
        var stream = connection.GetStream();
        await TcpDnsFraming.WriteAsync(stream, query, deadline.Token);
        return await TcpDnsFraming.ReadAsync(stream, deadline.Token) ?? throw new IOException("Missing TCP DNS answer");
    }

    private static async Task RejectMalformed(IPAddress address, int port, CancellationToken ct)
    {
        var noQuestion = new byte[] { 0x5a, 0x19, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        using var udp = new UdpClient(address.AddressFamily);
        udp.Connect(address, port);
        await udp.SendAsync(noQuestion.AsMemory(), ct);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(300);
        try { _ = await udp.ReceiveAsync(deadline.Token); throw new InvalidOperationException("Invalid UDP question received an answer"); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        using var tcp = new TcpClient(address.AddressFamily);
        await tcp.ConnectAsync(address, port, ct);
        await TcpDnsFraming.WriteAsync(tcp.GetStream(), noQuestion, ct);
        Check(await TcpDnsFraming.ReadAsync(tcp.GetStream(), ct) is null, "Invalid TCP question received an answer");
    }

    private static Socket BoundSocket(IPAddress address, int port, bool tcp)
    {
        var socket = new Socket(address.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
            tcp ? ProtocolType.Tcp : ProtocolType.Udp) { ExclusiveAddressUse = true };
        try
        {
            socket.Bind(new IPEndPoint(address, port));
            if (tcp) socket.Listen(8);
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    private static (int Dns, int Https) Ports(int upstream)
    {
        for (var n = 0; n < 20; n++)
        {
            using var dns = BoundSocket(IPAddress.Loopback, 0, true);
            using var https = BoundSocket(IPAddress.Loopback, 0, true);
            var port = ((IPEndPoint)dns.LocalEndPoint!).Port;
            if (port == upstream) continue;
            try
            {
                using var v4 = BoundSocket(IPAddress.Loopback, port, false);
                using var v6 = BoundSocket(IPAddress.IPv6Loopback, port, false);
                using var v6Tcp = BoundSocket(IPAddress.IPv6Loopback, port, true);
                return (port, ((IPEndPoint)https.LocalEndPoint!).Port);
            }
            catch (SocketException ex) when (IsPortUnavailable(ex)) { }
        }
        throw new IOException("Could not allocate a loopback fixture port");
    }

    private static void VerifyReleased(IPAddress address, int dnsPort, int apiPort)
    {
        VerifyDnsPort(address, dnsPort);
        using var https = BoundSocket(IPAddress.Loopback, apiPort, true);
    }

    private static void VerifyDnsPort(IPAddress address, int port)
    {
        using var udp = BoundSocket(address, port, false);
        using var tcp = BoundSocket(address, port, true);
    }

    private static bool IsPortUnavailable(SocketException exception) =>
        exception.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied;

    private static void WritePrivate(string path, string value)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var writer = new StreamWriter(new FileStream(path, options));
        writer.Write(value);
    }

    private static string Hash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));
    private static void Check(bool condition, string message) { if (!condition) throw new InvalidOperationException(message); }

    private sealed class FixtureResolver : IAsyncDisposable
    {
        private readonly UdpClient udp;
        private readonly Socket tcp;
        private readonly CancellationTokenSource stop = new();
        private readonly ConcurrentDictionary<string, int> counts = new(StringComparer.Ordinal);
        private readonly Task workers;
        private int tcpConnections;
        internal int Port => ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        internal int TcpConnections => Volatile.Read(ref tcpConnections);
        internal int Count(string name) => counts.GetValueOrDefault(name);

        internal FixtureResolver()
        {
            (udp, tcp) = BindResolver();
            workers = Task.WhenAll(RunUdpAsync(), RunTcpAsync());
        }

        private static (UdpClient, Socket) BindResolver()
        {
            for (var n = 0; n < 20; n++)
            {
                var tcp = BoundSocket(IPAddress.Loopback, 0, true);
                var udp = new UdpClient(AddressFamily.InterNetwork);
                try
                {
                    udp.ExclusiveAddressUse = true;
                    udp.Client.Bind(tcp.LocalEndPoint!);
                    return (udp, tcp);
                }
                catch (SocketException ex) when (IsPortUnavailable(ex)) { udp.Dispose(); tcp.Dispose(); }
                catch { udp.Dispose(); tcp.Dispose(); throw; }
            }
            throw new IOException("Could not allocate a loopback upstream port");
        }

        private async Task RunUdpAsync()
        {
            while (!stop.IsCancellationRequested)
            {
                var packet = await udp.ReceiveAsync(stop.Token);
                if (!DnsProtocol.TryParseQuestion(packet.Buffer, out var question)) continue;
                var count = counts.AddOrUpdate(question.QName, 1, (_, value) => value + 1);
                if (question.QName == Timeout || question.QName == Retry && count == 1) continue;
                var response = question.QName switch
                {
                    Negative => Response(packet.Buffer, 3, null),
                    Truncated => Response(packet.Buffer, 0, null, truncated: true),
                    _ => Response(packet.Buffer, 0, Answer)
                };
                await udp.SendAsync(response.AsMemory(), packet.RemoteEndPoint, stop.Token);
            }
        }

        private async Task RunTcpAsync()
        {
            while (!stop.IsCancellationRequested)
            {
                using var peer = await tcp.AcceptAsync(stop.Token);
                Interlocked.Increment(ref tcpConnections);
                using var stream = new NetworkStream(peer);
                var query = await TcpDnsFraming.ReadAsync(stream, stop.Token);
                if (query is not null) await TcpDnsFraming.WriteAsync(stream, Response(query, 0, Answer), stop.Token);
            }
        }

        public async ValueTask DisposeAsync()
        {
            stop.Cancel();
            try { await workers; }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            finally { udp.Dispose(); tcp.Dispose(); stop.Dispose(); }
        }
    }

    private sealed class FixtureProcess : IAsyncDisposable
    {
        private readonly TaskCompletionSource<double> ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<double> degraded = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task output;
        private readonly Task<string> errors;
        private readonly StringBuilder transcript = new();
        private readonly string logPath;
        private readonly long started = Stopwatch.GetTimestamp();
        internal Process Process { get; }

        internal FixtureProcess(string engine, string root, string artifacts, string name, IPAddress address,
            int dnsPort, int apiPort, int upstream)
        {
            logPath = Path.Combine(artifacts, name + ".log");
            var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet")
            {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = root,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            foreach (var arg in new[] { engine, "--isolated-fixture", root, address.Equals(IPAddress.Loopback) ? "ipv4" : "ipv6",
                dnsPort.ToString(), apiPort.ToString(), upstream.ToString() }) start.ArgumentList.Add(arg);
            foreach (var key in start.Environment.Keys.Where(k =>
                k.StartsWith("HOSTSGUARDIAN_", StringComparison.OrdinalIgnoreCase) ||
                k.StartsWith("ASPNETCORE_", StringComparison.OrdinalIgnoreCase) ||
                k.Equals("CREDENTIALS_DIRECTORY", StringComparison.OrdinalIgnoreCase)).ToArray()) start.Environment.Remove(key);
            // These deliberately unusable alternatives stay local and must not affect fixture bind.
            start.Environment["HOSTSGUARDIAN_UPSTREAM_PORT"] = dnsPort.ToString();
            start.Environment["Kestrel__Endpoints__Stage1Extra__Url"] = $"http://127.0.0.1:{upstream}";
            Process = Process.Start(start) ?? throw new IOException("Engine child did not start");
            output = ReadOutputAsync();
            errors = Process.StandardError.ReadToEndAsync();
        }

        private async Task ReadOutputAsync()
        {
            while (await Process.StandardOutput.ReadLineAsync() is { } line)
            {
                transcript.AppendLine(line);
                if (line == "[INFO] [Engine] Startup complete") ready.TrySetResult(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
                if (line == "[INFO] [Engine] DNS startup complete; management unavailable (Degraded)")
                    degraded.TrySetResult(Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            }
        }

        internal async Task<double> ReadyAsync(CancellationToken ct, bool degraded = false)
        {
            var signal = degraded ? this.degraded.Task : ready.Task;
            var exit = Process.WaitForExitAsync(ct);
            var completed = await Task.WhenAny(signal, exit).WaitAsync(TimeSpan.FromSeconds(10), ct);
            if (completed == signal) return await signal;
            throw new InvalidOperationException("Engine exited before readiness: " + await errors);
        }

        internal async Task RefusedAsync(string expected, CancellationToken ct)
        {
            await Process.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(12), ct);
            Check(Process.ExitCode == 1 && (await errors).Contains(expected, StringComparison.Ordinal),
                "Unexpected refusal. Expected " + expected + ": " + await errors);
        }

        internal async Task<ShutdownSample> StopAsync(CancellationToken ct)
        {
            Process.Refresh();
            var start = Stopwatch.GetTimestamp();
            var peak = Process.PeakWorkingSet64;
            await Process.StandardInput.WriteLineAsync("stop");
            await Process.StandardInput.FlushAsync(ct);
            await Process.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(10), ct);
            await output;
            Check(Process.ExitCode == 0 && transcript.ToString().Contains("Shutdown complete", StringComparison.Ordinal),
                "Engine did not shut down cleanly");
            return new(Stopwatch.GetElapsedTime(start).TotalMilliseconds, peak);
        }

        public async ValueTask DisposeAsync()
        {
            bool forced = false;
            try
            {
                if (!Process.HasExited)
                {
                    Process.StandardInput.Close();
                    try { await Process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)); }
                    catch (TimeoutException)
                    {
                        forced = true;
                        Process.Kill();
                        await Process.WaitForExitAsync();
                    }
                }
                await output;
                await File.WriteAllTextAsync(logPath, transcript.ToString() + await errors);
            }
            finally { Process.Dispose(); }
            Check(!forced, "Engine required forced fixture cleanup");
        }
    }

    private sealed record ShutdownSample(double StopMs, long PeakWorkingSetBytes);
}
