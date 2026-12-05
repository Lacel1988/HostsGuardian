using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using HostsGuardian.DnsEngine;

internal static class UpstreamTcpRecoveryTests
{
    private const int TimeoutMs = 300;
    private const string Blocked = "blocked.recovery.invalid";
    private const string Normal = "normal.recovery.invalid";
    private const string Good = "good.recovery.invalid";
    private const string Large = "large.recovery.invalid";
    private const string Maximum = "maximum.recovery.invalid";
    private const string BadId = "id.recovery.invalid";
    private const string BadQuestion = "question.recovery.invalid";
    private const string BadOpcode = "opcode.recovery.invalid";
    private const string BadFrame = "frame.recovery.invalid";
    private const string EarlyEof = "eof.recovery.invalid";
    private const string ShortFrame = "short.recovery.invalid";
    private const string RepeatedTc = "repeat.recovery.invalid";
    private const string Refused = "refused.recovery.invalid";
    private const string Timeout = "timeout.recovery.invalid";
    private const string SlowUdp = "late-udp.recovery.invalid";
    private const string Cancel = "cancel.recovery.invalid";
    private const string Stop = "stop.recovery.invalid";
    private const string Fallback = "fallback.recovery.invalid";
    private const string WrongUdp = "wrong-udp.recovery.invalid";
    private const string UdpLarge = "udp-large.recovery.invalid";
    private static readonly byte[] ARecord = [192, 0, 2, 67];

    internal static async Task RunAsync(string artifacts)
    {
        artifacts = Path.GetFullPath(artifacts);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = limit.Token;
        var wire = new List<object>();
        await using var resolver = new Resolver();
        await using var fallback = new Resolver(fallback: true);
        await using var udpOnly = new Resolver(udpOnly: true);
        var settings = Settings(resolver.Port);
        var counters = new DnsTelemetry(settings);
        var forwarder = new UpstreamDnsForwarder(settings, new(), null, counters);

        foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            var dnsPort = FreePort(address);
            var local = settings with { DnsPort = dnsPort, FixtureDnsAddress = address };
            await using var dns = new DnsProxyServer(new RuleStore("recovery-loopback"), local);
            await using var tcp = new TcpDnsServer(local, dns.RequestProcessor, dns.RuntimeStatus);
            dns.PolicyState.Publish(new("Restored", true, 1, 1, false, "", "")
                { Policy = HostsGuardian.Core.Models.FullDnsPolicy.Empty with { GlobalBlockedDomains = [Blocked] } });
            await dns.StartAsync(ct);
            await tcp.StartAsync(ct);
            var endpoint = new IPEndPoint(address, dnsPort);

            async Task Expect(string label, string name, bool overTcp, byte[] request, byte[] expected)
            {
                var response = await ExchangeAsync(endpoint, overTcp, request, ct);
                Check(response.SequenceEqual(expected), $"{label} did not return the expected full DNS bytes");
                wire.Add(new { family = address.AddressFamily.ToString(), label, name, tcp = overTcp,
                    bytes = response.Length, sha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(response)) });
            }

            foreach (var overTcp in new[] { false, true })
            {
                var normal = Query(Normal);
                await Expect("normal UDP upstream", Normal, overTcp, normal, AResponse(normal, ARecord));
                var good = Query(Good);
                await Expect("split TCP prefix and body", Good, overTcp, good, AResponse(good, ARecord));
                var block = Query(Blocked);
                await Expect("local block", Blocked, overTcp, block, AResponse(block, [0, 0, 0, 0]));
            }

            var classic = Query(Large, 16);
            var edns = Query(Large, 16, 1232);
            var smallEdns = Query(Large, 16, 128);
            var maximumUdp = Query(Maximum, 16, ushort.MaxValue);
            await Expect("classic 512 truncation", Large, false, classic, TruncatedReply(classic));
            await Expect("classic client TCP retry", Large, true, classic, TxtResponse(classic, 900));
            await Expect("EDNS full answer", Large, false, edns, TxtResponse(edns, 900));
            await Expect("EDNS floor and OPT", Large, false, smallEdns, TruncatedReply(smallEdns, includeOpt: true));
            await Expect("EDNS local ceiling", Maximum, false, maximumUdp, TruncatedReply(maximumUdp, includeOpt: true));
            var maximum = Query(Maximum, 16);
            await Expect("65,535-byte framed answer", Maximum, true, maximum, TxtResponse(maximum, ushort.MaxValue));
            var directLarge = Query(UdpLarge, 16);
            await Expect("large non-TC UDP upstream", UdpLarge, false, directLarge, TruncatedReply(directLarge));
            Check(dns.Telemetry.UpstreamTcpRecovery() is { Succeeded: 8, Active: 0 } &&
                dns.Telemetry.Counters().CapacityDropped == 0, "Downstream recovery counters or capacity mismatch");
            Check(resolver.UdpCount(Blocked) == 0 && resolver.TcpCount(Blocked) == 0,
                "Local block reached upstream");
            await tcp.StopAsync();
            await dns.StopAsync();
            VerifyPorts(endpoint);
        }
        Console.WriteLine("PASS IPv4/IPv6 UDP/TCP, classic/EDNS limits, exact DNS bytes and local policy");

        foreach (var name in new[] { BadId, BadQuestion, BadOpcode, BadFrame, EarlyEof, ShortFrame, RepeatedTc })
        {
            var invalid = await forwarder.ForwardAsync(Query(name), ct);
            Check(invalid is { Outcome: UpstreamOutcome.InvalidResponse, Response: null, Attempts: 1 } &&
                resolver.UdpCount(name) == 1 && resolver.TcpCount(name) == 1, "Invalid TCP response was accepted or retried");
        }
        var wrongUdp = await forwarder.ForwardAsync(Query(WrongUdp), ct);
        Check(wrongUdp is { Outcome: UpstreamOutcome.InvalidResponse, Attempts: 1 } && resolver.TcpCount(WrongUdp) == 0,
            "Uncorrelated UDP TC triggered TCP");
        // Let the OS report a refused connect even on stacks that retry a loopback SYN.
        var refused = await new UpstreamDnsForwarder(Settings(udpOnly.Port) with { UpstreamTimeoutMs = 3500 }, new(), null, counters)
            .ForwardAsync(Query(Refused), ct);
        Check(refused is { Outcome: UpstreamOutcome.TransportFailure, Attempts: 1, Response: null }, "TCP refusal was not classified");
        Console.WriteLine("PASS false correlation, short/invalid framing, early EOF, repeated TC and TCP refusal");

        var timeoutStart = Stopwatch.GetTimestamp();
        var timeout = await forwarder.ForwardAsync(Query(Timeout), ct);
        var timeoutMs = Stopwatch.GetElapsedTime(timeoutStart).TotalMilliseconds;
        Check(timeout is { Outcome: UpstreamOutcome.Timeout, Attempts: 1 } && timeoutMs is >= 250 and < 650, "TCP timeout exceeded attempt budget");
        await Until(() => resolver.Closed(Timeout), ct);

        // Make UDP consume most of the same attempt deadline before TCP starts.
        var sharedStart = Stopwatch.GetTimestamp();
        var late = await forwarder.ForwardAsync(Query(SlowUdp), ct);
        var sharedMs = Stopwatch.GetElapsedTime(sharedStart).TotalMilliseconds;
        Check(late is { Outcome: UpstreamOutcome.Timeout, Attempts: 1 } && resolver.TcpCount(SlowUdp) == 1 &&
            sharedMs is >= 250 and < 460, "TCP unexpectedly received a fresh budget");
        await Until(() => resolver.Closed(SlowUdp), ct);

        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var cancellable = new UpstreamDnsForwarder(settings with { UpstreamTimeoutMs = 2000 }, new(), null, counters);
        var pending = cancellable.ForwardAsync(Query(Cancel), cancel.Token);
        await Until(() => resolver.TcpCount(Cancel) == 1, ct);
        var cancelStart = Stopwatch.GetTimestamp();
        cancel.Cancel();
        Check(await pending is { Outcome: UpstreamOutcome.Cancelled, Attempts: 1 }, "TCP cancellation became a failure");
        await Until(() => resolver.Closed(Cancel), ct);
        var cancelMs = Stopwatch.GetElapsedTime(cancelStart).TotalMilliseconds;
        Check(cancelMs < 1000 && counters.UpstreamTcpRecovery() is { InvalidResponses: 7, TransportFailures: 1,
            Timeouts: 2, Cancelled: 1, Active: 0 }, "TCP failure or active counters mismatch");
        Check(counters.Counters() is { UpstreamTimeouts: 2, UpstreamFailures: 11 },
            "Existing timeout/failure counters changed meaning");
        Console.WriteLine("PASS TCP timeout shares the UDP deadline and cancellation closes the upstream connection");

        var fallbackSettings = settings with { UpstreamRetryCount = 1, FallbackEndpoint = new(IPAddress.Loopback, fallback.Port) };
        var fallbackCounters = new DnsTelemetry(fallbackSettings);
        var fallbackState = new UpstreamRuntimeState();
        var failover = new UpstreamDnsForwarder(fallbackSettings, fallbackState, null, fallbackCounters);
        var fallbackQuery = Query(Fallback);
        var recovered = await failover.ForwardAsync(fallbackQuery, ct);
        Check(recovered is { Outcome: UpstreamOutcome.Response, Attempts: 3, UsedFallback: true } &&
            recovered.Response!.SequenceEqual(AResponse(fallbackQuery, ARecord)) &&
            resolver.UdpCount(Fallback) == 2 && resolver.TcpCount(Fallback) == 2 &&
            fallback.UdpCount(Fallback) == 1 && fallback.TcpCount(Fallback) == 1 &&
            fallbackCounters.Counters() is { UpstreamAttempts: 3, UpstreamRetries: 2, FallbackAttempts: 1, UpstreamFailures: 2 } &&
            fallbackState.GetSnapshot() is { LastOutcome: "Response", LastRequestUsedFallback: true }, "Configured fallback order or accounting changed");
        Console.WriteLine("PASS failed recovery uses the configured primary retries and fallback endpoint");

        var shutdown = await VerifyShutdownAsync(resolver, ct);
        await VerifyPolicyAndRecoveryAsync(artifacts);
        await File.WriteAllTextAsync(Path.Combine(artifacts, "recovery-evidence.json"),
            JsonSerializer.Serialize(new { wire, timeoutMs, sharedMs, cancelMs, shutdown, failures = counters.UpstreamTcpRecovery(),
                failover = fallbackCounters.Counters() }, new JsonSerializerOptions { WriteIndented = true }), ct);
        Console.WriteLine("PASS normal and blocked traffic while recovery is pending; shutdown releases sockets and policy stays committed");
    }

    internal static async Task VerifyPolicyAndRecoveryAsync(string directory)
    {
        using var time = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        await using var resolver = new Resolver();
        var settings = Settings(resolver.Port) with { PolicyFilePath = Path.Combine(directory, "recovery-policy-" + Guid.NewGuid().ToString("N") + ".json") };
        var rules = new RuleStore("recovery-policy");
        var policy = new PolicyApplicationService(rules, new PolicyPersistence(settings.PolicyFilePath));
        try
        {
            Check(policy.Replace([Blocked]).Success, "Fixture policy commit failed");
            var before = policy.ReadPolicy();
            var bytes = File.ReadAllBytes(settings.PolicyFilePath);
            var processor = new DnsRequestProcessor(rules, settings, new UpstreamDnsForwarder(settings), policy.State);
            var good = Query(Good);
            var failure = Query(RepeatedTc);
            var block = Query(Blocked);
            Check((await processor.ProcessAsync(good, time.Token))!.SequenceEqual(AResponse(good, ARecord)), "Recovery did not return exact answer");
            Check((await processor.ProcessAsync(failure, time.Token))!.SequenceEqual(Reply(failure, 2)), "Failed recovery did not produce clean SERVFAIL");
            Check((await processor.ProcessAsync(block, time.Token))!.SequenceEqual(AResponse(block, [0, 0, 0, 0])) &&
                resolver.UdpCount(Blocked) == 0 && resolver.TcpCount(Blocked) == 0, "Recovery bypassed policy");
            Check(policy.ReadPolicy().Revision == before.Revision && File.ReadAllBytes(settings.PolicyFilePath).SequenceEqual(bytes),
                "TCP success or failure changed policy revision or bytes");
        }
        finally
        {
            File.Delete(settings.PolicyFilePath);
            File.Delete(settings.PolicyFilePath + ".audit.jsonl");
        }
    }

    private static async Task<object> VerifyShutdownAsync(Resolver resolver, CancellationToken ct)
    {
        var settings = Settings(resolver.Port) with { DnsPort = FreePort(IPAddress.Loopback),
            FixtureDnsAddress = IPAddress.Loopback, UpstreamTimeoutMs = 3000 };
        var endpoint = new IPEndPoint(IPAddress.Loopback, settings.DnsPort);
        await using var dns = new DnsProxyServer(new RuleStore("recovery-shutdown"), settings);
        dns.PolicyState.Publish(new("Restored", true, 1, 1, false, "", "")
            { Policy = HostsGuardian.Core.Models.FullDnsPolicy.Empty with { GlobalBlockedDomains = [Blocked] } });
        await dns.StartAsync(ct);
        using var client = new UdpClient(AddressFamily.InterNetwork);
        await client.SendAsync(Query(Stop).AsMemory(), endpoint, ct);
        await Until(() => resolver.TcpCount(Stop) == 1, ct);
        var timer = Stopwatch.StartNew();
        var normal = Query(Normal);
        var block = Query(Blocked);
        Check((await ExchangeAsync(endpoint, false, normal, ct)).SequenceEqual(AResponse(normal, ARecord)) &&
            (await ExchangeAsync(endpoint, false, block, ct)).SequenceEqual(AResponse(block, [0, 0, 0, 0])) &&
            dns.Telemetry.UpstreamTcpRecovery().Active == 1 && !resolver.Closed(Stop), "Slow recovery serialized unrelated DNS");
        var concurrentQueriesMs = timer.Elapsed.TotalMilliseconds;
        timer.Restart();
        await dns.StopAsync().WaitAsync(ct);
        await Until(() => resolver.Closed(Stop), ct);
        var stopMs = timer.Elapsed.TotalMilliseconds;
        Check(stopMs < 1000 && dns.ActiveRequestCount == 0 && dns.Telemetry.UpstreamTcpRecovery() is { Active: 0, Cancelled: 1 } &&
            dns.Telemetry.Counters().CapacityDropped == 0, "Shutdown did not drain TCP recovery");
        VerifyPorts(endpoint);
        return new { stopMs, concurrentQueriesMs, recovery = dns.Telemetry.UpstreamTcpRecovery() };
    }

    private static EngineSettings Settings(int upstream) => EngineSettings.FromConfig(new EngineConfig
    {
        UpstreamDnsIpv4 = "127.0.0.1", UpstreamDnsPort = upstream,
        UpstreamTimeoutMs = TimeoutMs, UpstreamRetryCount = 0, MaxConcurrentUdpRequests = 4
    });

    private static async Task<byte[]> ExchangeAsync(IPEndPoint endpoint, bool tcp, byte[] request, CancellationToken ct)
    {
        if (!tcp)
        {
            using var client = new UdpClient(endpoint.AddressFamily);
            client.Connect(endpoint);
            await client.SendAsync(request.AsMemory(), ct);
            return (await client.ReceiveAsync(ct)).Buffer;
        }
        using var connection = new TcpClient(endpoint.AddressFamily);
        await connection.ConnectAsync(endpoint.Address, endpoint.Port, ct);
        await using var stream = connection.GetStream();
        await TcpDnsFraming.WriteAsync(stream, request, ct);
        return await TcpDnsFraming.ReadAsync(stream, ct) ?? throw new IOException("Missing downstream TCP response");
    }

    private static byte[] Query(string name, ushort qtype = 1, ushort? edns = null)
    {
        var bytes = new List<byte> { 0x3e, 0x16, 1, 0, 0, 1, 0, 0, 0, 0, 0, edns.HasValue ? (byte)1 : (byte)0 };
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(Encoding.ASCII.GetBytes(label));
        }
        bytes.AddRange([0, (byte)(qtype >> 8), (byte)qtype, 0, 1]);
        if (edns is ushort payload)
            bytes.AddRange([0, 0, 41, (byte)(payload >> 8), (byte)payload, 0, 0, 0x80, 0, 0, 0]);
        return bytes.ToArray();
    }

    private static int QuestionEnd(byte[] query)
    {
        var offset = 12;
        while (query[offset] != 0) offset += query[offset] + 1;
        return offset + 5;
    }

    private static byte[] Reply(byte[] query, byte rcode = 0, int length = 0)
    {
        var end = QuestionEnd(query);
        var response = new byte[length == 0 ? end : length];
        query.AsSpan(0, end).CopyTo(response);
        response[2] = 0x81;
        response[3] = (byte)(0x80 | rcode);
        response[11] = 0;
        return response;
    }

    private static byte[] TruncatedReply(byte[] query, bool includeOpt = false)
    {
        var response = Reply(query, length: QuestionEnd(query) + (includeOpt ? 11 : 0));
        response[2] |= 2;
        if (includeOpt) AppendOpt(response);
        return response;
    }

    private static void AppendOpt(byte[] response)
    {
        response[11] = 1;
        new byte[] { 0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0 }.CopyTo(response, response.Length - 11);
    }

    private static byte[] AResponse(byte[] query, byte[] answer)
    {
        var end = QuestionEnd(query);
        var response = Reply(query, length: end + 16);
        byte[] record = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4];
        record.CopyTo(response, end);
        answer.CopyTo(response, end + record.Length);
        response[7] = 1;
        return response;
    }

    private static byte[] TxtResponse(byte[] query, int length)
    {
        var end = QuestionEnd(query);
        var response = Reply(query, length: length);
        var optBytes = query[11] == 1 ? 11 : 0;
        var size = response.Length - optBytes - end - 12;
        new byte[] { 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60 }.CopyTo(response, end);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(end + 10), checked((ushort)size));
        for (var offset = end + 12; offset < length - optBytes;)
        {
            var count = Math.Min(255, length - optBytes - offset - 1);
            response[offset++] = (byte)count;
            response.AsSpan(offset, count).Fill((byte)'t');
            offset += count;
        }
        response[7] = 1;
        if (optBytes != 0) AppendOpt(response);
        return response;
    }

    private static Socket Bind(IPEndPoint endpoint, SocketType type)
    {
        var socket = new Socket(endpoint.AddressFamily, type, type == SocketType.Dgram ? ProtocolType.Udp : ProtocolType.Tcp)
            { ExclusiveAddressUse = true };
        try { socket.Bind(endpoint); return socket; }
        catch { socket.Dispose(); throw; }
    }

    private static (Socket Tcp, Socket Udp) BindPair(IPAddress address)
    {
        for (var i = 0; i < 20; i++)
        {
            var tcp = Bind(new(address, 0), SocketType.Stream);
            try { return (tcp, Bind((IPEndPoint)tcp.LocalEndPoint!, SocketType.Dgram)); }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied) { tcp.Dispose(); }
            catch { tcp.Dispose(); throw; }
        }
        throw new IOException("Could not allocate loopback sockets");
    }

    private static int FreePort(IPAddress address)
    {
        var pair = BindPair(address);
        using var tcp = pair.Tcp;
        using var udp = pair.Udp;
        return ((IPEndPoint)tcp.LocalEndPoint!).Port;
    }

    private static void VerifyPorts(IPEndPoint endpoint)
    {
        using var udp = Bind(endpoint, SocketType.Dgram);
        using var tcp = Bind(endpoint, SocketType.Stream);
    }

    private static async Task Until(Func<bool> condition, CancellationToken ct)
    {
        while (!condition()) await Task.Delay(2, ct);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Resolver : IAsyncDisposable
    {
        private readonly CancellationTokenSource stop = new();
        private readonly UdpClient udp = new(AddressFamily.InterNetwork);
        private readonly Socket tcp;
        private readonly bool fallback;
        private readonly Task udpLoop;
        private readonly Task tcpLoop;
        private readonly List<Task> connections = [];
        private readonly ConcurrentDictionary<string, int> udpCounts = new();
        private readonly ConcurrentDictionary<string, int> tcpCounts = new();
        private readonly ConcurrentDictionary<string, bool> closed = new();
        internal int Port { get; }
        internal int UdpCount(string name) => udpCounts.GetValueOrDefault(name);
        internal int TcpCount(string name) => tcpCounts.GetValueOrDefault(name);
        internal bool Closed(string name) => closed.ContainsKey(name);

        internal Resolver(bool fallback = false, bool udpOnly = false)
        {
            this.fallback = fallback;
            var pair = BindPair(IPAddress.Loopback);
            tcp = pair.Tcp;
            Port = ((IPEndPoint)tcp.LocalEndPoint!).Port;
            udp.Client.Dispose();
            udp.Client = pair.Udp;
            udpLoop = UdpLoopAsync();
            if (udpOnly) tcpLoop = Task.CompletedTask;
            else { tcp.Listen(12); tcpLoop = TcpLoopAsync(); }
        }

        private async Task UdpLoopAsync()
        {
            while (!stop.IsCancellationRequested)
            {
                var packet = await udp.ReceiveAsync(stop.Token);
                Check(DnsProtocol.TryParseQuestion(packet.Buffer, out var query), "Fixture received an invalid query");
                udpCounts.AddOrUpdate(query.QName, 1, (_, count) => count + 1);
                if (query.QName == SlowUdp) await Task.Delay(210, stop.Token);
                var reply = query.QName switch
                {
                    Normal => AResponse(packet.Buffer, ARecord),
                    UdpLarge => TxtResponse(packet.Buffer, 900),
                    _ => TruncatedReply(packet.Buffer)
                };
                if (query.QName == WrongUdp) reply[0] ^= 1;
                await udp.SendAsync(reply.AsMemory(), packet.RemoteEndPoint, stop.Token);
            }
        }

        private async Task TcpLoopAsync()
        {
            while (!stop.IsCancellationRequested)
                connections.Add(ServeAsync(await tcp.AcceptAsync(stop.Token)));
        }

        private async Task ServeAsync(Socket socket)
        {
            using (socket)
            await using (var stream = new NetworkStream(socket))
            {
                var request = await TcpDnsFraming.ReadAsync(stream, stop.Token);
                if (request is null) return;
                Check(DnsProtocol.TryParseQuestion(request, out var query), "Fixture received an invalid TCP query");
                tcpCounts.AddOrUpdate(query.QName, 1, (_, count) => count + 1);
                try
                {
                    switch (query.QName)
                    {
                        case EarlyEof: return;
                        case BadFrame: await stream.WriteAsync(new byte[] { 0, 11 }, stop.Token); return;
                        case ShortFrame: await stream.WriteAsync(new byte[] { 0, 64, 0, 0 }, stop.Token); return;
                        case Timeout or SlowUdp or Cancel or Stop:
                            Check(await stream.ReadAsync(new byte[1], stop.Token) == 0, "Engine sent an unexpected second query");
                            return;
                    }
                    var reply = query.QName switch
                    {
                        Large => TxtResponse(request, 900),
                        Maximum => TxtResponse(request, ushort.MaxValue),
                        RepeatedTc => TruncatedReply(request),
                        _ => AResponse(request, ARecord)
                    };
                    if (query.QName == BadId || query.QName == Fallback && !fallback) reply[0] ^= 1;
                    if (query.QName == BadQuestion) reply[13] ^= 1;
                    if (query.QName == BadOpcode) reply[2] ^= 8;
                    if (query.QName == Good)
                    {
                        var prefix = new byte[] { 0, (byte)reply.Length };
                        await stream.WriteAsync(prefix.AsMemory(0, 1), stop.Token);
                        await Task.Delay(4, stop.Token);
                        await stream.WriteAsync(prefix.AsMemory(1, 1), stop.Token);
                        await stream.WriteAsync(reply.AsMemory(0, 10), stop.Token);
                        await Task.Delay(4, stop.Token);
                        await stream.WriteAsync(reply.AsMemory(10), stop.Token);
                    }
                    else await TcpDnsFraming.WriteAsync(stream, reply, stop.Token);
                }
                finally { closed[query.QName] = true; }
            }
        }

        public async ValueTask DisposeAsync()
        {
            stop.Cancel();
            try { await Task.WhenAll(udpLoop, tcpLoop); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            finally
            {
                try { await Task.WhenAll(connections); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
                finally { udp.Dispose(); tcp.Dispose(); stop.Dispose(); }
            }
        }
    }
}
