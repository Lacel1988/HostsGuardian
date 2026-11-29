using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;

internal static class InfrastructureTests
{
    private static IPAddress Ip(string address) => IPAddress.Parse(address);
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static async Task Run(Action<string, Action> test, Func<string, Func<Task>, Task> asyncTest, string fixtureRoot)
    {
        var now = new DateTimeOffset(2026, 11, 16, 12, 0, 0, TimeSpan.Zero);
        await asyncTest("shared router names reach diagnostics topology and discovery without policy identity", async () =>
        {
            var address = Ip("192.168.251.20");
            var fixtureLink = new InfrastructureLink("projection", [Ip("192.168.251.1")], [], [], [(Ip("192.168.251.2"), 24)]);
            var service = new NetworkInfrastructureDiscovery(() => [fixtureLink], new ImmediateReader(), () => now);
            var evidence = new NetworkIdentityEvidence(address.ToString(), "02:AB:00:00:00:20", "", "fixture", now)
                { Interface = "projection", NeighborState = "REACHABLE", ReadAtUtc = now };
            await service.RefreshAsync([evidence], default);
            var devices = new DeviceDnsDiagnosticsStore { ProjectLan = service.Project };
            var policy = FullDnsPolicy.Empty;
            var snapshot = devices.Snapshot(policy, "projection", 1, now, [evidence]);
            var row = snapshot.LanDevices.Single(r => r.Evidence.Any(e => e.Interface == "projection"));
            var apiRow = service.Project([row], policy, now).Single();
            Check(row.Identity == apiRow.Identity && row.Identity is {ObservedHostname: "automatic.home", ObservedHostnameHistorical: true, DeviceId: null}, "Shared snapshot lost zero-TTL name or invented binding");
            Check(row.InfrastructureHostnames.Single().DnsTtlSeconds == 0, "TTL/source lost");
            var topology = TopologyProjection.Build(policy, [row], new(0, []), now);
            Check(topology.Nodes.Any(n => n.Name == "automatic.home"), "Topology omitted the shared hostname");
            var renamedObservation = row with {ObservationDeviceId = Guid.NewGuid()};
            Check(service.Project([renamedObservation], policy, now).Single().Identity?.ObservedHostname == "automatic.home", "Name incorrectly keyed by transient observation ID");
            var registration = new DeviceRegistration(Guid.NewGuid(), "Saved alias", evidence.Mac, "fixture", "user");
            var saved = service.Project([row], policy with {Devices = [registration]}, now).Single();
            Check(saved.Identity is {FriendlyName: "Saved alias", ObservedHostname: "automatic.home"}, "Alias and observed name conflated");
            var conflict = row with {ObservationDeviceId = Guid.NewGuid(), InfrastructureHostnames = []};
            Check(service.Project([row with {InfrastructureHostnames=[]}, conflict], policy, now).All(r => r.InfrastructureHostnames.Length == 0), "Ambiguous owners inherited name");
            Check(service.Project([row with {InfrastructureHostnames=[]}], policy, now.AddMinutes(6)).Single().Identity?.ObservedHostname == "", "Expired name survived");
            // Projection must not retain the counter gate while doing metadata work.
            var entered = false;
            devices.ProjectLan = (rows, current, at) => {
                var record = Task.Run(() => { devices.Record(new(DnsTransport.Udp, "192.0.2.1", 1, at, null), null, "Unknown", "Received", at); entered=true; });
                Check(record.Wait(TimeSpan.FromSeconds(2)), "Projection held DNS counter gate");
                return service.Project(rows, current, at);
            };
            devices.Snapshot(policy, "projection", 1, now, [evidence]);
            Check(entered, "Concurrent counter write missing");
        });
        var gateway = Ip("192.168.251.1");
        var client = Ip("192.168.251.20");
        var link = new InfrastructureLink("test", [gateway], [gateway, Ip("192.168.251.3")], [gateway],
            [(Ip("192.168.251.2"), 24)]);
        test("infrastructure reports separate interfaces and roles with bounded, expiring advertisements", () =>
        {
            var second = new InfrastructureLink("test6", [Ip("fe80::1%4")], [Ip("fd00::53")], [], [(Ip("fd00::4"), 64)]);
            var service = new NetworkInfrastructureDiscovery(() => [link, second], new RouterDnsNameReader(), () => now);
            var ap = new FingerprintEvidence("192.168.251.4", "SSDP", "DeviceRole",
                "urn:schemas-upnp-org:device:WLANAccessPointDevice:1", now) { ExpiresAtUtc = now.AddSeconds(2) };
            var manufacturer = new FingerprintEvidence(ap.Address, "SSDP", "Advertised manufacturer", "Fixture", now)
                { ExpiresAtUtc = now.AddSeconds(2) };
            var snapshot = service.Snapshot(now, [ap, manufacturer]);
            Check(snapshot.Nodes.Single(n => n.Address == gateway.ToString()).Evidence.Select(e => e.Role)
                .Order().SequenceEqual(new[] { "DHCP", "DNS", "Gateway" }), "Multirole gateway was collapsed");
            Check(snapshot.Nodes.Single(n => n.Address == ap.Address).Evidence.Any(e =>
                e.Role == "Wi-Fi access point") && snapshot.Nodes.Any(n => n.Address == "fd00::53" && n.Interface == "test6"),
                "AP or IPv6 resolver missing");
            Check(service.Snapshot(now.AddSeconds(2), [ap, manufacturer]).Nodes.All(n => n.Address != ap.Address),
                "Expired advertisement remained active");
            Check(!FingerprintDiscovery.SafeLocation("http://192.168.251.4/reboot", ap.Address) &&
                !FingerprintDiscovery.SafeLocation("http://192.168.251.4/root.xml?restart=1", ap.Address), "Non-description operation accepted");
        });

        test("router PTR rejects transaction mismatch, unauthoritative, truncated and malformed names", () =>
        {
            var query = RouterDnsNameReader.Query(client);
            var valid = Reply(query, "fixture.home", 0);
            Check(query[2] == 0 && RouterDnsNameReader.Parse(query, valid) == ("fixture.home", 0u), "PTR roundtrip lost TTL");
            foreach (var index in new[] { 0, 2, valid.Length - 1 })
            {
                var changed = (byte[])valid.Clone();
                changed[index] ^= index == 2 ? (byte)4 : (byte)1;
                Check(RouterDnsNameReader.Parse(query, changed) is null, "Invalid PTR response admitted");
            }
            var truncated = (byte[])valid.Clone();
            truncated[2] |= 2;
            Check(RouterDnsNameReader.Parse(query, truncated) is null, "Truncated PTR admitted");
        });

        await asyncTest("connected UDP router adapter scopes names to the current neighbor and expires zero TTL", async () =>
        {
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            var socketPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            var adapter = new LoopbackReader(socketPort);
            InfrastructureLink[] activeLinks = [link];
            var service = new NetworkInfrastructureDiscovery(() => activeLinks, adapter, () => now);
            var serve = Respond(udp, deadline.Token);
            var evidence = new NetworkIdentityEvidence(client.ToString(), "02:AA:00:00:00:20", "", "fixture", now)
                { Interface = link.Interface, NeighborState = "REACHABLE" };
            var store = new LanObservationStore(_ => []);
            var watch = Stopwatch.StartNew();
            await service.RefreshAsync([evidence, evidence with { Address = "8.8.8.8" },
                evidence with { Address = "192.168.252.5" }, evidence with { Interface = "other" }], deadline.Token);
            await serve;
            watch.Stop();
            Check(adapter.Calls == 1, "Out-of-scope neighbor produced a query");
            var rows = store.Observe([evidence], now);
            var projected = DeviceIdentityProjection.Apply(service.Apply(rows, now), FullDnsPolicy.Empty, now).Single();
            Check(projected.Identity is { ObservedHostname: "fixture.home", DeviceId: null, ObservedHostnameHistorical: true } &&
                projected.InfrastructureHostnames.Single().DnsTtlSeconds == 0 &&
                !projected.InfrastructureHostnames.Single().IsCurrent(now), "Router reply became identity, current DNS evidence, or lost raw TTL");
            var previous = service.Apply(rows, now.AddSeconds(21)).Single();
            Check(DeviceIdentityProjection.Hostname(previous, now.AddSeconds(21)) == ("fixture.home", true),
                "Zero-TTL history was lost between the normal polling intervals");
            var native = previous with { Evidence = [evidence with { Hostname = "current.local" }] };
            Check(DeviceIdentityProjection.Hostname(native, now.AddSeconds(21)) == ("current.local", false),
                "A previous router observation overrode a fresh name");
            Check(service.Apply(rows, now.AddMinutes(5)).Single().InfrastructureHostnames.Length == 0,
                "Historical hostname survived the bounded history window");
            activeLinks = [link with { Prefixes = [(Ip("192.168.250.2"), 24)] }];
            Check(service.Apply(rows, now).Single().InfrastructureHostnames.Length == 0, "Old names survived a segment change");
            activeLinks = [link];
            var replacement = evidence with { Mac = "02:AA:00:00:00:21" };
            Check(service.Apply(store.Observe([replacement], now), now).All(r => r.InfrastructureHostnames.Length == 0),
                "Reused IP inherited the router name");
            var process = Process.GetCurrentProcess();
            var cpu = process.TotalProcessorTime;
            var allocations = GC.GetAllocatedBytesForCurrentThread();
            var projectWatch = Stopwatch.StartNew();
            var many = Enumerable.Range(0, 128).Select(i => new FingerprintEvidence($"192.168.251.{i + 10}", "SSDP",
                "DeviceRole", "urn:schemas-upnp-org:device:WLANAccessPointDevice:1", now) { ExpiresAtUtc = now.AddSeconds(5) }).ToArray();
            for (var i = 0; i < 100; i++) Check(service.Snapshot(now, many).Nodes.Length == 64, "Infrastructure node limit lost");
            Console.WriteLine($"MEASURE infrastructure fixture UDP and correlation {watch.Elapsed.TotalMilliseconds:F1} ms; " +
                $"100 projections from 128 records {projectWatch.Elapsed.TotalMilliseconds:F1} ms CPU {(process.TotalProcessorTime - cpu).TotalMilliseconds:F1} ms " +
                $"allocation {GC.GetAllocatedBytesForCurrentThread() - allocations} bytes");
        });

        await asyncTest("infrastructure monitor reads router names automatically from existing neighbors", async () =>
        {
            var router = new ImmediateReader();
            var service = new NetworkInfrastructureDiscovery(() => [link], router, () => now);
            var neighbor = new NetworkIdentityEvidence(client.ToString(), "02:AA:00:00:00:20", "", "fixture", now)
                { Interface = link.Interface, NeighborState = "REACHABLE" };
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var monitoring = service.MonitorAsync(new AddressBindingStore(), stop.Token, () => [neighbor], _ =>
            {
                completed.TrySetResult();
                return Task.CompletedTask;
            });
            try
            {
                await completed.Task.WaitAsync(stop.Token);
                var rows = new LanObservationStore(_ => []).Observe([neighbor], now);
                Check(service.Snapshot(now, []).DiscoveryState == "Answered" &&
                    service.Apply(rows, now).Single().InfrastructureHostnames.Single().Hostname == "automatic.home",
                    "Background discovery did not publish the router reply");
            }
            finally { stop.Cancel(); await monitoring; }
        });

        await asyncTest("real DNS packets use a validated direct client and global-only policy for a shared source", async () =>
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            var config = new EngineConfig { DnsListenPort = FixturePorts.Dns(ipv6: false), EnableIpv6Dns = false,
                UpstreamDnsIpv4 = "127.0.0.1", UpstreamDnsPort = ((IPEndPoint)upstream.Client.LocalEndPoint!).Port };
            var settings = EngineSettings.FromConfig(config);
            var rules = new RuleStore("infrastructure-policy-fixture");
            await using var dns = new DnsProxyServer(rules, settings);
            var state = dns.PolicyState;
            var file = System.IO.Path.Combine(fixtureRoot, "infrastructure-direct-source.json");
            var policy = new PolicyApplicationService(rules, new PolicyPersistence(file), state);
            var device = Guid.NewGuid();
            var routerId = Guid.NewGuid();
            const string directMac = "02:AA:00:00:00:01";
            const string proxyMac = "02:AA:00:00:00:02";
            var minute = (int)DateTimeOffset.UtcNow.TimeOfDay.TotalMinutes;
            var profile = Guid.NewGuid();
            var schedule = Guid.NewGuid();
            var desired = FullDnsPolicy.Empty with { SchemaVersion = 3, GlobalBlockedDomains = ["global.invalid"],
                Devices = [new(device, "Direct client", directMac, "test", "fixture"), new(routerId, "Proxy", proxyMac, "test", "fixture")],
                Overrides = [new(routerId, "only.invalid", DeviceDomainRuleState.Block)],
                Program = new([], [], [new(profile, "Fixture profile", true, false, false, [device], [],
                    [new(Guid.NewGuid(), "only.invalid", null, DeviceDomainRuleState.Block)])],
                    [new(schedule, profile, "Fixture schedule", true, "UTC",
                        [.. Enum.GetValues<DayOfWeek>()], (minute + 1439) % 1440, (minute + 2) % 1440)]) };
            Check(policy.ReplaceFull(new(0, desired)).Success, "Could not commit fixture policy");
            var observed = DateTimeOffset.UtcNow;
            dns.RequestProcessor.Bindings.Replace(new(0,
                [new("127.0.0.1", null, device, "fixture validated", observed, observed.AddSeconds(30), true) { MacEvidence = directMac },
                 new("127.0.0.2", null, routerId, "fixture validated", observed, observed.AddSeconds(30), true) { MacEvidence = proxyMac }]));
            dns.RequestProcessor.Bindings.SetSharedSources(["127.0.0.2"]);
            await dns.StartAsync(deadline.Token);
            using var direct = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            using var proxy = new UdpClient(new IPEndPoint(Ip("127.0.0.2"), 0));
            var endpoint = new IPEndPoint(IPAddress.Loopback, settings.DnsPort);

            var slowReader = new SlowReader();
            var infrastructure = new NetworkInfrastructureDiscovery(() => [link], slowReader, () => now);
            var pending = infrastructure.RefreshAsync([new(client.ToString(), directMac, "", "fixture", now)
                { Interface = link.Interface, NeighborState = "REACHABLE" }], deadline.Token);
            await slowReader.Started.Task.WaitAsync(deadline.Token);
            var dnsTime = Stopwatch.StartNew();
            var blocked = await Exchange(direct, "only.invalid");
            Console.WriteLine($"MEASURE direct DNS round trip during router timeout {dnsTime.Elapsed.TotalMilliseconds:F1} ms");
            var directProof = dns.RequestProcessor.Observations.Read().Last();
            Check(blocked[7] == 1 && directProof.DeviceId == device && directProof.DecisionChain.FirstOrDefault()?.ScheduleId == schedule,
                "Validated direct packet did not use the active individual schedule");
            Check(!pending.IsCompleted, "Fixture DNS request did not complete independently of the slow router operation");
            var allow = Forward();
            var forwarded = await Exchange(proxy, "only.invalid");
            await allow;
            var proof = dns.RequestProcessor.Observations.Read().Last();
            Check(forwarded[7] == 0 && proof.Request.SourceAddress == "127.0.0.2" &&
                proof.DeviceId == null && proof.IdentityState == "SharedInfrastructureSource" && !proof.Blocked,
                "Shared proxy traffic inherited an individual device policy");
            await Exchange(proxy, "global.invalid");
            Check(dns.RequestProcessor.Observations.Read().Last().Blocked, "Shared source bypassed the global block");
            await pending;
            Check(infrastructure.Snapshot(now, []).Nodes.Single(n => n.Address == gateway.ToString()).Capabilities
                .Any(c => c.State == "No usable reply"), "Slow adapter was presented as successful");

            async Task<byte[]> Exchange(UdpClient source, string name)
            {
                var body = new List<byte> { 0x42, 0x11, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
                foreach (var label in name.Split('.'))
                {
                    body.Add((byte)label.Length);
                    body.AddRange(Encoding.ASCII.GetBytes(label));
                }
                body.AddRange([0, 0, 1, 0, 1]);
                await source.SendAsync(body.ToArray(), endpoint, deadline.Token);
                return (await source.ReceiveAsync(deadline.Token)).Buffer;
            }

            async Task Forward()
            {
                var datagram = await upstream.ReceiveAsync(deadline.Token);
                datagram.Buffer[2] = 0x81;
                datagram.Buffer[3] = 0x80;
                await upstream.SendAsync(datagram.Buffer, datagram.RemoteEndPoint, deadline.Token);
            }
        });
    }

    private sealed class SlowReader : IInfrastructureNameReader
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async Task<(string Hostname, uint Ttl)?> ReadAsync(IPAddress local, IPAddress router, IPAddress client, CancellationToken cancel)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancel);
            return null;
        }
    }

    private sealed class ImmediateReader : IInfrastructureNameReader
    {
        public Task<(string Hostname, uint Ttl)?> ReadAsync(IPAddress local, IPAddress router, IPAddress client, CancellationToken cancel) =>
            Task.FromResult<(string, uint)?>(("automatic.home", 0));
    }

    private static async Task Respond(UdpClient listener, CancellationToken cancel)
    {
        var query = await listener.ReceiveAsync(cancel);
        await listener.SendAsync(Reply(query.Buffer, "fixture.home", 0), query.RemoteEndPoint, cancel);
    }

    private sealed class LoopbackReader(int port) : IInfrastructureNameReader
    {
        private readonly RouterDnsNameReader reader = new(port);
        public int Calls { get; private set; }
        public Task<(string Hostname, uint Ttl)?> ReadAsync(IPAddress local, IPAddress router, IPAddress client, CancellationToken cancel)
        {
            Calls++;
            return reader.ReadAsync(IPAddress.Loopback, IPAddress.Loopback, client, cancel);
        }
    }

    private static byte[] Reply(byte[] query, string hostname, byte ttl)
    {
        using var reply = new MemoryStream();
        var head = query.ToArray();
        head[2] = 0x84;
        head[7] = 1;
        reply.Write(head);
        reply.Write(new byte[] { 0xc0, 12, 0, 12, 0, 1, 0, 0, 0, ttl, 0, (byte)(hostname.Length + 2) });
        foreach (var label in hostname.Split('.'))
        {
            reply.WriteByte((byte)label.Length);
            reply.Write(Encoding.ASCII.GetBytes(label));
        }
        reply.WriteByte(0);
        return reply.ToArray();
    }
}
