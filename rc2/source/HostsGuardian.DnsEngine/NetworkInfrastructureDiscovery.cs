using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;

namespace HostsGuardian.DnsEngine;

internal sealed record InfrastructureLink(string Interface, IPAddress[] Gateways, IPAddress[] DnsServers,
    IPAddress[] DhcpServers, (IPAddress Address, int Prefix)[] Prefixes);

internal sealed class NetworkInfrastructureDiscovery(Func<InfrastructureLink[]> links,
    IInfrastructureNameReader nameReader, Func<DateTimeOffset> clock)
{
    internal NetworkInfrastructureDiscovery() : this(ReadLinks, new RouterDnsNameReader(), () => DateTimeOffset.UtcNow) { }

    private const int MaximumQueries = 16;
    private static readonly TimeSpan HistoryWindow = TimeSpan.FromMinutes(5);
    private readonly SemaphoreSlim refresh = new(1);
    private readonly IdentityProjectionCache identity = new();
    private int nextTarget;
    private InfrastructureLink[] projectionLinks = [];
    private sealed record RouterResult(string Router, string Interface, DateTimeOffset AttemptAtUtc,
        DateTimeOffset? SuccessAtUtc);
    private sealed record NameResult(InfrastructureHostname Name, string Mac);
    private sealed record State(DateTimeOffset AttemptedAtUtc, RouterResult[] Routers, NameResult[] Names);
    private State state = new(DateTimeOffset.MinValue, [], []);

    internal async Task RefreshAsync(NetworkIdentityEvidence[] neighbors, CancellationToken cancel)
    {
        if (!await refresh.WaitAsync(0, cancel)) return;
        try
        {
            var now = clock();
            if (now - Volatile.Read(ref state).AttemptedAtUtc < TimeSpan.FromMinutes(1)) return;
            var availableLinks = links();
            Volatile.Write(ref projectionLinks, availableLinks);
            var candidates = availableLinks.SelectMany(link => link.Gateways.Where(PrivateV4).Distinct().Select(router => (link, router)))
                .Where(pair => availableLinks.Count(link => link.Gateways.Contains(pair.router)) == 1)
                .SelectMany(pair => neighbors.Where(n => n.Interface == pair.link.Interface && n.NeighborState != "LOCAL" &&
                    FreshNeighbor(n, now) && IPAddress.TryParse(n.Address, out var client) && PrivateV4(client) &&
                    DevicePolicyIdentity.NormalizeMac(n.Mac).Length == 17)
                    .Select(n => (pair.link, pair.router, neighbor: n, client: IPAddress.Parse(n.Address))))
                .Where(x => !x.router.Equals(x.client))
                .Select(x => (x.link, x.router, x.neighbor, x.client, local: x.link.Prefixes.FirstOrDefault(p =>
                    PrivateV4(p.Address) && !p.Address.Equals(x.router) && !p.Address.Equals(x.client) &&
                    OnLink(p.Address, p.Prefix, x.router) && OnLink(p.Address, p.Prefix, x.client)).Address))
                .Where(x => x.local is not null)
                .DistinctBy(x => (x.link.Interface, x.router, x.client))
                .OrderBy(x => x.link.Interface, StringComparer.Ordinal).ThenBy(x => x.router.ToString(), StringComparer.Ordinal)
                .ThenBy(x => x.neighbor.Address, StringComparer.Ordinal).ToArray();
            var start = candidates.Length == 0 ? 0 : nextTarget % candidates.Length;
            var targets = candidates.Skip(start).Concat(candidates.Take(start)).Take(MaximumQueries).ToArray();

            var results = new List<NameResult>();
            foreach (var batch in targets.Chunk(4))
            {
                cancel.ThrowIfCancellationRequested();
                var collected = await Task.WhenAll(batch.Select(async target =>
                {
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                    deadline.CancelAfter(TimeSpan.FromMilliseconds(500));
                    try
                    {
                        var read = await nameReader.ReadAsync(target.local, target.router, target.client, deadline.Token)
                            .WaitAsync(deadline.Token);
                        if (read is not { } reply) return null;
                        var observed = clock();
                        // The DNS validity remains the returned TTL. History has its own
                        // bounded lifetime and is always explicitly labelled once TTL expires.
                        return new NameResult(new(target.neighbor.Address, target.link.Interface, target.router.ToString(),
                            reply.Hostname, observed, reply.Ttl, observed + HistoryWindow),
                            DevicePolicyIdentity.NormalizeMac(target.neighbor.Mac));
                    }
                    catch (Exception ex) when (ex is SocketException or OperationCanceledException) { return null; }
                }));
                results.AddRange(collected.OfType<NameResult>());
            }
            cancel.ThrowIfCancellationRequested();
            var prior = Volatile.Read(ref state);
            var routers = targets.GroupBy(t => (Router: t.router.ToString(), t.link.Interface)).Select(group =>
                new RouterResult(group.Key.Router, group.Key.Interface, now,
                    results.Where(r => r.Name.Router == group.Key.Router && r.Name.Interface == group.Key.Interface)
                        .Select(r => (DateTimeOffset?)r.Name.ObservedAtUtc).Max() ??
                    prior.Routers.FirstOrDefault(r => r.Router == group.Key.Router && r.Interface == group.Key.Interface)?.SuccessAtUtc))
                .ToArray();
            var history = results.Concat(prior.Names.Where(n => n.Name.DisplayUntilUtc > now))
                .DistinctBy(n => (n.Name.Interface, n.Name.Router, n.Name.Address, n.Mac)).Take(96).ToArray();
            nextTarget = start + targets.Length;
            Volatile.Write(ref state, new(now, routers, history));
        }
        finally { refresh.Release(); }
    }

    internal async Task MonitorAsync(AddressBindingStore bindings, CancellationToken cancel,
        Func<NetworkIdentityEvidence[]>? readNeighbors = null,
        Func<CancellationToken, Task>? refreshMulticast = null)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        var nextMulticast = DateTimeOffset.MinValue;
        try
        {
            do
            {
                var current = links();
                Volatile.Write(ref projectionLinks, current);
                // OS route and DNS configuration are independent of router replies.
                // Keep the last known scope through a failed/empty OS sample.
                if (current.Length > 0)
                {
                    bindings.SetSharedSources(current.SelectMany(l => l.Gateways.Concat(
                        l.DnsServers.Where(d => l.Prefixes.Any(p => OnLink(p.Address, p.Prefix, d)))))
                        .Where(a => a.AddressFamily == AddressFamily.InterNetwork).Select(a => a.ToString()));
                    var now = clock();
                    if (now - Volatile.Read(ref state).AttemptedAtUtc >= TimeSpan.FromMinutes(1))
                    {
                        // Read existing kernel neighbors, without sending discovery pings.
                        await Task.Yield();
                        try { await RefreshAsync((readNeighbors ?? PassiveIdentityEvidence.Read)(), cancel); }
                        catch (NetworkInformationException) { /* Retry on the next regular tick. */ }
                    }
                    if (now >= nextMulticast && current.Any(l => l.Prefixes.Any(p => PrivateV4(p.Address))))
                    {
                        nextMulticast = now.AddMinutes(2);
                        try { await (refreshMulticast ?? FingerprintDiscovery.RefreshAsync)(cancel); }
                        catch (NetworkInformationException) { /* Browser window is retried on its regular interval. */ }
                    }
                }
            } while (await timer.WaitForNextTickAsync(cancel));
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
    }

    // Read-only composition of existing bounded name evidence and user metadata.
    // No DNS probes, policy writes or identity binding are performed here.
    internal LanDeviceObservation[] Project(LanDeviceObservation[] observations, FullDnsPolicy policy, DateTimeOffset now) =>
        Project(observations, policy, "", null, now);
    internal LanDeviceObservation[] Project(LanDeviceObservation[] observations, FullDnsPolicy policy, string instance, long? revision, DateTimeOffset now) =>
        identity.Get(policy, instance, revision).Apply(ApplyCached(observations, now, Volatile.Read(ref projectionLinks)), now);

    internal LanDeviceObservation[] Apply(LanDeviceObservation[] observations, DateTimeOffset now) =>
        ApplyCached(observations, now, links());

    private LanDeviceObservation[] ApplyCached(LanDeviceObservation[] observations, DateTimeOffset now, InfrastructureLink[] currentLinks)
    {
        var names = Volatile.Read(ref state).Names.Where(r => r.Name.DisplayUntilUtc > now && r.Name.ObservedAtUtc <= now).ToArray();
        if (names.Length == 0) return observations;
        var byRow = new Dictionary<Guid, List<InfrastructureHostname>>();
        foreach (var result in names)
        {
            var name = result.Name;
            var router = IPAddress.Parse(name.Router);
            var client = IPAddress.Parse(name.Address);
            if (currentLinks.Count(l => l.Gateways.Contains(router)) != 1 ||
                !currentLinks.Any(l => l.Interface == name.Interface && l.Gateways.Contains(router) &&
                    l.Prefixes.Any(p => OnLink(p.Address, p.Prefix, router) && OnLink(p.Address, p.Prefix, client)))) continue;
            var owners = observations.Where(o => o.Evidence.Any(e => e.Address == name.Address && e.Interface == name.Interface))
                .Take(2).ToArray();
            if (owners.Length != 1 || !owners[0].Evidence.Any(e => e.Address == name.Address && e.Interface == name.Interface &&
                FreshNeighbor(e, now) && DevicePolicyIdentity.NormalizeMac(e.Mac) == result.Mac)) continue;
            if (!byRow.TryGetValue(owners[0].ObservationDeviceId, out var rows)) byRow[owners[0].ObservationDeviceId] = rows = [];
            rows.Add(name);
        }
        return observations.Select(o => byRow.TryGetValue(o.ObservationDeviceId, out var rows)
            ? o with { InfrastructureHostnames = rows.ToArray() } : o).ToArray();
    }

    internal InfrastructureSnapshot Snapshot(DateTimeOffset now, FingerprintEvidence[] fingerprints)
    {
        var networkLinks = links();
        var os = networkLinks.SelectMany(l =>
            l.Gateways.Select(a => (a, l.Interface, Role: "Gateway", Source: "OS routing"))
                .Concat(l.DnsServers.Select(a => (a, l.Interface, Role: "DNS", Source: "OS resolver")))
                .Concat(l.DhcpServers.Select(a => (a, l.Interface, Role: "DHCP", Source: "OS address configuration"))))
            .Select(x => (Address: x.a.ToString(), x.Interface, Evidence: new InfrastructureEvidence(x.Role, x.Source, "", now)));
        var advertised = fingerprints.Where(f => f.ObservedAtUtc <= now && f.ObservedAtUtc > now.AddMinutes(-5) && f.ExpiresAtUtc > now)
            .GroupBy(f => f.Address, StringComparer.Ordinal).Where(group => group.Any(f => Role(f) != ""))
            .SelectMany(group =>
            {
                var scopes = IPAddress.TryParse(group.Key, out var ip)
                    ? networkLinks.Where(l => l.Prefixes.Any(p => OnLink(p.Address, p.Prefix, ip))).Select(l => l.Interface).Distinct().Take(2).ToArray()
                    : [];
                // Overlapping prefixes leave the advertised interface unresolved.
                var scope = scopes.Length == 1 ? scopes[0] : "";
                return group.Where(f => Role(f) != "" || f.Kind is "Service" or "Advertised manufacturer" or
                    "Advertised modelName" or "Advertised friendlyName" or "Advertised serviceType" or "UPnP access")
                    .Select(f => (Address: group.Key, Interface: scope,
                        Evidence: new InfrastructureEvidence(Role(f), f.Provider, f.Value, f.ObservedAtUtc, f.ExpiresAtUtc, f.Kind)));
            });
        var routerResults = Volatile.Read(ref state).Routers;
        var nodes = os.Concat(advertised).GroupBy(x => (x.Address, x.Interface))
            .OrderBy(g => g.Key.Interface, StringComparer.Ordinal).ThenBy(g => g.Key.Address, StringComparer.Ordinal).Take(64)
            .Select(group =>
            {
                var observed = group.Select(x => x.Evidence).Distinct().Take(16).ToList();
                var result = routerResults.FirstOrDefault(r => r.Router == group.Key.Address && r.Interface == group.Key.Interface);
                var caps = new List<InfrastructureCapability>();
                if (observed.Any(e => e.Role == "Gateway"))
                {
                    var eligible = IPAddress.TryParse(group.Key.Address, out var router) && PrivateV4(router) &&
                        networkLinks.Any(l => l.Interface == group.Key.Interface && l.Prefixes.Any(p =>
                            PrivateV4(p.Address) && !p.Address.Equals(router) && OnLink(p.Address, p.Prefix, router)));
                    var ambiguous = eligible && networkLinks.Count(l => l.Gateways.Any(g => g.ToString() == group.Key.Address)) > 1;
                    caps.Add(new("DNS PTR", ambiguous ? "Ambiguous scope" : !eligible ? "Unsupported" : result is null ? "Available to check" :
                        result.SuccessAtUtc >= result.AttemptAtUtc ? "Answered" : "No usable reply", result?.SuccessAtUtc));
                    if (result?.SuccessAtUtc is { } success && now - success < TimeSpan.FromMinutes(5))
                        observed.Add(new("DNS", "Router DNS reply", "PTR", success, success.AddMinutes(5)));
                }
                var description = observed.Where(e => e.Source == "SSDP" && e.Kind.StartsWith("Advertised ", StringComparison.Ordinal))
                    .Select(e => (DateTimeOffset?)e.ObservedAtUtc).Max();
                if (observed.Any(e => e.Source == "SSDP"))
                    caps.Add(new("UPnP description", observed.Any(e => e.Kind == "UPnP access") ? "Authentication required" :
                        description.HasValue ? "Answered" : "Advertised", description));
                return new InfrastructureNode(group.Key.Address, group.Key.Interface, observed.ToArray(), caps.ToArray());
            }).ToArray();
        var pass = Volatile.Read(ref state);
        var status = refresh.CurrentCount == 0 ? "Refreshing" :
            pass.AttemptedAtUtc == DateTimeOffset.MinValue ? "Not started" :
            pass.Routers.Length == 0 ? "No source" :
            pass.Routers.Any(r => r.SuccessAtUtc >= r.AttemptAtUtc) ? "Answered" : "No usable reply";
        return new(now, nodes) { DiscoveryState = status };
    }

    private static string Role(FingerprintEvidence evidence)
    {
        if (evidence.Provider == "SSDP" && evidence.Kind == "DeviceRole" &&
            evidence.Value.StartsWith("urn:schemas-upnp-org:device:", StringComparison.OrdinalIgnoreCase))
            return evidence.Value.Split(':').ElementAtOrDefault(3)?.ToLowerInvariant() switch
            {
                "internetgatewaydevice" or "wanconnectiondevice" => "Router",
                "wlanaccesspointdevice" => "Wi-Fi access point",
                _ => ""
            };
        return evidence is { Provider: "mDNS", Kind: "Service" } ? evidence.Value.ToLowerInvariant() switch
        {
            "_dns._udp.local" or "_dns._tcp.local" => "DNS",
            "_dhcp._udp.local" => "DHCP",
            _ => ""
        } : "";
    }

    private static bool FreshNeighbor(NetworkIdentityEvidence e, DateTimeOffset now) =>
        (e.ReadAtUtc ?? e.ObservedAtUtc) <= now && (e.ReadAtUtc ?? e.ObservedAtUtc) > now.AddSeconds(-45) &&
        !e.NeighborState.Split('/').Any(s => s is "FAILED" or "INCOMPLETE");

    private static bool PrivateV4(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        return address.TryWriteBytes(bytes, out var count) && count == 4 && (bytes[0] == 10 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 ||
            bytes[0] == 192 && bytes[1] == 168);
    }

    private static bool OnLink(IPAddress local, int bits, IPAddress remote)
    {
        if (local.AddressFamily != remote.AddressFamily || bits <= 0 || bits > (local.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
            return false;
        if (remote.IsIPv6LinkLocal && remote.ScopeId != 0 && local.ScopeId != remote.ScopeId) return false;
        Span<byte> a = stackalloc byte[16];
        Span<byte> b = stackalloc byte[16];
        local.TryWriteBytes(a, out _);
        remote.TryWriteBytes(b, out _);
        for (var i = 0; bits > 0; i++, bits -= 8)
        {
            var mask = 255 << Math.Max(0, 8 - bits);
            if (((a[i] ^ b[i]) & mask) != 0) return false;
        }
        return true;
    }

    private static InfrastructureLink[] ReadLinks()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                    n.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211)
                .OrderBy(n => n.Name, StringComparer.Ordinal).Take(16).Select(n =>
                {
                    var properties = n.GetIPProperties();
                    return new InfrastructureLink(n.Name,
                        properties.GatewayAddresses.Select(g => g.Address).Where(Usable).Take(8).ToArray(),
                        properties.DnsAddresses.Where(Usable).Take(8).ToArray(),
                        OperatingSystem.IsWindows() ? properties.DhcpServerAddresses.Where(Usable).Take(8).ToArray() : [],
                        properties.UnicastAddresses.Select(a => (a.Address, a.PrefixLength)).Take(16).ToArray());
                }).ToArray();
        }
        catch (NetworkInformationException) { return []; }
    }

    private static bool Usable(IPAddress address) =>
        !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any) && !address.IsIPv6Multicast &&
        !address.Equals(IPAddress.Broadcast) && !IPAddress.IsLoopback(address);
}
