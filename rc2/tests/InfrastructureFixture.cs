using System.Net;
using System.Net.Sockets;
using System.Text;
using HostsGuardian.Core.Models;
using HostsGuardian.Core.Services;
using HostsGuardian.DnsEngine;

internal static class InfrastructureFixture
{
    internal const string Address = "192.168.251.20";
    internal const string Gateway = "192.168.251.1";
    internal const string Hostname = "router-fixture.home";
    internal const string Mac = "02:AA:00:00:00:20";

    internal static async Task<NetworkInfrastructureDiscovery> CreateAsync()
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var gateway = IPAddress.Parse(Gateway);
        var link = new InfrastructureLink("isolated-router", [gateway], [gateway], [], [(IPAddress.Parse("192.168.251.2"), 24)]);
        var now = DateTimeOffset.UtcNow;
        var neighbor = new NetworkIdentityEvidence(Address, Mac, "", "OBSERVED: isolated router fixture", now)
            { Interface = link.Interface, NeighborState = "REACHABLE", ReadAtUtc = now };
        var infrastructure = new NetworkInfrastructureDiscovery(() => [link],
            new LocalReader(((IPEndPoint)udp.Client.LocalEndPoint!).Port), () => DateTimeOffset.UtcNow);
        var response = Respond();
        await infrastructure.RefreshAsync([neighbor], deadline.Token);
        await response;
        LanObservationStore.Shared.Observe([neighbor], DateTimeOffset.UtcNow);
        return infrastructure;

        async Task Respond()
        {
            var query = await udp.ReceiveAsync(deadline.Token);
            if (query.Buffer[2] != 0 || query.Buffer[^3] != 12) throw new InvalidOperationException("Unexpected DNS operation");
            query.Buffer[2] = 0x84;
            query.Buffer[7] = 1;
            using var reply = new MemoryStream();
            reply.Write(query.Buffer);
            reply.Write(new byte[] { 0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, (byte)(Hostname.Length + 2) });
            foreach (var label in Hostname.Split('.'))
            {
                reply.WriteByte((byte)label.Length);
                reply.Write(Encoding.ASCII.GetBytes(label));
            }
            reply.WriteByte(0);
            await udp.SendAsync(reply.ToArray(), query.RemoteEndPoint, deadline.Token);
        }
    }

    private sealed class LocalReader(int port) : IInfrastructureNameReader
    {
        private readonly RouterDnsNameReader reader = new(port);
        public Task<(string Hostname, uint Ttl)?> ReadAsync(IPAddress local, IPAddress router, IPAddress client, CancellationToken cancel) =>
            reader.ReadAsync(IPAddress.Loopback, IPAddress.Loopback, client, cancel);
    }
}
