using System.Net;
using System.Net.Sockets;
namespace HostsGuardian.DnsEngine;

/// <summary>One dual-mode socket shares admission limits and processing across both families.
/// If IPv6 binding fails, retain IPv4 service and publish the IPv6 fault explicitly.</summary>
internal static class DnsListenerSocket
{
    internal static (Socket Socket, string Ipv6State) Bind(SocketType type, EngineSettings settings)
    {
        var port = settings.DnsPort;
        var enableIpv6 = settings.EnableIpv6Dns;
        var protocol = type == SocketType.Dgram ? ProtocolType.Udp : ProtocolType.Tcp;
        if (settings.FixtureDnsAddress is { } address)
        {
            if (!address.Equals(IPAddress.Loopback) && !address.Equals(IPAddress.IPv6Loopback))
                throw new InvalidOperationException("The fixture requires an explicit loopback address");
            var socket = new Socket(address.AddressFamily, type, protocol);
            try
            {
                socket.ExclusiveAddressUse = true;
                socket.Bind(new IPEndPoint(address, port));
                return (socket, address.Equals(IPAddress.IPv6Loopback) ? "Listening" : "Disabled");
            }
            catch { socket.Dispose(); throw; }
        }
        var state = !enableIpv6 ? "Disabled" : !Socket.OSSupportsIPv6 ? "NotApplicable" : "Faulted";
        if (enableIpv6 && Socket.OSSupportsIPv6)
        {
            var dual = new Socket(AddressFamily.InterNetworkV6, type, protocol);
            try
            {
                dual.ExclusiveAddressUse = true;
                dual.DualMode = true;
                dual.Bind(new IPEndPoint(IPAddress.IPv6Any, port));
                return (dual, "Listening");
            }
            catch (SocketException) { dual.Dispose(); EngineLog.Warning("DNS", "IPv6 binding unavailable; IPv4 fallback will report degraded capability"); }
            catch { dual.Dispose(); throw; }
        }
        var ipv4 = new Socket(AddressFamily.InterNetwork, type, protocol);
        try { ipv4.ExclusiveAddressUse = true; ipv4.Bind(new IPEndPoint(IPAddress.Any, port)); return (ipv4, state); }
        catch { ipv4.Dispose(); throw; }
    }
}
