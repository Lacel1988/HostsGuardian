using System.Net;
using System.Net.Sockets;

internal static class FixturePorts
{
    // Use a bounded, monotonically allocated test range outside the default
    // ephemeral range. A TCP loopback port alone says nothing about DNS binds.
    private static int lastDnsPort = 23999;

    public static int Dns(bool ipv6 = true)
    {
        var dual = ipv6 && Socket.OSSupportsIPv6;
        var family = dual ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        var address = dual ? IPAddress.IPv6Any : IPAddress.Any;
        SocketException? lastConflict = null;
        int port;
        while ((port = Interlocked.Increment(ref lastDnsPort)) <= 24511)
        {
            using var tcp = new Socket(family, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
            using var udp = new Socket(family, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };
            if (dual) tcp.DualMode = udp.DualMode = true;
            try
            {
                var endpoint = new IPEndPoint(address, port);
                tcp.Bind(endpoint);
                tcp.Listen(1);
                udp.Bind(endpoint);
                return port;
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
            {
                lastConflict = ex;
            }
        }

        throw new InvalidOperationException("DNS fixtures could not use a TCP/UDP port in 24000–24511.", lastConflict);
    }

    public static int Https()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }
}
