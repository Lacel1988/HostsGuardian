using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace HostsGuardian.DnsEngine;

internal interface IInfrastructureNameReader
{
    Task<(string Hostname, uint Ttl)?> ReadAsync(IPAddress local, IPAddress router, IPAddress client, CancellationToken cancel);
}

/// <summary>The only operation is an IN PTR question with recursion disabled.</summary>
internal sealed class RouterDnsNameReader(int port = 53) : IInfrastructureNameReader
{
    public async Task<(string Hostname, uint Ttl)?> ReadAsync(IPAddress local, IPAddress router, IPAddress client, CancellationToken cancel)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(local, 0));
        // Connected UDP accepts replies only from the selected router and port.
        socket.Connect(new IPEndPoint(router, port));
        var query = Query(client);
        await socket.SendAsync(query, SocketFlags.None, cancel);
        var buffer = new byte[513];
        var read = await socket.ReceiveAsync(buffer, SocketFlags.None, cancel);
        return Parse(query, buffer[..read]);
    }

    internal static byte[] Query(IPAddress client)
    {
        using var packet = new MemoryStream();
        var header = new byte[12];
        RandomNumberGenerator.Fill(header.AsSpan(0, 2));
        header[5] = 1;
        packet.Write(header);
        var octets = client.GetAddressBytes().Reverse().Select(v => v.ToString(System.Globalization.CultureInfo.InvariantCulture));
        foreach (var label in octets.Concat(new[] { "in-addr", "arpa" }))
        {
            packet.WriteByte((byte)label.Length);
            packet.Write(Encoding.ASCII.GetBytes(label));
        }
        packet.Write(new byte[] { 0, 0, 12, 0, 1 });
        return packet.ToArray();
    }

    internal static (string Hostname, uint Ttl)? Parse(byte[] query, byte[] reply)
    {
        // An authoritative, non-truncated, successful reply to this exact question.
        if (reply.Length is < 12 or > 512 || (reply[2] & 0x87) != 0x84 || (reply[3] & 0x0f) != 0 ||
            !DnsProtocol.IsMatchingResponse(query, reply) || !DnsProtocol.TryParseQuestion(reply, out var question))
            return null;
        var answers = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(6));
        var offset = question.QuestionEndOffset;
        (string Hostname, uint Ttl)? result = null;
        for (var i = 0; i < answers; i++)
        {
            var owner = DnsProtocol.ReadQName(reply, ref offset);
            var type = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(offset));
            var dnsClass = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(offset + 2));
            var ttl = BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(offset + 4));
            var end = offset + 10 + BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(offset + 8));
            offset += 10;
            if (type == 12 && dnsClass == 1 && owner.Equals(question.QName, StringComparison.OrdinalIgnoreCase))
            {
                var name = DnsProtocol.ReadQName(reply, ref offset, strictHost: true);
                if (offset != end || Uri.CheckHostName(name) != UriHostNameType.Dns) return null;
                if (result is { } previous && !previous.Hostname.Equals(name, StringComparison.OrdinalIgnoreCase)) return null;
                result = (name, Math.Min(ttl, result?.Ttl ?? ttl));
            }
            offset = end;
        }
        return result;
    }
}
