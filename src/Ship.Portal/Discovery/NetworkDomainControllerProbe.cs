using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Portal.Discovery;

/// <summary>
/// Finds domain controllers on the network: DNS SRV queries to the container's own DNS servers, TCP connects, and an
/// anonymous read of the rootDSE over LDAP. Everything sent is public (no credentials), every answer is size-limited, and
/// the caller bounds the time.
/// </summary>
internal sealed class NetworkDomainControllerProbe : IDomainControllerProbe
{
    private const int MaxDnsAnswer = 4096;
    private const int MaxLdapMessage = 64 * 1024;
    private static readonly TimeSpan DnsTimeout = TimeSpan.FromMilliseconds(1500);
    private static readonly TimeSpan LdapTimeout = TimeSpan.FromMilliseconds(1500);
    private static readonly string[] RootDseAttributes = ["dnsHostName", "defaultNamingContext", "domainControllerFunctionality", "isGlobalCatalogReady"];

    public async Task<IReadOnlyList<string>> ResolveSrvAsync(string name, CancellationToken cancellationToken)
    {
        var query = DnsQuery(name, out var id);
        foreach (var server in DnsServers())
        {
            try
            {
                using var udp = new UdpClient(server.AddressFamily);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(DnsTimeout);
                await udp.SendAsync(query, new IPEndPoint(server, 53), timeout.Token);
                var answer = await udp.ReceiveAsync(timeout.Token);
                if (answer.Buffer.Length <= MaxDnsAnswer && ParseSrv(answer.Buffer, id) is { } targets)
                {
                    return targets;
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException && !cancellationToken.IsCancellationRequested)
            {
                // Try the next server.
            }
        }

        return [];
    }

    public async Task<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        try
        {
            return [.. (await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cancellationToken)).Take(4)];
        }
        catch (SocketException)
        {
            // Not found. A name that can't be one (longer than 255 characters, say) throws, and the finder skips it.
            return [];
        }
    }

    public async Task<bool> IsOpenAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            await socket.ConnectAsync(address, port, limit.Token);
            return true;
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException && !cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }

    public async Task<RootDse?> ReadRootDseAsync(IPAddress address, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(LdapTimeout);
        try
        {
            using var client = new TcpClient(address.AddressFamily);
            await client.ConnectAsync(address, 389, limit.Token);
            var stream = client.GetStream();
            await stream.WriteAsync(RootDseRequest(), limit.Token);
            string? hostName = null, namingContext = null;
            var isDomainController = false;
            for (var messages = 0; messages < 4; messages++)
            {
                var message = await ReadMessageAsync(stream, limit.Token);
                if (message is null)
                {
                    return null;
                }

                switch (ParseMessage(message))
                {
                    case (4, var attributes):
                        hostName = attributes.GetValueOrDefault("dnsHostName");
                        namingContext = attributes.GetValueOrDefault("defaultNamingContext");
                        isDomainController = attributes.ContainsKey("domainControllerFunctionality") || attributes.ContainsKey("isGlobalCatalogReady");
                        break;
                    case (5, _):
                        return hostName is null && namingContext is null ? null : new RootDse(hostName, namingContext, isDomainController);
                    default:
                        return null;
                }
            }

            return null;
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or IOException or AsnContentException && !cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    public async Task<IReadOnlyList<string>> LocalDomainsAsync(CancellationToken cancellationToken)
    {
        var domains = new List<string>();
        try
        {
            if (File.Exists("/etc/resolv.conf"))
            {
                foreach (var line in File.ReadLines("/etc/resolv.conf").Take(200))
                {
                    var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length > 1 && parts[0] is "search" or "domain")
                    {
                        domains.AddRange(parts.Skip(1).Take(8));
                    }
                }
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        try
        {
            domains.Add(IPGlobalProperties.GetIPGlobalProperties().DomainName);
            domains.AddRange(NetworkInterface.GetAllNetworkInterfaces().Select(nic => nic.GetIPProperties().DnsSuffix));
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException)
        {
        }

        // The container's own name through DNS, the one part that waits on the network: bounded like any other DNS
        // question, and inside the caller's time budget.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(DnsTimeout);
        try
        {
            var fqdn = (await Dns.GetHostEntryAsync(Dns.GetHostName(), limit.Token).WaitAsync(limit.Token)).HostName;
            if (fqdn.IndexOf('.', StringComparison.Ordinal) is var dot and > 0)
            {
                domains.Add(fqdn[(dot + 1)..]);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ArgumentException && !cancellationToken.IsCancellationRequested)
        {
        }

        return domains;
    }

    private static IEnumerable<IPAddress> DnsServers()
    {
        IEnumerable<IPAddress> servers;
        try
        {
            servers = NetworkInterface.GetAllNetworkInterfaces()
                .Where(nic => nic.OperationalStatus == OperationalStatus.Up)
                .SelectMany(nic => nic.GetIPProperties().DnsAddresses)
                .Distinct()
                .Take(4)
                .ToList();
        }
        catch (NetworkInformationException)
        {
            servers = [];
        }

        return servers;
    }

    /// <summary>A DNS query for the SRV records of <paramref name="name"/>, with recursion desired.</summary>
    internal static byte[] DnsQuery(string name, out ushort id)
    {
        id = BinaryPrimitives.ReadUInt16BigEndian(RandomNumberGenerator.GetBytes(2));
        var packet = new List<byte>(64);
        Span<byte> header = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header, id);
        header[2] = 0x01; // RD
        header[5] = 0x01; // QDCOUNT = 1
        packet.AddRange(header.ToArray());
        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            packet.Add((byte)bytes.Length);
            packet.AddRange(bytes);
        }

        packet.AddRange([0, 0, 33, 0, 1]); // root, QTYPE SRV, QCLASS IN
        return [.. packet];
    }

    /// <summary>
    /// The SRV targets in a DNS answer to the query with <paramref name="id"/>; null when it isn't one, is malformed, or is
    /// an error (SERVFAIL, REFUSED, NXDOMAIN: any nonzero RCODE), so the next DNS server is asked.
    /// </summary>
    internal static IReadOnlyList<string>? ParseSrv(byte[] answer, ushort id)
    {
        try
        {
            if (answer.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(answer) != id || (answer[2] & 0x80) == 0 || (answer[3] & 0x0F) != 0)
            {
                return null;
            }

            var questions = BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(4));
            var answers = BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(6));
            var offset = 12;
            for (var i = 0; i < questions; i++)
            {
                ReadName(answer, ref offset);
                offset += 4;
            }

            var targets = new List<string>();
            for (var i = 0; i < answers && targets.Count < 16; i++)
            {
                ReadName(answer, ref offset);
                var type = BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(offset));
                var length = BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(offset + 8));
                var data = offset + 10;
                if (data + length > answer.Length)
                {
                    return null;
                }

                if (type == 33 && length >= 7)
                {
                    var target = data + 6;
                    targets.Add(ReadName(answer, ref target));
                }

                offset = data + length;
            }

            return targets;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
        catch (IndexOutOfRangeException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    // A name at offset, following compression pointers (at most a few, so a loop can't hang it).
    private static string ReadName(byte[] packet, ref int offset)
    {
        var labels = new List<string>();
        var position = offset;
        var jumped = false;
        for (var hops = 0; hops < 32; hops++)
        {
            var length = packet[position];
            if (length == 0)
            {
                if (!jumped)
                {
                    offset = position + 1;
                }

                return string.Join('.', labels);
            }

            if ((length & 0xC0) == 0xC0)
            {
                var pointer = ((length & 0x3F) << 8) | packet[position + 1];
                if (!jumped)
                {
                    offset = position + 2;
                }

                jumped = true;
                position = pointer;
                continue;
            }

            labels.Add(Encoding.ASCII.GetString(packet, position + 1, length));
            position += length + 1;
        }

        throw new ArgumentOutOfRangeException(nameof(packet), "DNS name too long.");
    }

    /// <summary>An LDAP search of the rootDSE (base "", scope base, (objectClass=*)) for the attributes that name a DC.</summary>
    internal static byte[] RootDseRequest()
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            using (writer.PushSequence(new Asn1Tag(TagClass.Application, 3, isConstructed: true)))
            {
                writer.WriteOctetString([]);
                writer.WriteEnumeratedValue(SearchScope.BaseObject);
                writer.WriteEnumeratedValue(DerefAliases.Never);
                writer.WriteInteger(1);
                writer.WriteInteger(2);
                writer.WriteBoolean(false);
                writer.WriteOctetString("objectClass"u8, new Asn1Tag(TagClass.ContextSpecific, 7));
                using (writer.PushSequence())
                {
                    foreach (var attribute in RootDseAttributes)
                    {
                        writer.WriteOctetString(Encoding.UTF8.GetBytes(attribute));
                    }
                }
            }
        }

        return writer.Encode();
    }

    private enum SearchScope
    {
        BaseObject = 0,
    }

    private enum DerefAliases
    {
        Never = 0,
    }

    /// <summary>One LDAP message (a BER SEQUENCE) from the stream, or null when it isn't one or is too big.</summary>
    internal static async Task<byte[]?> ReadMessageAsync(Stream stream, CancellationToken cancellationToken)
    {
        var head = new byte[2];
        await stream.ReadExactlyAsync(head, cancellationToken);
        if (head[0] != 0x30)
        {
            return null;
        }

        long length;
        byte[] lengthBytes = [];
        if (head[1] < 0x80)
        {
            length = head[1];
        }
        else
        {
            // Long form, up to 4 length bytes (as Active Directory and other servers may write it, even for short messages).
            var count = head[1] & 0x7F;
            if (count is 0 or > 4)
            {
                return null;
            }

            lengthBytes = new byte[count];
            await stream.ReadExactlyAsync(lengthBytes, cancellationToken);
            length = lengthBytes.Aggregate(0L, (total, next) => (total << 8) | next);
        }

        if (length > MaxLdapMessage)
        {
            return null;
        }

        var message = new byte[2 + lengthBytes.Length + (int)length];
        head.CopyTo(message, 0);
        lengthBytes.CopyTo(message, 2);
        await stream.ReadExactlyAsync(message.AsMemory(2 + lengthBytes.Length), cancellationToken);
        return message;
    }

    /// <summary>The message's protocol op (its APPLICATION tag number) and, for a search entry, its single-valued attributes.</summary>
    internal static (int Op, Dictionary<string, string> Attributes) ParseMessage(byte[] message)
    {
        var attributes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var reader = new AsnReader(message, AsnEncodingRules.BER).ReadSequence();
        reader.ReadInteger();
        var tag = reader.PeekTag();
        if (tag.TagClass != TagClass.Application)
        {
            return (-1, attributes);
        }

        if (tag.TagValue == 4)
        {
            var entry = reader.ReadSequence(tag);
            entry.ReadOctetString();
            var list = entry.ReadSequence();
            while (list.HasData)
            {
                var attribute = list.ReadSequence();
                var name = Encoding.UTF8.GetString(attribute.ReadOctetString());
                var values = attribute.ReadSetOf();
                if (values.HasData)
                {
                    attributes[name] = Encoding.UTF8.GetString(values.ReadOctetString());
                }
            }
        }

        return (tag.TagValue, attributes);
    }
}
