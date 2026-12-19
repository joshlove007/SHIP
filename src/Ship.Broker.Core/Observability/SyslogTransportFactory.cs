using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace Ship.Broker.Core.Observability;

/// <summary>
/// The real network: resolves the server's name itself and connects only to addresses <see cref="SyslogAddress.IsAllowed"/>
/// lets through, with short time limits. UDP sends one datagram per message; TCP and TLS frame messages by octet counting.
/// </summary>
public sealed class SyslogTransportFactory : ISyslogTransportFactory
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(10);

    public async Task<ISyslogTransport> ConnectAsync(SyslogTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (SyslogAddress.Problem(target.Host) is { } problem)
        {
            throw new SyslogSendException(problem);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ConnectTimeout);
        try
        {
            var host = target.Host.Trim('[', ']');
            var addresses = IPAddress.TryParse(host, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, timeout.Token);
            var usable = addresses.Where(SyslogAddress.IsAllowed).ToArray();
            if (usable.Length == 0)
            {
                throw new SyslogSendException(addresses.Length == 0
                    ? "the server's name didn't resolve"
                    : "the server's name resolves only to addresses SHIP never sends to (link-local, multicast or broadcast)");
            }

            if (target.Protocol == SyslogProtocol.Udp)
            {
                // Like TCP and TLS, an address with no route here (an AAAA record on an IPv4-only DC) moves on to the next.
                return new DatagramTransport(await FirstThatConnectsAsync(usable, address => ConnectDatagramAsync(address, target.Port, timeout.Token)));
            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            Stream stream;
            try
            {
                await socket.ConnectAsync(usable, target.Port, timeout.Token);
                stream = new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

            if (target.Protocol == SyslogProtocol.Tls)
            {
                var tls = new SslStream(stream, leaveInnerStreamOpen: false);
                try
                {
                    await tls.AuthenticateAsClientAsync(
                        new SslClientAuthenticationOptions
                        {
                            TargetHost = host,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
                            RemoteCertificateValidationCallback = (_, certificate, chain, errors) => SyslogCertificates.Accepts(target, certificate, chain, errors),
                        },
                        timeout.Token);
                }
                catch (AuthenticationException ex)
                {
                    await tls.DisposeAsync();
                    throw new SyslogSendException("the server's TLS certificate wasn't accepted (check the name, the CA certificate or the pin)", ex);
                }
                catch
                {
                    await tls.DisposeAsync();
                    throw;
                }

                stream = tls;
            }

            return new StreamTransport(stream);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new SyslogSendException($"the server didn't answer within {ConnectTimeout.TotalSeconds:0} seconds", ex);
        }
        catch (SocketException ex)
        {
            throw new SyslogSendException($"couldn't connect ({ex.SocketErrorCode})", ex);
        }
        catch (IOException ex)
        {
            throw new SyslogSendException("the connection failed while it was being set up", ex);
        }
    }

    /// <summary>The first of <paramref name="addresses"/> that <paramref name="connect"/> gets through to; the last socket failure when none does.</summary>
    internal static async Task<T> FirstThatConnectsAsync<T>(IReadOnlyList<IPAddress> addresses, Func<IPAddress, Task<T>> connect)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        ArgumentNullException.ThrowIfNull(connect);
        SocketException? last = null;
        foreach (var address in addresses)
        {
            try
            {
                return await connect(address);
            }
            catch (SocketException ex)
            {
                last = ex;
            }
        }

        throw last ?? new SocketException((int)SocketError.HostNotFound);
    }

    private static async Task<Socket> ConnectDatagramAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        var udp = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            await udp.ConnectAsync(address, port, cancellationToken);
            return udp;
        }
        catch
        {
            udp.Dispose();
            throw;
        }
    }

    private sealed class DatagramTransport(Socket socket) : ISyslogTransport
    {
        public async Task SendAsync(byte[] message, CancellationToken cancellationToken)
        {
            try
            {
                await socket.SendAsync(message, SocketFlags.None, cancellationToken);
            }
            catch (SocketException ex)
            {
                throw new SyslogSendException($"couldn't send ({ex.SocketErrorCode})", ex);
            }
        }

        public void Dispose() => socket.Dispose();
    }

    private sealed class StreamTransport(Stream stream) : ISyslogTransport
    {
        public async Task SendAsync(byte[] message, CancellationToken cancellationToken)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(SendTimeout);
            try
            {
                await stream.WriteAsync(SyslogFormatter.OctetCounted(message), timeout.Token);
                await stream.FlushAsync(timeout.Token);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new SyslogSendException($"the server didn't take the message within {SendTimeout.TotalSeconds:0} seconds", ex);
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
            {
                throw new SyslogSendException("the connection was lost", ex);
            }
        }

        public void Dispose() => stream.Dispose();
    }
}
