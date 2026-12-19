using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Ship.Portal.RemoteInstall;

namespace Ship.Tests.RemoteInstall;

public class WinRmHttpTransportTests
{
    private const string Soap = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body>caf\u00e9</s:Body></s:Envelope>";
    private const string Answer = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body>answer \u00e9</s:Body></s:Envelope>";

    [Fact]
    public async Task Over_http_it_signs_in_with_an_empty_message_then_encrypts_every_message_both_ways()
    {
        await using var server = new LoopbackWinRm(new FakeNtlm(), (request, security) =>
        {
            Assert.True(WinRmEncryption.IsEncrypted(request.ContentType));
            Assert.Null(request.Authorization);
            Assert.Equal(Soap, Encoding.UTF8.GetString(WinRmEncryption.Decrypt(security, request.Body)));
            return LoopbackWinRm.Response.Encrypted(security, Answer);
        });
        await using var transport = server.Transport(useHttps: false, new FakeNtlm());

        var first = await transport.SendAsync(Soap, TestContext.Current.CancellationToken);
        var second = await transport.SendAsync(Soap, TestContext.Current.CancellationToken);

        Assert.Equal(new WinRmReply(200, Answer), first);
        Assert.Equal(new WinRmReply(200, Answer), second);
        // One connection: two sign-in legs with empty bodies, then the two encrypted messages without an Authorization header.
        Assert.Equal(1, server.Connections);
        Assert.Equal([0, 0], server.SignInBodyLengths);
    }

    [Fact]
    public async Task Over_http_an_answer_that_is_not_encrypted_is_refused()
    {
        await using var server = new LoopbackWinRm(new FakeNtlm(), (_, _) => LoopbackWinRm.Response.Plain(200, Answer));
        await using var transport = server.Transport(useHttps: false, new FakeNtlm());

        var failure = await Assert.ThrowsAsync<WinRmException>(() => transport.SendAsync(Soap, TestContext.Current.CancellationToken));

        Assert.Equal(WinRmFailure.Protocol, failure.Failure);
    }

    [Fact]
    public async Task Over_https_the_message_rides_along_with_the_sign_in_and_later_ones_reuse_the_connection()
    {
        await using var server = new LoopbackWinRm(new FakeNtlm(), (request, _) =>
        {
            Assert.Equal("application/soap+xml;charset=UTF-8", request.ContentType);
            Assert.Equal(Soap, Encoding.UTF8.GetString(request.Body));
            return LoopbackWinRm.Response.Plain(200, Answer, chunked: true);
        });
        await using var transport = server.Transport(useHttps: true, new FakeNtlm());

        Assert.Equal(new WinRmReply(200, Answer), await transport.SendAsync(Soap, TestContext.Current.CancellationToken));
        Assert.Equal(new WinRmReply(200, Answer), await transport.SendAsync(Soap, TestContext.Current.CancellationToken));

        Assert.Equal(1, server.Connections);
        var soapLength = Encoding.UTF8.GetByteCount(Soap);
        Assert.Equal([soapLength, soapLength], server.SignInBodyLengths);
    }

    [Fact]
    public async Task A_wrong_password_is_reported_as_a_refused_sign_in()
    {
        await using var server = new LoopbackWinRm(new FakeNtlm(acceptsPassword: false), (_, _) => throw new InvalidOperationException("Not signed in"));
        await using var transport = server.Transport(useHttps: false, new FakeNtlm());

        var failure = await Assert.ThrowsAsync<WinRmException>(() => transport.SendAsync(Soap, TestContext.Current.CancellationToken));

        Assert.Equal(WinRmFailure.SignInRefused, failure.Failure);
    }

    [Fact]
    public async Task A_stray_connection_to_the_test_server_doesnt_change_what_the_transport_meets()
    {
        // Under a full parallel run another test can connect to this listener's port by chance (it was free a moment ago).
        await using var server = new LoopbackWinRm(new FakeNtlm(acceptsPassword: false), (_, _) => throw new InvalidOperationException("Not signed in"));
        using var stray = new TcpClient();
        await stray.ConnectAsync(IPAddress.Loopback, server.Port, TestContext.Current.CancellationToken);
        await using var transport = server.Transport(useHttps: false, new FakeNtlm());

        var failure = await Assert.ThrowsAsync<WinRmException>(() => transport.SendAsync(Soap, TestContext.Current.CancellationToken));

        Assert.Equal(WinRmFailure.SignInRefused, failure.Failure);
        Assert.Equal(1, server.Connections);
    }

    [Fact]
    public async Task When_the_DC_closes_the_connection_the_next_message_signs_in_on_a_new_one()
    {
        await using var server = new LoopbackWinRm(new FakeNtlm(), (_, security) => LoopbackWinRm.Response.Encrypted(security, Answer) with { Close = true });
        await using var transport = server.Transport(useHttps: false, new FakeNtlm());

        await transport.SendAsync(Soap, TestContext.Current.CancellationToken);
        await transport.SendAsync(Soap, TestContext.Current.CancellationToken);

        Assert.Equal(2, server.Connections);
    }

    [Fact]
    public async Task Real_NTLM_seals_messages_in_the_format_the_other_side_can_read()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Signing in as the current user with NTLM over loopback needs Windows.");
        await using var server = new LoopbackWinRm(new ServerNtlm(), (request, security) =>
        {
            Assert.Equal(Soap, Encoding.UTF8.GetString(WinRmEncryption.Decrypt(security, request.Body)));
            return LoopbackWinRm.Response.Encrypted(security, Answer);
        });
        var target = new WinRmTarget("localhost", UseHttps: false, null);
        await using var transport = server.Transport(useHttps: false,
            new NtlmWinRmAuthentication(CredentialCache.DefaultNetworkCredentials, target.ServicePrincipalName, null, encrypt: true));

        Assert.Equal(new WinRmReply(200, Answer), await transport.SendAsync(Soap, TestContext.Current.CancellationToken));
        Assert.Equal(new WinRmReply(200, Answer), await transport.SendAsync(Soap, TestContext.Current.CancellationToken));
    }

    /// <summary>The server's side of a sign-in: accepts tokens and, once signed in, seals and unseals like the client.</summary>
    internal interface IServerSecurity : IWinRmAuthentication
    {
        byte[]? Accept(byte[] token, out bool refused);
    }

    /// <summary>
    /// A stand-in for NTLM: a fixed three-leg exchange, and "encryption" that flips bits behind a 16-byte hash, so a message
    /// only comes through when both sides framed it the same way.
    /// </summary>
    private sealed class FakeNtlm(bool acceptsPassword = true) : IServerSecurity
    {
        private static readonly byte[] Challenge = "CHALLENGE"u8.ToArray();
        private bool _sentNegotiate;

        public bool IsAuthenticated { get; private set; }

        public byte[]? NextToken(ReadOnlySpan<byte> incoming, out bool failed)
        {
            failed = false;
            if (!_sentNegotiate)
            {
                _sentNegotiate = true;
                return "NEGOTIATE"u8.ToArray();
            }

            failed = !incoming.SequenceEqual(Challenge);
            IsAuthenticated = !failed;
            return failed ? null : "AUTHENTICATE"u8.ToArray();
        }

        public byte[]? Accept(byte[] token, out bool refused)
        {
            refused = false;
            if (token.AsSpan().SequenceEqual("NEGOTIATE"u8))
            {
                return Challenge;
            }

            refused = !acceptsPassword || !token.AsSpan().SequenceEqual("AUTHENTICATE"u8);
            IsAuthenticated = !refused;
            return null;
        }

        public byte[] Wrap(ReadOnlySpan<byte> message) => [.. SHA256.HashData(message).AsSpan(0, 16), .. Flip(message)];

        public byte[] Unwrap(ReadOnlySpan<byte> sealedMessage)
        {
            var plain = Flip(sealedMessage[16..]);
            return SHA256.HashData(plain).AsSpan(0, 16).SequenceEqual(sealedMessage[..16])
                ? plain
                : throw new WinRmException(WinRmFailure.Protocol, "bad signature");
        }

        public void Dispose()
        {
        }

        private static byte[] Flip(ReadOnlySpan<byte> data)
        {
            var result = data.ToArray();
            for (var i = 0; i < result.Length; i++)
            {
                result[i] ^= 0x5A;
            }

            return result;
        }
    }

    /// <summary>Windows' own NTLM on the server side, accepting the current user.</summary>
    private sealed class ServerNtlm : IServerSecurity
    {
        private readonly NegotiateAuthentication _context = new(new NegotiateAuthenticationServerOptions
        {
            Package = "NTLM",
            RequiredProtectionLevel = ProtectionLevel.EncryptAndSign,
        });

        public bool IsAuthenticated => _context.IsAuthenticated;

        public byte[]? Accept(byte[] token, out bool refused)
        {
            var reply = _context.GetOutgoingBlob(token, out var status);
            refused = status is not (NegotiateAuthenticationStatusCode.ContinueNeeded or NegotiateAuthenticationStatusCode.Completed);
            return reply;
        }

        public byte[]? NextToken(ReadOnlySpan<byte> incoming, out bool failed) => throw new NotSupportedException();

        public byte[] Wrap(ReadOnlySpan<byte> message)
        {
            var output = new System.Buffers.ArrayBufferWriter<byte>();
            Assert.Equal(NegotiateAuthenticationStatusCode.Completed, _context.Wrap(message, output, true, out _));
            return output.WrittenSpan.ToArray();
        }

        public byte[] Unwrap(ReadOnlySpan<byte> sealedMessage)
        {
            var output = new System.Buffers.ArrayBufferWriter<byte>();
            Assert.Equal(NegotiateAuthenticationStatusCode.Completed, _context.Unwrap(sealedMessage, output, out var encrypted));
            Assert.True(encrypted);
            return output.WrittenSpan.ToArray();
        }

        public void Dispose() => _context.Dispose();
    }

    /// <summary>
    /// A WinRM endpoint on 127.0.0.1: Negotiate sign-in per connection, then <c>handle</c> for every signed-in request.
    /// Only enough HTTP for the transport under test. Other tests (the channel's, which pick a free port, release it and
    /// connect to it later) can reach this listener by chance, so only connections that send a request count, and the
    /// security under test goes to the first one that signs in, not to whichever connected first.
    /// </summary>
    private sealed class LoopbackWinRm : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly IServerSecurity _security;
        private readonly Func<Request, IServerSecurity, Response> _handle;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _accepting;
        private int _connections;
        private int _securityTaken;

        public LoopbackWinRm(IServerSecurity security, Func<Request, IServerSecurity, Response> handle)
        {
            _security = security;
            _handle = handle;
            _listener.Start();
            _accepting = AcceptAsync();
        }

        public int Connections => Volatile.Read(ref _connections);

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        /// <summary>The body length of each request that carried an Authorization header.</summary>
        public List<int> SignInBodyLengths { get; } = [];

        public sealed record Request(string? ContentType, string? Authorization, byte[] Body);

        public sealed record Response(int Status, string? ContentType, byte[] Body, bool Chunked = false, bool Close = false, string? Authenticate = null)
        {
            public static Response Plain(int status, string body, bool chunked = false) =>
                new(status, "application/soap+xml;charset=UTF-8", Encoding.UTF8.GetBytes(body), chunked);

            public static Response Encrypted(IWinRmAuthentication security, string body) =>
                new(200, WinRmEncryption.ContentType, WinRmEncryption.Encrypt(security, Encoding.UTF8.GetBytes(body)));
        }

        public WinRmHttpTransport Transport(bool useHttps, IWinRmAuthentication client)
        {
            var port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            var signIns = 0;
            return new WinRmHttpTransport(
                new WinRmTarget("localhost", useHttps, useHttps ? new string('0', 64) : null),
                async cancellationToken =>
                {
                    var tcp = new TcpClient();
                    await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
                    return new WinRmStream(tcp.GetStream(), null);
                },
                // A real NTLM context can only sign in once, so later connections get a fake one; tests using real NTLM keep one connection.
                _ => signIns++ == 0 ? client : new FakeNtlm(),
                TimeSpan.FromSeconds(30));
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    _ = ServeAsync(client);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex) when (_stop.IsCancellationRequested && ex is InvalidOperationException or ObjectDisposedException or SocketException)
            {
                // Stopping the listener can win the race with the cancellation and surface as "not listening".
            }
        }

        private async Task ServeAsync(TcpClient client)
        {
            using var _ = client;
            var stream = client.GetStream();
            IServerSecurity? security = null;
            var counted = false;
            try
            {
                while (await ReadRequestAsync(stream) is { } request)
                {
                    if (!counted)
                    {
                        counted = true;
                        Interlocked.Increment(ref _connections);
                    }

                    Response response;
                    if (request.Authorization is { } authorization)
                    {
                        security ??= Interlocked.Exchange(ref _securityTaken, 1) == 0 ? _security : new FakeNtlm();
                        SignInBodyLengths.Add(request.Body.Length);
                        var reply = security.Accept(Convert.FromBase64String(authorization["Negotiate ".Length..]), out var refused);
                        response = refused ? new Response(401, null, [])
                            : reply is not null ? new Response(401, null, [], Authenticate: "Negotiate " + Convert.ToBase64String(reply))
                            : request.Body.Length > 0 ? _handle(request, security)
                            : new Response(200, null, []);
                    }
                    else
                    {
                        response = security is { IsAuthenticated: true } signedIn ? _handle(request, signedIn) : new Response(401, null, [], Authenticate: "Negotiate");
                    }

                    await WriteResponseAsync(stream, response);
                    if (response.Close)
                    {
                        return;
                    }
                }
            }
            catch (IOException)
            {
            }
        }

        private static async Task<Request?> ReadRequestAsync(NetworkStream stream)
        {
            var head = new List<byte>();
            var one = new byte[1];
            while (head.Count < 4 || head[^4] != '\r' || head[^3] != '\n' || head[^2] != '\r' || head[^1] != '\n')
            {
                if (await stream.ReadAsync(one) == 0)
                {
                    return null;
                }

                head.Add(one[0]);
            }

            var lines = Encoding.ASCII.GetString([.. head]).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal("POST /wsman HTTP/1.1", lines[0]);
            string? Header(string name) => lines.Skip(1).Where(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))
                .Select(line => line[(name.Length + 1)..].Trim()).FirstOrDefault();
            var body = new byte[int.Parse(Header("Content-Length")!, CultureInfo.InvariantCulture)];
            await stream.ReadExactlyAsync(body);
            return new Request(Header("Content-Type"), Header("Authorization"), body);
        }

        private static async Task WriteResponseAsync(NetworkStream stream, Response response)
        {
            var head = new StringBuilder().Append(CultureInfo.InvariantCulture, $"HTTP/1.1 {response.Status} Whatever\r\nServer: Microsoft-HTTPAPI/2.0\r\n");
            if (response.Authenticate is { } authenticate)
            {
                head.Append(CultureInfo.InvariantCulture, $"WWW-Authenticate: {authenticate}\r\nWWW-Authenticate: Kerberos\r\n");
            }

            if (response.ContentType is { } contentType)
            {
                head.Append(CultureInfo.InvariantCulture, $"Content-Type: {contentType}\r\n");
            }

            if (response.Close)
            {
                head.Append("Connection: close\r\n");
            }

            if (response.Chunked)
            {
                head.Append("Transfer-Encoding: chunked\r\n\r\n");
                var half = response.Body.Length / 2;
                var body = new MemoryStream();
                foreach (var part in new[] { response.Body[..half], response.Body[half..] })
                {
                    body.Write(Encoding.ASCII.GetBytes(part.Length.ToString("x", CultureInfo.InvariantCulture) + "\r\n"));
                    body.Write(part);
                    body.Write("\r\n"u8);
                }

                body.Write("0\r\n\r\n"u8);
                await stream.WriteAsync(Encoding.ASCII.GetBytes(head.ToString()));
                await stream.WriteAsync(body.ToArray());
                return;
            }

            head.Append(CultureInfo.InvariantCulture, $"Content-Length: {response.Body.Length}\r\n\r\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(head.ToString()));
            await stream.WriteAsync(response.Body);
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _accepting;
            _stop.Dispose();
        }
    }
}
