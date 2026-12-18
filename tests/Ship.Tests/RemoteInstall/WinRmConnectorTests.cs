using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Ship.Portal.RemoteInstall;

namespace Ship.Tests.RemoteInstall;

public sealed class WinRmConnectorTests : IAsyncDisposable
{
    private const string Envelope = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body/></s:Envelope>";

    private readonly X509Certificate2 _certificate = CreateCertificate();
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly TaskCompletionSource<string?> _request = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? _serving;

    private int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    private WinRmConnector Connector => new() { HttpsPort = Port };

    private string Sha256 => Convert.ToHexStringLower(SHA256.HashData(_certificate.RawData));

    [Fact]
    public async Task The_probe_shows_a_self_signed_certificate_as_reachable_but_not_trusted()
    {
        Serve();

        var probe = await Connector.ProbeHttpsAsync("127.0.0.1", TestContext.Current.CancellationToken);

        Assert.True(probe.Reachable);
        Assert.False(probe.Trusted);
        Assert.Contains("certificate authority this portal trusts", probe.Problem, StringComparison.Ordinal);
        Assert.Equal(Sha256, probe.Certificate!.Sha256);
        Assert.Equal(_certificate.Thumbprint, probe.Certificate.Thumbprint);
        Assert.Equal("CN=dc01.example.test", probe.Certificate.Subject);
    }

    [Fact]
    public async Task Without_an_https_listener_the_probe_says_it_is_unreachable()
    {
        _listener.Start();
        var connector = new WinRmConnector { HttpsPort = Port };
        _listener.Stop();

        var probe = await connector.ProbeHttpsAsync("127.0.0.1", TestContext.Current.CancellationToken);

        Assert.False(probe.Reachable);
        Assert.Null(probe.Certificate);
    }

    [Fact]
    public async Task A_certificate_other_than_the_confirmed_one_is_refused_before_anything_is_sent()
    {
        Serve();
        using var credential = Credential();
        await using var transport = Connector.Connect(new WinRmTarget("127.0.0.1", UseHttps: true, new string('0', 64)), credential);

        var failure = await Assert.ThrowsAsync<WinRmException>(() => transport.SendAsync(Envelope, TestContext.Current.CancellationToken));

        Assert.Equal(WinRmFailure.CertificateChanged, failure.Failure);
        Assert.Null(await _request.Task.WaitAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task With_the_confirmed_certificate_it_starts_an_NTLM_sign_in_inside_TLS()
    {
        Serve();
        using var credential = Credential();
        await using var transport = Connector.Connect(new WinRmTarget("127.0.0.1", UseHttps: true, Sha256), credential);

        var failure = await Assert.ThrowsAsync<WinRmException>(() => transport.SendAsync(Envelope, TestContext.Current.CancellationToken));

        // The fake DC answers the first leg with 401 and no challenge, which is how a DC that refuses NTLM behaves.
        Assert.Equal(WinRmFailure.SignInRefused, failure.Failure);
        var request = await _request.Task.WaitAsync(TestContext.Current.CancellationToken);
        Assert.StartsWith("POST /wsman HTTP/1.1\r\n", request, StringComparison.Ordinal);
        // "TlRMTVNTUAAB" is "NTLMSSP\0" and message type 1: the first NTLM message, in a Negotiate header.
        Assert.Contains("\r\nAuthorization: Negotiate TlRMTVNTUAAB", request, StringComparison.Ordinal);
        Assert.EndsWith(Envelope, request, StringComparison.Ordinal);
        Assert.DoesNotContain("Correct-Horse-9", request, StringComparison.Ordinal);
    }

    public async ValueTask DisposeAsync()
    {
        _listener.Dispose();
        if (_serving is not null)
        {
            await _serving;
        }

        _certificate.Dispose();
    }

    private static RemoteCredential Credential()
    {
        Assert.True(RemoteCredential.TryCreate(@"EXAMPLE\admin", "Correct-Horse-9", out var credential, out _));
        return credential!;
    }

    // One TLS connection: records the first request (null if TLS never finished), then answers 401 and closes.
    private void Serve()
    {
        _listener.Start();
        _serving = Task.Run(async () =>
        {
            try
            {
                using var client = await _listener.AcceptTcpClientAsync(TestContext.Current.CancellationToken);
                await using var tls = new SslStream(client.GetStream());
                try
                {
                    await tls.AuthenticateAsServerAsync(_certificate);
                }
                catch (Exception exception) when (exception is IOException or System.Security.Authentication.AuthenticationException)
                {
                    _request.TrySetResult(null);
                    return;
                }

                var received = new MemoryStream();
                var buffer = new byte[4096];
                while (!received.ToArray().AsSpan().EndsWith(Encoding.UTF8.GetBytes(Envelope)))
                {
                    var read = await tls.ReadAsync(buffer, TestContext.Current.CancellationToken);
                    if (read == 0)
                    {
                        break;
                    }

                    received.Write(buffer, 0, read);
                }

                _request.TrySetResult(Encoding.UTF8.GetString(received.ToArray()));
                await tls.WriteAsync("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), TestContext.Current.CancellationToken);
            }
            catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
            {
                _request.TrySetResult(null);
            }
        });
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=dc01.example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        // Round-trip through PKCS#12 so Windows SChannel gets a key it can use for TLS.
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), password: null);
    }
}
