using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Tests.Channel;

/// <summary>The real thing: Kestrel with TLS client certificates, the channel endpoint, enrollment and pinning.</summary>
public sealed class ChannelTlsTests : IDisposable
{
    private readonly PortalFactory _factory;
    private readonly Uri _channelUrl;

    public ChannelTlsTests()
    {
        int channelPort;
        (_factory, _, channelPort) = Start(withChannel: true);
        _channelUrl = new Uri($"wss://127.0.0.1:{channelPort}{ChannelProtocol.Path}");
    }

    public void Dispose() => _factory.Dispose();

    private string PortalFingerprint => _factory.Services.GetRequiredService<PortalChannelIdentity>().Fingerprint;

    [Fact]
    public async Task An_unknown_broker_without_a_valid_code_is_refused()
    {
        using var certificate = CreateClientCertificate();
        _factory.Services.GetRequiredService<EnrollmentService>().Create(_channelUrl);

        await Assert.ThrowsAnyAsync<WebSocketException>(() =>
            BrokerChannelClient.ConnectAsync(_channelUrl, PortalFingerprint, certificate, "wrong-code", TestContext.Current.CancellationToken));
        await Assert.ThrowsAnyAsync<WebSocketException>(() =>
            BrokerChannelClient.ConnectAsync(_channelUrl, PortalFingerprint, certificate, enrollmentCode: null, TestContext.Current.CancellationToken));
        Assert.Null(_factory.Services.GetRequiredService<BrokerTrustStore>().Current);
    }

    [Fact]
    public async Task Enrolling_pins_the_broker_which_can_then_reconnect_and_serve_requests_but_others_cannot()
    {
        var ct = TestContext.Current.CancellationToken;
        using var certificate = CreateClientCertificate();
        var token = _factory.Services.GetRequiredService<EnrollmentService>().Create(_channelUrl);

        using (var enrolling = await BrokerChannelClient.ConnectAsync(_channelUrl, token.PortalFingerprint, certificate, token.Code, ct))
        {
            await enrolling.CloseAsync(WebSocketCloseStatus.NormalClosure, null, ct);
        }

        Assert.True(_factory.Services.GetRequiredService<BrokerTrustStore>().IsTrusted(CertificateFingerprint.Of(certificate)));

        var hub = _factory.Services.GetRequiredService<BrokerHub>();
        using var socket = await BrokerChannelClient.ConnectAsync(_channelUrl, PortalFingerprint, certificate, enrollmentCode: null, ct);
        var broker = new BrokerChannelClient(new PingHandler(), new ReplayGuard(TimeProvider.System), NullLogger<BrokerChannelClient>.Instance);
        var session = broker.RunSessionAsync(socket, new BrokerHello(ChannelProtocol.Version, "test", "DC1", null), ct);
        for (var i = 0; i < 200 && !hub.Status.IsConnected; i++)
        {
            await Task.Delay(10, ct);
        }

        var response = await hub.SendAsync(BrokerOperations.Ping, null, ct);
        Assert.True(response.Success);

        using var stranger = CreateClientCertificate();
        await Assert.ThrowsAnyAsync<WebSocketException>(() =>
            BrokerChannelClient.ConnectAsync(_channelUrl, PortalFingerprint, stranger, token.Code, ct));

        socket.Abort();
        await session.ContinueWith(_ => { }, TaskScheduler.Default);
    }

    [Fact]
    public async Task Retrying_a_pairing_with_the_same_certificate_works_after_the_code_was_used()
    {
        var ct = TestContext.Current.CancellationToken;
        using var certificate = CreateClientCertificate();
        var token = _factory.Services.GetRequiredService<EnrollmentService>().Create(_channelUrl);
        using (var first = await BrokerChannelClient.ConnectAsync(_channelUrl, token.PortalFingerprint, certificate, token.Code, ct))
        {
            first.Abort();
        }

        using var retry = await BrokerChannelClient.ConnectAsync(_channelUrl, token.PortalFingerprint, certificate, token.Code, ct);

        Assert.Equal(WebSocketState.Open, retry.State);
        retry.Abort();
    }

    [Fact]
    public async Task The_website_is_still_served_when_the_channel_is_turned_off()
    {
        var (factory, httpPort, _) = Start(withChannel: false);
        using var website = factory;
        using var http = new HttpClient();

        var health = await http.GetStringAsync(new Uri($"http://127.0.0.1:{httpPort}/healthz"), TestContext.Current.CancellationToken);

        Assert.Equal("Healthy", health);
    }

    [Fact]
    public async Task The_broker_refuses_a_portal_whose_certificate_does_not_match_the_pin()
    {
        using var certificate = CreateClientCertificate();
        var token = _factory.Services.GetRequiredService<EnrollmentService>().Create(_channelUrl);
        var wrongPin = new string('A', 64);

        await Assert.ThrowsAnyAsync<WebSocketException>(() =>
            BrokerChannelClient.ConnectAsync(_channelUrl, wrongPin, certificate, token.Code, TestContext.Current.CancellationToken));
        Assert.Null(_factory.Services.GetRequiredService<BrokerTrustStore>().Current);
    }

    /// <summary>
    /// The portal on Kestrel, on a website port and (with <paramref name="withChannel"/>) a channel port that were free a
    /// moment ago. Another test or process can take one before Kestrel binds it, so a failed bind is tried again on new ports.
    /// </summary>
    internal static (PortalFactory Factory, int HttpPort, int ChannelPort) Start(bool withChannel)
    {
        for (var attempt = 1; ; attempt++)
        {
            var (http, channel) = FreePorts();
            var factory = new PortalFactory(
                ("Ship:Hosting:HttpPort", http.ToString(System.Globalization.CultureInfo.InvariantCulture)),
                ("Ship:Broker:ChannelPort", (withChannel ? channel : 0).ToString(System.Globalization.CultureInfo.InvariantCulture)));
            try
            {
                factory.UseKestrel();
                factory.StartServer();
                return (factory, http, channel);
            }
            catch (IOException) when (attempt < 5)
            {
                factory.Dispose();
            }
        }
    }

    // Both held open together, so the two can't be the same port.
    private static (int First, int Second) FreePorts()
    {
        using var first = new TcpListener(IPAddress.Loopback, 0);
        using var second = new TcpListener(IPAddress.Loopback, 0);
        first.Start();
        second.Start();
        return (((IPEndPoint)first.LocalEndpoint).Port, ((IPEndPoint)second.LocalEndpoint).Port);
    }

    private static X509Certificate2 CreateClientCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=SHIP test broker", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], critical: false));
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        // Round-trip through PKCS#12 so Windows SChannel gets a key it can use for TLS.
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), password: null);
    }

    private sealed class PingHandler : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(BrokerResponse.Ok(request.Id, new PingResult(DateTimeOffset.UtcNow)));
    }
}
