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
    private readonly int _channelPort = FreePort();
    private readonly PortalFactory _factory;
    private readonly Uri _channelUrl;

    public ChannelTlsTests()
    {
        _factory = new PortalFactory(
            ("Ship:Hosting:HttpPort", FreePort().ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", _channelPort.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        _factory.UseKestrel();
        _factory.StartServer();
        _channelUrl = new Uri($"wss://127.0.0.1:{_channelPort}{ChannelProtocol.Path}");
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
        var httpPort = FreePort();
        using var factory = new PortalFactory(
            ("Ship:Hosting:HttpPort", httpPort.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", "0"));
        factory.UseKestrel();
        factory.StartServer();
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

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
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
