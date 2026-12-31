using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Observability;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

public partial class AuditForwardingTests
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeSyslog _syslog = new();
    private readonly FakeMailer _mailer = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = "SHIP Admins",
        ["AuditForwarding:Enabled"] = "true",
        ["AuditForwarding:Host"] = "siem.example.test",
        ["AuditForwarding:Protocol"] = "Udp",
        ["AuditForwarding:QueueSize"] = "100",
    };

    private IBrokerRequestHandler? _broker;
    private IServiceProvider? _services;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory,
        _time,
        policy: _policy,
        logs: _logs,
        services: services =>
        {
            services.AddSingleton<ISyslogTransportFactory>(_syslog);
            services.AddSingleton<IBrokerMailer>(_mailer);
        },
        built: provider => _services = provider);

    private IServiceProvider Services
    {
        get
        {
            _ = Broker;
            return _services!;
        }
    }

    private AuditForwarder Forwarder => Services.GetRequiredService<AuditForwarder>();

    private static AuditEvent Event(int id, string message, AuditSeverity severity = AuditSeverity.Information) =>
        new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero), id, severity, message);

    [Fact]
    public void Messages_are_rfc_5424_with_escaped_structured_data_and_one_line_of_text()
    {
        var audit = new AuditEvent(
            new DateTimeOffset(2026, 12, 17, 13, 4, 5, 123, TimeSpan.FromHours(1)),
            7005,
            AuditSeverity.Warning,
            "Active Directory refused the change for jane:\r\nInsufficientRights.",
            "admin.users.unlock",
            "ann\"] [evil@1 x=\"y\\",
            "S-1-5-21-1-2-3-1104",
            ["6f1c1d1e-0000-4000-8000-000000000001", "S-1-5-21-1-2-3-1105"],
            "203.0.113.7");

        var text = Encoding.UTF8.GetString(SyslogFormatter.Format(audit, SyslogFacility.AuthPriv, "dc1.example.test", 4242));

        // PRI = AuthPriv (10) * 8 + warning (4).
        Assert.StartsWith("<84>1 2026-12-17T12:04:05.123000Z dc1.example.test ship-broker 4242 7005 [ship@32473 ", text, StringComparison.Ordinal);
        Assert.Contains("eventId=\"7005\" level=\"Warning\" outcome=\"failure\" operation=\"admin.users.unlock\"", text, StringComparison.Ordinal);
        // '"', '\' and ']' are escaped, so the actor can't close the element or start another.
        Assert.Contains("actor=\"ann\\\"\\] [evil@1 x=\\\"y\\\\\"", text, StringComparison.Ordinal);
        Assert.Contains("actorSid=\"S-1-5-21-1-2-3-1104\" targets=\"6f1c1d1e-0000-4000-8000-000000000001, S-1-5-21-1-2-3-1105\" client=\"203.0.113.7\"]", text, StringComparison.Ordinal);
        Assert.EndsWith("] \uFEFFActive Directory refused the change for jane:  InsufficientRights.", text, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', text);
        Assert.Equal("[ship@32473 x=\"a\\\"b\\\\c\\]d e\"]", "[ship@32473 x=\"" + SyslogFormatter.EscapeParamValue("a\"b\\c]d\te") + "\"]");
    }

    [Fact]
    public void Long_messages_fit_the_limit_dropping_targets_first_and_never_splitting_a_character()
    {
        var targets = Enumerable.Range(0, 250).Select(i => $"S-1-5-21-1-2-3-{100_000 + i}").ToList();
        var audit = Event(7354, new string('é', 5000)) with { Targets = targets };

        var bytes = SyslogFormatter.Format(audit, SyslogFacility.Local0, "dc1", 1, maxBytes: 2048);
        var text = Encoding.UTF8.GetString(bytes);

        Assert.True(bytes.Length <= 2048);
        Assert.Contains("targetsOmitted=\"", text, StringComparison.Ordinal);
        Assert.Contains("S-1-5-21-1-2-3-100000", text, StringComparison.Ordinal);
        Assert.DoesNotContain('\uFFFD', text);
        Assert.Equal("12 <134>1 hello"u8.ToArray(), SyslogFormatter.OctetCounted("<134>1 hello"u8.ToArray())[..15]);
    }

    [Fact]
    public async Task Only_the_event_s_text_and_audit_lines_are_forwarded_never_the_values_it_was_logged_with()
    {
        const string Secret = "Hunter2-Secret-Value";
        var forwarder = Forwarder;
        var provider = new AuditForwardingLoggerProvider(() => forwarder) { Time = _time };
        using var factory = LoggerFactory.Create(logging => logging.AddProvider(provider).SetMinimumLevel(LogLevel.Trace));
        var logger = factory.CreateLogger("Ship.Broker.Core.Admin.AdminActions");
        var state = new List<KeyValuePair<string, object?>>
        {
            new("Account", "jane"),
            new("Password", Secret),
            new("{OriginalFormat}", "Unlock refused for {Account}."),
        };

        using (AuditScope.Begin(logger, "admin.users.unlock", "203.0.113.7"))
        {
            AuditScope.SetActor("ann", "S-1-5-21-1-2-3-1104");
            AuditScope.AddTarget(Guid.Parse("6f1c1d1e-0000-4000-8000-000000000001"), "S-1-5-21-1-2-3-1105");
            logger.Log(LogLevel.Warning, new EventId(7005), state, new InvalidOperationException(Secret), (_, _) => "Unlock refused for jane.");
            // Not forwarded: no event ID, debug level, or not SHIP's own code.
            logger.Log(LogLevel.Warning, new EventId(0), state, null, (_, _) => "No ID " + Secret);
            logger.Log(LogLevel.Debug, new EventId(7623), state, null, (_, _) => "Debug " + Secret);
            factory.CreateLogger("Microsoft.AspNetCore.Server").Log(LogLevel.Error, new EventId(5), state, null, (_, _) => "Framework " + Secret);
        }

        Assert.Equal(1, forwarder.Queued);
        using var stop = new CancellationTokenSource();
        var running = forwarder.RunAsync(stop.Token);
        var message = await _syslog.NextAsync();
        await stop.CancelAsync();
        await running;

        Assert.Contains("eventId=\"7005\"", message, StringComparison.Ordinal);
        Assert.Contains("operation=\"admin.users.unlock\" actor=\"ann\" actorSid=\"S-1-5-21-1-2-3-1104\"", message, StringComparison.Ordinal);
        Assert.Contains("targets=\"6f1c1d1e-0000-4000-8000-000000000001, S-1-5-21-1-2-3-1105\" client=\"203.0.113.7\"", message, StringComparison.Ordinal);
        Assert.EndsWith("Unlock refused for jane.", message, StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, message, StringComparison.Ordinal);
        Assert.DoesNotContain("Password", message, StringComparison.Ordinal);
    }

    [Fact]
    public void Severity_and_the_event_id_list_decide_what_is_forwarded()
    {
        _policy["AuditForwarding:MinimumSeverity"] = "Warning";
        _policy["AuditForwarding:EventIds:0"] = "1000-1999";
        _policy["AuditForwarding:EventIds:1"] = "7005";

        Forwarder.Enqueue(Event(1001, "signed in"));
        Forwarder.Enqueue(Event(1002, "refused", AuditSeverity.Warning));
        Forwarder.Enqueue(Event(7005, "refused", AuditSeverity.Error));
        Forwarder.Enqueue(Event(7006, "refused", AuditSeverity.Warning));
        Forwarder.Enqueue(Event(2000, "refused", AuditSeverity.Critical));

        Assert.Equal(2, Forwarder.Queued);
    }

    [Fact]
    public async Task A_full_queue_drops_the_oldest_counts_them_warns_and_sends_the_rest_once_the_server_answers()
    {
        _syslog.Refuse = "couldn't connect (ConnectionRefused)";
        for (var i = 0; i < 150; i++)
        {
            Forwarder.Enqueue(Event(1001, $"event {i:000}"));
        }

        Assert.Equal(100, Forwarder.Queued);
        Assert.Equal(50, Forwarder.Dropped);

        using var stop = new CancellationTokenSource();
        var running = Forwarder.RunAsync(stop.Token);
        await WaitForAsync(() => _logs.GetSnapshot().Any(log => log.Id.Id == 8301) && _logs.GetSnapshot().Any(log => log.Id.Id == 8302));
        _syslog.Refuse = null;
        await WaitForAsync(() => _syslog.Sent.Count == 100, advance: true);
        await WaitForAsync(() => _logs.GetSnapshot().Any(log => log.Id.Id == 8303));
        await stop.CancelAsync();
        await running;

        Assert.Contains("50 events", _logs.GetSnapshot().Single(log => log.Id.Id == 8302).Message, StringComparison.Ordinal);
        Assert.Single(_logs.GetSnapshot(), log => log.Id.Id == 8301);
        Assert.EndsWith("event 050", _syslog.Sent.First().Message, StringComparison.Ordinal);
        Assert.EndsWith("event 149", _syslog.Sent.Last().Message, StringComparison.Ordinal);
        Assert.Equal(100, Forwarder.Forwarded);
        Assert.Equal(0, Forwarder.Queued);
    }

    [Fact]
    public async Task The_event_being_retried_counts_toward_the_queue_size_and_can_be_dropped()
    {
        _syslog.Refuse = "couldn't connect (ConnectionRefused)";
        for (var i = 0; i < 100; i++)
        {
            Forwarder.Enqueue(Event(1001, $"event {i:000}"));
        }

        using var stop = new CancellationTokenSource();
        var running = Forwarder.RunAsync(stop.Token);
        await WaitForAsync(() => _logs.GetSnapshot().Any(log => log.Id.Id == 8301));
        Forwarder.Enqueue(Event(1001, "event 100"));

        Assert.Equal(100, Forwarder.Queued);
        Assert.Equal(1, Forwarder.Dropped);

        _syslog.Refuse = null;
        await WaitForAsync(() => _syslog.Sent.Count == 100, advance: true);
        await stop.CancelAsync();
        await running;

        Assert.EndsWith("event 001", _syslog.Sent.First().Message, StringComparison.Ordinal);
        Assert.EndsWith("event 100", _syslog.Sent.Last().Message, StringComparison.Ordinal);
        Assert.Equal(0, Forwarder.Queued);
    }

    [Fact]
    public async Task An_event_pushed_out_while_connecting_is_never_sent()
    {
        for (var i = 0; i < 100; i++)
        {
            Forwarder.Enqueue(Event(1001, $"event {i:000}"));
        }

        _syslog.HoldConnect = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource();
        var running = Forwarder.RunAsync(stop.Token);
        await WaitForAsync(() => _syslog.Waiting == 1);
        Forwarder.Enqueue(Event(1001, "event 100"));
        _syslog.HoldConnect.SetResult();
        await WaitForAsync(() => _syslog.Sent.Count == 100);
        await stop.CancelAsync();
        await running;

        Assert.EndsWith("event 001", _syslog.Sent.First().Message, StringComparison.Ordinal);
        Assert.EndsWith("event 100", _syslog.Sent.Last().Message, StringComparison.Ordinal);
        Assert.Equal((100, 1, 0), (Forwarder.Forwarded, Forwarder.Dropped, Forwarder.Queued));
    }

    [Fact]
    public async Task An_event_pushed_out_while_it_is_sent_counts_as_sent_or_dropped_never_both()
    {
        for (var i = 0; i < 100; i++)
        {
            Forwarder.Enqueue(Event(1001, $"event {i:000}"));
        }

        _syslog.HoldSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource();
        var running = Forwarder.RunAsync(stop.Token);
        await WaitForAsync(() => _syslog.Waiting == 1);
        Forwarder.Enqueue(Event(1001, "event 100"));
        Assert.Equal((100, 0), (Forwarder.Queued, Forwarder.Dropped));
        // It still goes out: sent, not dropped.
        var hold = _syslog.HoldSend;
        _syslog.HoldSend = null;
        hold!.SetResult();
        await WaitForAsync(() => _syslog.Sent.Count == 101);

        // This time the send fails, so the event pushed out meanwhile is dropped and the next one is sent.
        hold = _syslog.HoldSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Forwarder.Enqueue(Event(1001, "event 101"));
        await WaitForAsync(() => _syslog.Waiting == 2);
        _syslog.Refuse = "the connection was lost";
        for (var i = 102; i < 102 + 100; i++)
        {
            Forwarder.Enqueue(Event(1001, $"event {i:000}"));
        }

        _syslog.HoldSend = null;
        hold.SetResult();
        await WaitForAsync(() => _logs.GetSnapshot().Any(log => log.Id.Id == 8301));
        _syslog.Refuse = null;
        await WaitForAsync(() => _syslog.Sent.Count == 201, advance: true);
        await stop.CancelAsync();
        await running;

        Assert.EndsWith("event 000", _syslog.Sent.First().Message, StringComparison.Ordinal);
        Assert.EndsWith("event 102", _syslog.Sent.ElementAt(101).Message, StringComparison.Ordinal);
        Assert.Equal((201, 1, 0), (Forwarder.Forwarded, Forwarder.Dropped, Forwarder.Queued));
    }

    [Fact]
    public async Task Udp_tries_the_next_address_when_one_has_no_route()
    {
        IPAddress[] addresses = [IPAddress.Parse("2001:db8::1"), IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.2")];
        var tried = new List<IPAddress>();

        var connected = await SyslogTransportFactory.FirstThatConnectsAsync(addresses, address =>
        {
            tried.Add(address);
            return address.AddressFamily == AddressFamily.InterNetworkV6
                ? Task.FromException<IPAddress>(new SocketException((int)SocketError.NetworkUnreachable))
                : Task.FromResult(address);
        });
        var none = await Assert.ThrowsAsync<SocketException>(() => SyslogTransportFactory.FirstThatConnectsAsync(addresses,
            address => Task.FromException<IPAddress>(new SocketException((int)(address.AddressFamily == AddressFamily.InterNetworkV6 ? SocketError.NetworkUnreachable : SocketError.HostUnreachable)))));

        Assert.Equal(addresses[1], connected);
        Assert.Equal(addresses[..2], tried);
        Assert.Equal(SocketError.HostUnreachable, none.SocketErrorCode);
    }

    [Fact]
    public void A_ca_pinned_server_certificate_must_be_issued_for_server_authentication()
    {
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Home CA", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30));
        var target = new SyslogTarget("siem.example.test", 6514, SyslogProtocol.Tls, ca.ExportCertificatePem(), null);

        bool Accepts(string usage)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=siem.example.test", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
            using var leaf = request.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [1, 2, 3, 4]);
            return SyslogCertificates.Accepts(target, leaf, null, SslPolicyErrors.RemoteCertificateChainErrors);
        }

        Assert.True(Accepts("1.3.6.1.5.5.7.3.1"));
        Assert.False(Accepts("1.3.6.1.5.5.7.3.2"));
        Assert.False(Accepts("1.3.6.1.5.5.7.3.3"));
    }

    [Fact]
    public async Task Send_test_event_sends_one_test_message_with_the_saved_settings_and_queues_nothing()
    {
        _policy["AuditForwarding:Enabled"] = "false";
        var session = await Broker.SignInAsync(_time);

        var sent = await RunTestAsync(session);
        _syslog.Refuse = "the server's TLS certificate wasn't accepted";
        var failed = await RunTestAsync(session);

        Assert.True(sent.Succeeded, sent.Message);
        var message = Assert.Single(_syslog.Sent).Message;
        Assert.Contains($" {AuditForwarder.TestEventId} [ship@32473 eventId=\"{AuditForwarder.TestEventId}\"", message, StringComparison.Ordinal);
        Assert.Contains("outcome=\"test\" operation=\"settings.action\" actor=\"jordan.langley\"", message, StringComparison.Ordinal);
        Assert.All(_syslog.Targets, target => Assert.Equal("siem.example.test", target.Host));
        Assert.False(failed.Succeeded);
        Assert.Contains("certificate wasn't accepted", failed.Message, StringComparison.Ordinal);
        Assert.Equal(0, Forwarder.Queued);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 8304);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 8305);
    }

    [Theory]
    [InlineData("Host", "169.254.169.254")]
    [InlineData("Host", "224.0.0.1")]
    [InlineData("Host", "fe80::1")]
    [InlineData("Host", "10.1")]
    [InlineData("Host", "siem example")]
    [InlineData("CertificatePin", "not-a-pin")]
    [InlineData("CaCertificate", "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----")]
    [InlineData("EventIds:0", "7000-6000")]
    [InlineData("EventIds:0", "07005")]
    public void Settings_that_break_the_rules_refuse_the_section_so_nothing_is_forwarded(string setting, string value)
    {
        _policy["AuditForwarding:Protocol"] = "Tls";
        _policy["AuditForwarding:" + setting] = value;

        Forwarder.Enqueue(Event(1001, "signed in"));

        Assert.Null(Forwarder.Policy);
        Assert.Equal(0, Forwarder.Queued);
    }

    [Fact]
    public void A_pin_or_a_ca_only_goes_with_tls()
    {
        var policy = new AuditForwardingPolicy { Enabled = true, Host = "siem.example.test", Protocol = SyslogProtocol.Udp, CertificatePin = new string('a', 64) };

        var errors = policy.Validate(new System.ComponentModel.DataAnnotations.ValidationContext(policy)).ToList();

        Assert.Equal(nameof(AuditForwardingPolicy.CertificatePin), Assert.Single(Assert.Single(errors).MemberNames));
        Assert.NotNull(SyslogCertificates.ParsePin("sha256/" + Convert.ToBase64String(new byte[32])));
        Assert.Equal(6514, new AuditForwardingPolicy().EffectivePort);
    }

    [Fact]
    public async Task The_broker_counts_mail_it_sent_and_mail_that_failed()
    {
        var mailer = Services.GetRequiredService<IBrokerMailer>();
        await mailer.SendAsync(new BrokerMail("a@example.test", "Hi", "Text"), TestContext.Current.CancellationToken);
        _mailer.Failure = new InvalidOperationException("5.7.1 relay denied");
        await Assert.ThrowsAsync<InvalidOperationException>(() => mailer.SendAsync(new BrokerMail("a@example.test", "Hi", "Text"), TestContext.Current.CancellationToken));

        var counters = (await Broker.SendAsync(_time, ObservabilityOperations.Counters, null)).PayloadAs<BrokerCounters>()!;

        Assert.Equal((1, 1), (counters.MailSent, counters.MailFailed));
    }

    [Fact]
    public async Task The_network_transport_sends_datagrams_octet_counted_tcp_and_tls_to_a_pinned_key_only()
    {
        var token = TestContext.Current.CancellationToken;
        var transports = new SyslogTransportFactory();
        var message = "<134>1 - ship-broker 1 1001 - \uFEFFhello"u8.ToArray();

        using var udp = new System.Net.Sockets.UdpClient(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
        var udpPort = ((System.Net.IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using (var sender = await transports.ConnectAsync(new SyslogTarget("127.0.0.1", udpPort, SyslogProtocol.Udp, null, null), token))
        {
            await sender.SendAsync(message, token);
        }

        Assert.Equal(message, (await udp.ReceiveAsync(token)).Buffer);

        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=siem.example.test", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var certificate = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(
            ephemeral.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx), null);
        var pin = Convert.ToBase64String(SyslogCertificates.PublicKeyHash(certificate));

        foreach (var (protocol, expectedPin, accepted) in new[] { (SyslogProtocol.Tcp, (string?)null, true), (SyslogProtocol.Tls, pin, true), (SyslogProtocol.Tls, Convert.ToBase64String(new byte[32]), false) })
        {
            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
                var server = ServeOnceAsync(listener, protocol == SyslogProtocol.Tls ? certificate : null, SyslogFormatter.OctetCounted(message).Length, token);
                var target = new SyslogTarget("127.0.0.1", port, protocol, null, expectedPin);
                if (!accepted)
                {
                    await Assert.ThrowsAsync<SyslogSendException>(() => transports.ConnectAsync(target, token));
                    Assert.Empty(await server);
                    continue;
                }

                // Read before the sender closes, so its close can't cut the server short.
                using var sender = await transports.ConnectAsync(target, token);
                await sender.SendAsync(message, token);
                Assert.Equal(SyslogFormatter.OctetCounted(message), await server);
            }
            finally
            {
                listener.Stop();
            }
        }
    }

    // Accepts one connection (with TLS when a certificate is given) and returns what was sent on it, up to length bytes.
    private static async Task<byte[]> ServeOnceAsync(
        System.Net.Sockets.TcpListener listener, System.Security.Cryptography.X509Certificates.X509Certificate2? certificate, int length, CancellationToken token)
    {
        using var client = await listener.AcceptTcpClientAsync(token);
        Stream stream = client.GetStream();
        if (certificate is not null)
        {
            var tls = new System.Net.Security.SslStream(stream);
            try
            {
                await tls.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions { ServerCertificate = certificate }, token);
            }
            catch (Exception ex) when (ex is System.Security.Authentication.AuthenticationException or IOException)
            {
                await tls.DisposeAsync();
                return [];
            }

            stream = tls;
        }

        await using (stream)
        {
            var received = new byte[length];
            try
            {
                await stream.ReadExactlyAsync(received, token);
            }
            catch (IOException)
            {
                // With TLS 1.3 the handshake ends on this side before the client checks the certificate and gives up.
                return [];
            }

            return received;
        }
    }

    /// <summary>
    /// Every event message template in SHIP: none may name a value that looks like a secret, since the event log (and syslog,
    /// and the portal's log) gets the formatted text. Each allowed name says why it's safe.
    /// </summary>
    [Fact]
    public void No_event_message_template_names_a_secret()
    {
        var allowed = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ErrorCodes"] = "error code names from the channel contracts",
            ["KeyId"] = "the ID of a BitLocker recovery key or a signing key, an identifier",
            ["Key"] = "the name of a BitLocker recovery object in the directory, not the key",
            ["PasswordFile"] = "the path of the file that holds a password, never its content",
            ["Unanswered"] = "how many domain controllers didn't answer",
            ["SetupCode"] = "the portal shows the one-time setup code in its own console log on purpose; it has no event ID, so it's never forwarded",
        };
        var secretLike = SecretLikeName();
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root!.FullName, "Ship.slnx")))
        {
            root = root.Parent;
        }

        var templates = 0;
        var problems = new List<string>();
        foreach (var file in Directory.EnumerateFiles(Path.Combine(root.FullName, "src"), "*.cs", SearchOption.AllDirectories)
                     .Where(path => !path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal)))
        {
            foreach (Match attribute in LoggerMessageAttribute().Matches(File.ReadAllText(file)))
            {
                templates++;
                if (MessageArgument().Match(attribute.Groups["args"].Value) is not { Success: true } message)
                {
                    problems.Add($"{Path.GetFileName(file)}: a [LoggerMessage] whose message this test can't read");
                    continue;
                }

                foreach (Match placeholder in Placeholder().Matches(message.Groups["text"].Value))
                {
                    var name = placeholder.Groups["name"].Value;
                    if (secretLike.IsMatch(name) && !allowed.ContainsKey(name))
                    {
                        problems.Add($"{Path.GetFileName(file)}: {{{name}}} in \"{message.Groups["text"].Value}\"");
                    }
                }
            }
        }

        Assert.True(templates > 300, $"Only {templates} templates found; the scan is broken.");
        Assert.Empty(problems);
    }


    private async Task<SettingsActionResult> RunTestAsync(SessionRequest session) =>
        (await Broker.SendAsync(_time, SettingsOperations.RunAction, new SettingsActionRequest(session, AuditForwardingPolicy.SectionName, AuditForwardingTestAction.Key)))
        .PayloadAs<SettingsActionResult>()!;

    // Polls (moving the fake clock along when asked) until the background sender gets there.
    private async Task WaitForAsync(Func<bool> condition, bool advance = false)
    {
        for (var i = 0; i < 2000 && !condition(); i++)
        {
            if (advance || i % 10 == 9)
            {
                _time.Advance(TimeSpan.FromSeconds(5));
            }

            await Task.Delay(5, TestContext.Current.CancellationToken);
        }

        Assert.True(condition(), "The forwarder didn't get there.");
    }

    [GeneratedRegex(@"\[LoggerMessage\((?<args>.*?)\)\]\s*(?:private|internal|public)", RegexOptions.Singleline)]
    private static partial Regex LoggerMessageAttribute();

    [GeneratedRegex(@"Message\s*=\s*""(?<text>(?:[^""\\]|\\.)*)""")]
    private static partial Regex MessageArgument();

    [GeneratedRegex(@"\{(?<name>[A-Za-z_][A-Za-z0-9_]*)")]
    private static partial Regex Placeholder();

    [GeneratedRegex("(?i)pass|pwd|secret|token|otp|pin|answer|key|cookie|credential|code|hash|ticket|nonce|salt|pepper|unicode")]
    private static partial Regex SecretLikeName();

    /// <summary>A syslog server in memory: records what arrives, or refuses like an unreachable one.</summary>
    private sealed class FakeSyslog : ISyslogTransportFactory
    {
        private readonly System.Threading.Channels.Channel<string> _arrived = System.Threading.Channels.Channel.CreateUnbounded<string>();

        public ConcurrentQueue<(SyslogTarget Target, string Message)> Sent { get; } = new();

        public ConcurrentQueue<SyslogTarget> Targets { get; } = new();

        /// <summary>When set, connecting and sending fail with this reason.</summary>
        public string? Refuse { get; set; }

        /// <summary>When set, connecting (or sending) waits until it completes.</summary>
        public TaskCompletionSource? HoldConnect { get; set; }

        public TaskCompletionSource? HoldSend { get; set; }

        /// <summary>How many connections or sends have started waiting on a hold.</summary>
        public int Waiting => Volatile.Read(ref _waiting);

        private int _waiting;

        public async Task<ISyslogTransport> ConnectAsync(SyslogTarget target, CancellationToken cancellationToken)
        {
            Targets.Enqueue(target);
            await WaitAsync(HoldConnect, cancellationToken);
            return Refuse is { } reason ? throw new SyslogSendException(reason) : new Transport(this, target);
        }

        private async Task WaitAsync(TaskCompletionSource? hold, CancellationToken cancellationToken)
        {
            if (hold is not null)
            {
                Interlocked.Increment(ref _waiting);
                await hold.Task.WaitAsync(cancellationToken);
            }
        }

        public async Task<string> NextAsync()
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            return await _arrived.Reader.ReadAsync(timeout.Token);
        }

        private sealed class Transport(FakeSyslog server, SyslogTarget target) : ISyslogTransport
        {
            public async Task SendAsync(byte[] message, CancellationToken cancellationToken)
            {
                await server.WaitAsync(server.HoldSend, cancellationToken);
                if (server.Refuse is { } reason)
                {
                    throw new SyslogSendException(reason);
                }

                var text = Encoding.UTF8.GetString(message);
                server.Sent.Enqueue((target, text));
                server._arrived.Writer.TryWrite(text);
            }

            public void Dispose()
            {
            }
        }
    }
}
