using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Broker;
using Ship.Portal.Hosting;

namespace Ship.Tests.Channel;

public sealed class EnrollmentTests : IDisposable
{
    private const string BrokerFingerprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    private static readonly Uri ChannelUrl = new("wss://192.168.0.113:21444/broker/channel");

    private readonly TempDirectory _data = new();
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));
    private readonly BrokerTrustStore _trust;
    private readonly EnrollmentService _enrollment;

    public EnrollmentTests()
    {
        _trust = new BrokerTrustStore(_data.Path);
        var identity = PortalChannelIdentity.LoadOrCreate(PrivateDirectory.Ensure(Path.Combine(_data.Path, "keys")));
        _enrollment = new EnrollmentService(_trust, identity, _time);
    }

    public void Dispose() => _data.Dispose();

    [Fact]
    public void A_code_pins_the_broker_and_works_only_once()
    {
        var token = _enrollment.Create(ChannelUrl);

        Assert.True(_enrollment.TryEnroll(token.Code, BrokerFingerprint));
        Assert.True(_trust.IsTrusted(BrokerFingerprint));
        Assert.False(_enrollment.TryEnroll(token.Code, "0000000000000000000000000000000000000000000000000000000000000000"));
        Assert.True(new BrokerTrustStore(_data.Path).IsTrusted(BrokerFingerprint));
    }

    [Fact]
    public void Expired_wrong_or_replaced_codes_pin_nothing()
    {
        var replaced = _enrollment.Create(ChannelUrl);
        var token = _enrollment.Create(ChannelUrl);

        Assert.False(_enrollment.TryEnroll(replaced.Code, BrokerFingerprint));
        Assert.False(_enrollment.TryEnroll("not-the-code", BrokerFingerprint));
        Assert.False(_enrollment.TryEnroll(null, BrokerFingerprint));

        _time.Advance(EnrollmentService.CodeLifetime + TimeSpan.FromSeconds(1));
        Assert.False(_enrollment.TryEnroll(token.Code, BrokerFingerprint));
        Assert.Null(_trust.Current);
    }

    [Fact]
    public void The_token_carries_the_portal_certificate_pin_and_only_wss_addresses_are_allowed()
    {
        var identity = PortalChannelIdentity.LoadOrCreate(PrivateDirectory.Ensure(Path.Combine(_data.Path, "keys")));

        Assert.Equal(identity.Fingerprint, _enrollment.Create(ChannelUrl).PortalFingerprint);
        Assert.Throws<ArgumentException>(() => _enrollment.Create(new Uri("ws://192.168.0.113:8443/broker/channel")));
    }

    [Fact]
    public void Setup_code_is_logged_unlocks_setup_and_locks_out_after_repeated_guesses()
    {
        var logger = new FakeLogger<SetupCodeService>();
        var setup = new SetupCodeService(_trust, logger);
        var code = System.Text.RegularExpressions.Regex.Match(logger.LatestRecord.Message, "[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}").Value;

        Assert.True(setup.Verify(code.ToLowerInvariant()));
        for (var i = 0; i < 10; i++)
        {
            Assert.False(setup.Verify("AAAA-AAAA-AAAA"));
        }

        Assert.True(setup.IsLockedOut);
        Assert.False(setup.Verify(code));
    }

    [Fact]
    public void Setup_closes_once_a_broker_is_paired()
    {
        _trust.Trust(BrokerFingerprint, _time.GetUtcNow());
        var logger = new FakeLogger<SetupCodeService>();

        var setup = new SetupCodeService(_trust, logger);

        Assert.False(setup.IsSetupOpen);
        Assert.Empty(logger.Collector.GetSnapshot());
    }
}
