using Ship.Core.Dock;

namespace Ship.Tests.Dock;

/// <summary>The checked-in Public Suffix List and the registrable domains it gives (pairing's same-site check).</summary>
public class PublicSuffixesTests
{
    // HomePort's DockSites.TwoLevelSuffixes (the Dock §13.1 heuristic): SHIP must know each of them, so the two apps never
    // disagree about whether a portal is on SHIP's site.
    public static TheoryData<string> HomePortTwoLevelSuffixes =>
    [
        "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        "co.nz", "net.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "co.kr", "or.kr",
        "com.br", "net.br", "org.br", "co.za", "org.za", "co.in", "net.in", "org.in", "firm.in",
        "com.cn", "net.cn", "org.cn", "com.mx", "com.ar", "com.tr", "com.sg", "com.hk", "com.tw", "co.il", "co.id",
    ];

    [Theory]
    [MemberData(nameof(HomePortTwoLevelSuffixes))]
    public void Every_suffix_HomePort_knows_is_a_public_suffix_here(string suffix)
    {
        Assert.Null(PublicSuffixes.RegistrableDomainOf(suffix));
        Assert.Equal("example." + suffix, PublicSuffixes.RegistrableDomainOf("ship.example." + suffix));
    }

    [Theory]
    [InlineData("ship.example.com", "example.com")]
    [InlineData("SHIP.Example.COM", "example.com")]
    [InlineData("example.com", "example.com")]
    [InlineData("com", null)]
    [InlineData("localhost", null)]
    [InlineData("ship.lab.localhost", "lab.localhost")]
    [InlineData("ship.example.com.", "example.com.")]
    [InlineData("duckdns.org", null)]
    [InlineData("alice.duckdns.org", "alice.duckdns.org")]
    [InlineData("home.alice.duckdns.org", "alice.duckdns.org")]
    [InlineData("nas.synology.me", "nas.synology.me")]
    [InlineData("ship.example.co.uk", "example.co.uk")]
    [InlineData("a.eu.ngrok.io", "a.eu.ngrok.io")]
    [InlineData("b.kawasaki.jp", null)]
    [InlineData("a.b.kawasaki.jp", "a.b.kawasaki.jp")]
    [InlineData("city.kawasaki.jp", "city.kawasaki.jp")]
    [InlineData("www.city.kawasaki.jp", "city.kawasaki.jp")]
    [InlineData("bücher.example", "xn--bcher-kva.example")]
    [InlineData("", null)]
    [InlineData(".", null)]
    [InlineData("a..example.com", null)]
    [InlineData(".example.com", null)]
    [InlineData("exa mple.com", null)]
    public void The_registrable_domain_follows_the_list(string host, string? site) =>
        Assert.Equal(site, PublicSuffixes.RegistrableDomainOf(host));

    [Fact]
    public void Rules_are_read_as_the_list_writes_them()
    {
        var rules = PublicSuffixes.Parse("""
            // a comment
            co.uk extra words are ignored
            *.wild.example
            !keep.wild.example
            bücher
            """);

        Assert.Contains("co.uk", rules.Suffixes);
        Assert.Contains("wild.example", rules.Wildcards);
        Assert.Contains("keep.wild.example", rules.Exceptions);
        Assert.Contains("xn--bcher-kva", rules.Suffixes);
        Assert.Equal("keep.wild.example", rules.RegistrableDomainOf("www.keep.wild.example"));
        Assert.Equal("a.other.wild.example", rules.RegistrableDomainOf("x.a.other.wild.example"));
    }

    [Fact]
    public void The_checked_in_list_is_the_upstream_file_unchanged()
    {
        // publicsuffix/list fb7b2f6c14cfb03225337305b59adbc9a0fadc1e (2026-12-23), the same file HomePort vendors. To update it,
        // replace src/Ship.Core/Dock/public_suffix_list.dat with https://publicsuffix.org/list/public_suffix_list.dat and change this hash.
        using var stream = typeof(PublicSuffixes).Assembly.GetManifestResourceStream(PublicSuffixes.ResourceName)!;
        var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(stream));
        Assert.Equal("7ecd6f01abce58910eafb7c4c6995ef2110c2bb1c492e25744cc0c9f4546d041", hash);
    }

    [Theory]
    [InlineData("https://home.example.com", "https://ship.example.com/", true)]
    [InlineData("https://home.example.com:8443", "https://ship.example.com/", true)]
    [InlineData("https://example.com", "ship.example.com", true)]
    [InlineData("https://home.lab.example.com", "ship.example.com", true)]
    [InlineData("https://home.example.co.uk", "ship.example.co.uk", true)]
    [InlineData("https://unrelated.co.uk", "ship.example.co.uk", false)]
    [InlineData("https://co.uk", "ship.co.uk", false)]
    [InlineData("https://home.lab.localhost", "ship.lab.localhost", true)]
    [InlineData("https://alice.duckdns.org", "bob.duckdns.org", false)]
    [InlineData("https://home.alice.duckdns.org", "ship.alice.duckdns.org", true)]
    [InlineData("https://alice.synology.me", "bob.synology.me", false)]
    [InlineData("https://alice.gitlab.io", "bob.gitlab.io", false)]
    [InlineData("https://alice.uk.com", "bob.uk.com", false)]
    [InlineData("https://a.eu.ngrok.io", "b.eu.ngrok.io", false)]
    [InlineData("https://evil.azurewebsites.net", "ship.azurewebsites.net", false)]
    [InlineData("https://a.b.kawasaki.jp", "c.b.kawasaki.jp", false)]
    [InlineData("https://a.city.kawasaki.jp", "b.city.kawasaki.jp", true)]
    [InlineData("https://home.example.com.", "ship.example.com", false)]
    [InlineData("https://home.example.com.", "ship.example.com.", false)]
    [InlineData("https://co.uk", "https://co.uk/", false)]
    [InlineData("http://home.example.com", "https://ship.example.com/", false)]
    [InlineData("https://home.example.com", "http://ship.example.com/", false)]
    [InlineData("http://home.example.com", "http://ship.example.com/", false)]
    [InlineData("https://192.168.1.10", "192.168.1.11", false)]
    [InlineData("https://192.168.1.10", "192.168.1.10", false)]
    [InlineData("https://ship.example.com", "https://ship.example.com@evil.example/", false)]
    [InlineData("https://xn--bcher-kva.example", "shop.bücher.example", true)]
    public void Names_under_one_registrable_domain_are_one_site(string host, string app, bool same) =>
        Assert.Equal(same, DockOrigin.LooksSameSite(host, app, InsideTheList));

    [Fact]
    public void Without_a_list_nothing_is_one_site()
    {
        Assert.False(DockOrigin.LooksSameSiteBy("https://home.example.com", "ship.example.com", null));
        Assert.False(DockOrigin.LooksSameSiteBy("https://ship.example.com", "ship.example.com", null));
    }

    /// <summary>A clock 30 days after the list: expected-true rows don't start failing once the checked-in list ages.</summary>
    internal static TimeProvider InsideTheList => DaysAfterTheList(30);

    internal static Microsoft.Extensions.Time.Testing.FakeTimeProvider DaysAfterTheList(int days) =>
        new(new DateTimeOffset(PublicSuffixes.PinnedCommitDate.AddDays(days).ToDateTime(new TimeOnly(12, 0)), TimeSpan.Zero));

    [Theory]
    [InlineData(0, ListAge.Current)]
    [InlineData(179, ListAge.Current)]
    [InlineData(180, ListAge.Old)]
    [InlineData(181, ListAge.Old)]
    [InlineData(364, ListAge.Old)]
    [InlineData(365, ListAge.Old)]
    [InlineData(366, ListAge.Outdated)]
    public void The_list_warns_after_180_days_and_is_not_known_after_365(int days, ListAge age) =>
        Assert.Equal(age, PublicSuffixes.Age(DaysAfterTheList(days)));

    [Theory]
    [InlineData(181, true)]
    [InlineData(364, true)]
    [InlineData(366, false)]
    public void An_outdated_list_makes_nothing_the_same_site(int days, bool sameSite)
    {
        var clock = DaysAfterTheList(days);
        Assert.Equal(sameSite, DockOrigin.LooksSameSite("https://home.example.com", "https://ship.example.com/", clock));
        Assert.Equal(sameSite, Ship.Portal.Components.Pages.ConnectDock.AccountPagesByDefault("https://home.example.com", "https://ship.example.com/", clock));
        Assert.Equal(sameSite, DockOrigin.LooksSameSite("https://ship.example.com", "https://ship.example.com/", clock));
    }

    [Fact]
    public void The_list_is_dated_by_its_version_line_or_else_the_pinned_commit()
    {
        Assert.Null(PublicSuffixes.List.Version);
        Assert.Equal(new DateOnly(2026, 12, 23), PublicSuffixes.List.Date);
        var dated = PublicSuffixes.Parse("// VERSION: 2027-03-01_10-00-00_UTC\ncom\n");
        Assert.Equal(new DateOnly(2027, 3, 1), dated.Date);
        // 200 days after the pinned date is 132 after the VERSION line: current by the line, old by the pin.
        Assert.Equal(ListAge.Current, dated.AgeOn(DaysAfterTheList(200)));
        Assert.Equal(ListAge.Old, PublicSuffixes.List.AgeOn(DaysAfterTheList(200)));
    }

    // Dock 1.7.0 §13.1, row by row.
    [Theory]
    [InlineData("https://home.example.com", "https://ship.example.com/", true)]
    [InlineData("https://example.com", "https://ship.example.com:8443/", true)]
    [InlineData("https://home.example.co.uk", "https://ship.example.co.uk/", true)]
    [InlineData("https://home.one.github.io", "https://ship.one.github.io/", true)]
    [InlineData("https://one.co.uk", "https://two.co.uk/", false)]
    [InlineData("https://one.github.io", "https://two.github.io/", false)]
    [InlineData("https://ship.example.com", "https://ship.example.net/", false)]
    [InlineData("http://home.example.com", "https://ship.example.com/", false)]
    [InlineData("https://home.example.com.", "https://ship.example.com/", false)]
    [InlineData("https://192.168.1.10", "https://192.168.1.11/", false)]
    [InlineData("https://192.168.1.10", "https://192.168.1.10/", false)]
    [InlineData("https://home", "https://ship/", false)]
    [InlineData("https://ship", "https://ship/", false)]
    [InlineData("https://ship.example.com", "https://ship.example.com/", true)]
    [InlineData("https://github.io", "https://ship.github.io/", false)]
    [InlineData("https://co.uk", "https://ship.co.uk/", false)]
    [InlineData("https://HOME.Example.COM", "https://ship.example.com/", true)]
    [InlineData("https://home.xn--bcher-kva.example", "https://ship.bücher.example/", true)]
    public void Dock_13_1_table(string host, string app, bool same) =>
        Assert.Equal(same, DockOrigin.LooksSameSite(host, app, DaysAfterTheList(1)));
}

/// <summary>Approving a portal needs a fresh sign-in whatever "Confirm it's you" says (design D1).</summary>
public class PairingConfirmTests
{
    private static readonly DateTimeOffset Past = new(2027, 1, 1, 11, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Soon = new(2027, 1, 1, 12, 5, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Later = new(2027, 1, 1, 20, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Approving_a_portal_goes_by_the_sign_in_itself_even_with_both_choices_relaxed()
    {
        // "Who SHIP trusts" and "Protected accounts" both relaxed: their windows run far ahead, the sign-in is old.
        var relaxed = new Ship.Channel.AdminCapabilities(true, true, Later, false, FreshSignInNotAsked: true, StrictRecentSignInUntil: Later)
        {
            ByGroup = true,
            TrustRecentSignInUntil = Later,
            ProofUntil = Past,
        };

        Assert.Equal(Later, Ship.Portal.Broker.AdminClient.RecentUntil(relaxed, alwaysAsks: true, fresh: false));
        Assert.Equal(Past, Ship.Portal.Broker.AdminClient.RecentUntil(relaxed, alwaysAsks: true, fresh: true));
        Assert.Equal(Soon, Ship.Portal.Broker.AdminClient.RecentUntil(relaxed with { ProofUntil = Soon }, alwaysAsks: true, fresh: true));
    }

    [Fact]
    public void Approving_a_portal_is_never_looser_than_the_trust_group_and_an_older_broker_always_asks()
    {
        var strictTrust = new Ship.Channel.AdminCapabilities(true, true, Later, false) { ByGroup = true, TrustRecentSignInUntil = Soon, ProofUntil = Later };
        var oldBroker = new Ship.Channel.AdminCapabilities(true, true, Later, false, StrictRecentSignInUntil: Later) { ByGroup = true, TrustRecentSignInUntil = Later };

        Assert.Equal(Soon, Ship.Portal.Broker.AdminClient.RecentUntil(strictTrust, alwaysAsks: true, fresh: true));
        Assert.Null(Ship.Portal.Broker.AdminClient.RecentUntil(oldBroker, alwaysAsks: true, fresh: true));
    }

    [Fact]
    public void A_broker_too_old_to_tell_a_fresh_sign_in_is_named_not_answered_with_another_sign_in()
    {
        var now = new DateTimeOffset(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var oldBroker = new Ship.Channel.AdminCapabilities(true, true, Later, false, StrictRecentSignInUntil: Later) { ByGroup = true, TrustRecentSignInUntil = Later };
        var current = oldBroker with { NewStepUpOffered = true, ProofOffered = true };

        static (bool, string?) Pair(Ship.Channel.AdminCapabilities value, DateTimeOffset now) =>
            Ship.Portal.Broker.AdminClient.Decide(value, alwaysAsks: true, fresh: true, hostTrust: true, now);
        static (bool, string?) NoStepUps(Ship.Channel.AdminCapabilities value, DateTimeOffset now) =>
            Ship.Portal.Broker.AdminClient.Decide(value, alwaysAsks: true, fresh: true, hostTrust: false, now);
        var signIn = (false, (string?)Ship.Channel.AdminErrorCodes.ReauthenticationRequired);

        // Signing in again can't help with a broker too old to say, so it's named instead of the sign-in loop.
        Assert.Equal((false, Ship.Portal.Broker.AdminClient.BrokerTooOld), Pair(oldBroker, now));
        Assert.Equal((false, Ship.Portal.Broker.AdminClient.BrokerTooOld), Pair(oldBroker with { MicrosoftSignInTimeMissing = true }, now));
        // Nor with this session's own Microsoft sign-in missing its time.
        Assert.Equal((false, Ship.Portal.Broker.AdminClient.SignInTimeMissing), Pair(current with { MicrosoftSignInTimeMissing = true }, now));
        // The broker-wide flag alone is someone's Microsoft token: an admin whose own sign-in time is known signs in again.
        Assert.Equal(signIn, Pair(current with { MicrosoftSignInTimeMissing = true, ProofUntil = Past }, now));
        Assert.Equal(signIn, NoStepUps(oldBroker with { ProofOffered = true }, now));
        // A Dock 1.6 broker goes by its new step-ups, even without ProofUntil (they're stricter), and never blames Microsoft.
        var stepUps = oldBroker with { NewStepUpOffered = true };
        Assert.Equal(signIn, Pair(stepUps, now));
        Assert.Equal(signIn, Pair(stepUps with { MicrosoftSignInTimeMissing = true }, now));
        Assert.Equal((true, (string?)null), Pair(stepUps with { NewStepUpUntil = Soon }, now));
        Assert.Equal(signIn, Pair(stepUps with { NewStepUpUntil = now }, now));
        // Otherwise the sign-in itself.
        Assert.Equal((true, (string?)null), NoStepUps(current with { ProofUntil = Soon }, now));
        Assert.Equal(signIn, NoStepUps(current with { ProofUntil = Past }, now));
    }
}
