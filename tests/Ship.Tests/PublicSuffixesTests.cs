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
    [InlineData("https://home.example.com.", "ship.example.com.", true)]
    [InlineData("http://home.example.com", "https://ship.example.com/", false)]
    [InlineData("https://home.example.com", "http://ship.example.com/", false)]
    [InlineData("http://home.example.com", "http://ship.example.com/", true)]
    [InlineData("https://192.168.1.10", "192.168.1.11", false)]
    [InlineData("https://192.168.1.10", "192.168.1.10", true)]
    [InlineData("https://ship.example.com", "https://ship.example.com@evil.example/", false)]
    [InlineData("https://xn--bcher-kva.example", "shop.bücher.example", true)]
    public void Names_under_one_registrable_domain_are_one_site(string host, string app, bool same) =>
        Assert.Equal(same, DockOrigin.LooksSameSite(host, app));

    [Fact]
    public void Without_a_list_only_the_same_name_is_one_site()
    {
        Assert.False(DockOrigin.LooksSameSite("https://home.example.com", "ship.example.com", null));
        Assert.True(DockOrigin.LooksSameSite("https://ship.example.com", "ship.example.com", null));
    }
}
