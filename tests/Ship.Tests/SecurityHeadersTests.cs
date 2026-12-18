using Ship.Portal.Hosting;

namespace Ship.Tests.Hosting;

public class SecurityHeadersTests
{
    [Fact]
    public void Frame_ancestors_only_allow_self_by_default()
    {
        var csp = SecurityHeaders.BuildContentSecurityPolicy([]);

        Assert.EndsWith("frame-ancestors 'self'", csp, StringComparison.Ordinal);
        // Blazor's <base href="/"> must be allowed or the browser ignores it.
        Assert.Contains("base-uri 'self'", csp, StringComparison.Ordinal);
    }

    [Fact]
    public void Configured_embed_origins_are_added_to_frame_ancestors()
    {
        var csp = SecurityHeaders.BuildContentSecurityPolicy(["https://homepage.josh-nas.com/", " https://other.example:8443 "]);

        Assert.EndsWith("frame-ancestors 'self' https://homepage.josh-nas.com https://other.example:8443", csp, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("homepage.josh-nas.com")]
    [InlineData("https://homepage.josh-nas.com; script-src *")]
    [InlineData("https://homepage.josh-nas.com/path")]
    [InlineData("javascript:alert(1)")]
    [InlineData("https://user:pass@homepage.josh-nas.com")]
    public void Anything_but_a_bare_origin_is_rejected(string origin)
    {
        Assert.Throws<InvalidOperationException>(() => SecurityHeaders.BuildContentSecurityPolicy([origin]));
    }
}
