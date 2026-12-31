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
        var csp = SecurityHeaders.BuildContentSecurityPolicy(["https://homepage.example.com/", " https://other.example:8443 "]);

        Assert.EndsWith("frame-ancestors 'self' https://homepage.example.com https://other.example:8443", csp, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("*")]
    [InlineData("homepage.example.com")]
    [InlineData("https://homepage.example.com; script-src *")]
    [InlineData("https://homepage.example.com/path")]
    [InlineData("javascript:alert(1)")]
    [InlineData("https://user:pass@homepage.example.com")]
    public void Anything_but_a_bare_origin_is_rejected(string origin)
    {
        Assert.Throws<InvalidOperationException>(() => SecurityHeaders.BuildContentSecurityPolicy([origin]));
    }
}
