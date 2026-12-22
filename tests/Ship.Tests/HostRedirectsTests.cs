using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Ship.Portal.Hosting;

namespace Ship.Tests.Hosting;

public class HostRedirectsTests
{
    private static readonly (string, string)[] Settings =
    [
        ("Ship:Hosting:PublicUrl", "https://ship.josh-nas.com"),
        ("Ship:Hosting:HostRedirects:ad.josh-nas.com", "/admin"),
        ("Ship:Hosting:HostRedirects:passwordreset.josh-nas.com", "/"),
    ];

    private static async Task<HttpResponseMessage> GetAsync(PortalFactory factory, string host, string path = "/signin", string? forwardedHost = null)
    {
        using var client = factory.CreateClient(new() { AllowAutoRedirect = false });
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(path, UriKind.Relative));
        request.Headers.Host = host;
        if (forwardedHost is not null)
        {
            request.Headers.Add("X-Forwarded-Host", forwardedHost);
        }

        return await client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Extra_host_names_redirect_to_their_path_on_the_public_url_and_other_hosts_are_served_as_before()
    {
        using var factory = new PortalFactory(Settings);

        using var admin = await GetAsync(factory, "AD.josh-nas.com", "/anything/else?q=ann");
        using var reset = await GetAsync(factory, "passwordreset.josh-nas.com:443", "/");
        using var health = await GetAsync(factory, "ad.josh-nas.com", "/healthz");
        using var ready = await GetAsync(factory, "ad.josh-nas.com", "/healthz/ready");
        using var canonical = await GetAsync(factory, "ship.josh-nas.com");
        using var unknown = await GetAsync(factory, "elsewhere.example.com");

        Assert.Equal(HttpStatusCode.Redirect, admin.StatusCode);
        Assert.Equal("https://ship.josh-nas.com/admin?q=ann", admin.Headers.Location?.OriginalString);
        Assert.Equal("https://ship.josh-nas.com/", reset.Headers.Location?.OriginalString);
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Equal(HttpStatusCode.OK, canonical.StatusCode);
        Assert.Equal(HttpStatusCode.OK, unknown.StatusCode);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("203.0.113.9", false)]
    public async Task X_Forwarded_Host_only_counts_from_a_trusted_proxy(string remote, bool redirected)
    {
        using var factory = new PortalFactory(Settings)
        {
            TestServices = services => services.AddSingleton<IStartupFilter>(new RemoteAddress(IPAddress.Parse(remote))),
        };

        using var response = await GetAsync(factory, "ship.josh-nas.com", forwardedHost: "ad.josh-nas.com");

        Assert.Equal(redirected ? HttpStatusCode.Redirect : HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(null, "ad.example.com", "/admin")]
    [InlineData("https://ship.example.com/portal", "ad.example.com", "/admin")]
    [InlineData("https://ship.example.com", "ad.example.com", "https://evil.example/admin")]
    [InlineData("https://ship.example.com", "ad.example.com", "//evil.example/admin")]
    [InlineData("https://ship.example.com", "ad.example.com", "/\\evil.example")]
    [InlineData("https://ship.example.com", "ad.example.com", "/admin?next=x")]
    [InlineData("https://ship.example.com", "ad.example.com:8443", "/admin")]
    [InlineData("https://ship.example.com", "ship.example.com", "/admin")]
    [InlineData("https://ship.example.com.", "ship.example.com", "/admin")]
    [InlineData("https://SHIP.example.com", "ship.example.com.", "/admin")]
    public void Settings_that_could_redirect_anywhere_unexpected_stop_the_portal_starting(string? publicUrl, string host, string path)
    {
        var options = new PortalHostingOptions { PublicUrl = publicUrl };
        options.HostRedirects[host] = path;

        Assert.Throws<InvalidOperationException>(() => HostRedirects.From(options));
    }

    [Fact]
    public void Long_or_unusual_queries_are_left_behind()
    {
        var options = new PortalHostingOptions { PublicUrl = "https://ship.example.com" };
        options.HostRedirects["ad.example.com"] = "/admin";
        var redirects = HostRedirects.From(options)!;

        Assert.Equal("https://ship.example.com/admin", redirects.TargetFor("ad.example.com", new QueryString("?" + new string('a', HostRedirects.MaxQueryLength))));
        Assert.Equal("https://ship.example.com/admin", redirects.TargetFor("ad.example.com.", QueryString.FromUriComponent("?q=caf\u00e9")));
        Assert.Null(redirects.TargetFor("ship.example.com", QueryString.Empty));
    }

    private sealed class RemoteAddress(IPAddress address) : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, nextMiddleware) =>
            {
                context.Connection.RemoteIpAddress = address;
                return nextMiddleware(context);
            });
            next(app);
        };
    }
}
