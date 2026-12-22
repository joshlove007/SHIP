using Microsoft.Extensions.DependencyInjection;

namespace Ship.Tests.Hosting;

public class PortalPipelineTests
{
    [Fact]
    public async Task Change_password_says_so_when_the_rules_cannot_be_loaded()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        var page = System.Net.WebUtility.HtmlDecode(await client.GetStringAsync(new Uri("/password", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("We can't check new passwords right now, so you can't choose one yet.", page, StringComparison.Ordinal);
        Assert.Contains("Try again", page, StringComparison.Ordinal);
        // The button stays usable; pressing it says what's missing instead of sending anything.
        Assert.DoesNotMatch("<button[^>]*\\bdisabled\\b[^>]*>(\\s*<span[^>]*>)*\\s*Change password", page);
    }

    [Fact]
    public async Task Pages_can_only_be_framed_by_ship_itself_by_default()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/forgot-username", UriKind.Relative), TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        Assert.EndsWith("frame-ancestors 'self'", csp, StringComparison.Ordinal);
        Assert.Equal("SAMEORIGIN", Assert.Single(response.Headers.GetValues("X-Frame-Options")));
    }

    [Fact]
    public async Task Configured_origins_can_frame_pages_and_nothing_else_overrides_them()
    {
        using var factory = new PortalFactory(("Ship:Hosting:FrameAncestors:0", "https://homepage.josh-nas.com"));
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri("/forgot-username", UriKind.Relative), TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        Assert.EndsWith("frame-ancestors 'self' https://homepage.josh-nas.com", csp, StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("X-Frame-Options"));
    }

    [Theory]
    [InlineData("/broker/channel")]
    [InlineData("/broker/channel/")]
    [InlineData("/BROKER/Channel")]
    public async Task The_broker_channel_is_not_reachable_on_the_website_port(string path)
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public void The_setup_code_is_logged_at_startup_before_anyone_opens_setup()
    {
        using var factory = new PortalFactory();
        var logs = new Microsoft.Extensions.Logging.Testing.FakeLogCollector();
        using var configured = factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<Microsoft.Extensions.Logging.ILoggerProvider>(new Microsoft.Extensions.Logging.Testing.FakeLoggerProvider(logs))));

        _ = configured.Services;

        Assert.Contains(logs.GetSnapshot(), record => record.Message.Contains("setup code", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_setup_page_renders_while_no_broker_is_paired()
    {
        using var factory = new PortalFactory();
        using var client = factory.CreateClient();

        var html = await client.GetStringAsync(new Uri("/setup", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("Setup code", html, StringComparison.Ordinal);
        // Broker details describe the internal network; they stay hidden until the setup code is entered.
        Assert.DoesNotContain("No broker paired yet", html, StringComparison.Ordinal);
    }
}