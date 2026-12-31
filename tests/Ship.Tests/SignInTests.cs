using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

/// <summary>A running portal with the real broker logic connected over an in-memory channel and a fake directory.</summary>
internal sealed partial class PortalWithBroker : IAsyncDisposable
{
    private readonly System.Net.WebSockets.WebSocket _brokerSocket;
    private readonly Task _hubTask;
    private readonly Task _brokerTask;

    private PortalWithBroker(PortalFactory factory, FakeDirectory directory, System.Net.WebSockets.WebSocket brokerSocket, Task hubTask, Task brokerTask)
    {
        Factory = factory;
        Directory = directory;
        _brokerSocket = brokerSocket;
        _hubTask = hubTask;
        _brokerTask = brokerTask;
    }

    public PortalFactory Factory { get; }

    public FakeDirectory Directory { get; }

    /// <param name="policy">Broker policy, as for <see cref="TestBroker.Create"/>.</param>
    /// <param name="brokerServices">Broker-side registrations such as a fake mailer.</param>
    /// <param name="factory">A pre-configured portal, for example one served by Kestrel for the dev harness.</param>
    /// <param name="brokerBuilt">Sees the broker's services once they're built, for example to start its background work.</param>
    /// <param name="wrapBroker">Wraps the broker's handler, to see what the portal asks of it.</param>
    /// <param name="brokerPolicies">Registrations that bind sections of the broker's policy, such as backups.</param>
    public static async Task<PortalWithBroker> StartAsync(
        TimeProvider? portalTime = null, IDictionary<string, string?>? policy = null, Action<IServiceCollection>? brokerServices = null,
        PortalFactory? factory = null, Ship.Broker.Core.Settings.IPolicyFile? policyFile = null, Action<IServiceProvider>? brokerBuilt = null,
        Func<IBrokerRequestHandler, IBrokerRequestHandler>? wrapBroker = null,
        Action<IServiceCollection, Microsoft.Extensions.Configuration.IConfiguration>? brokerPolicies = null)
    {
        factory ??= new PortalFactory
        {
            TestServices = portalTime is null ? null : services => services.AddSingleton(portalTime),
        };
        var directory = new FakeDirectory();
        var hub = factory.Services.GetRequiredService<BrokerHub>();
        var (server, client) = WebSocketPair.Create();
        // Portal and broker share one clock, as they effectively do in real life.
        var time = portalTime ?? TimeProvider.System;
        var handler = TestBroker.Create(directory, time, policy: policy, services: brokerServices, policyFile: policyFile, built: brokerBuilt, policies: brokerPolicies);
        var broker = new BrokerChannelClient(wrapBroker?.Invoke(handler) ?? handler, new ReplayGuard(time), NullLogger<BrokerChannelClient>.Instance);
        var hubTask = hub.RunConnectionAsync(server, CancellationToken.None);
        var brokerTask = broker.RunSessionAsync(client, new BrokerHello(ChannelProtocol.Version, "test", "DC1", "example.test"), CancellationToken.None);
        for (var i = 0; i < 200 && !hub.Status.IsConnected; i++)
        {
            await Task.Delay(10);
        }

        return new PortalWithBroker(factory, directory, client, hubTask, brokerTask);
    }

    /// <summary>Drops the broker's connection, as when the DC restarts.</summary>
    public void DisconnectBroker() => _brokerSocket.Abort();

    public HttpClient CreateBrowser() =>
        Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

    /// <summary>Loads the sign-in page (for its antiforgery cookie and token) and posts the form like a browser.</summary>
    public static async Task<HttpResponseMessage> PostSignInAsync(HttpClient browser, string username, string password, string? returnUrl = null)
    {
        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative));
        var field = new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = AntiforgeryToken(page),
            ["username"] = username,
            ["password"] = password,
        };
        if (returnUrl is not null)
        {
            field["returnUrl"] = returnUrl;
        }

        using var content = new FormUrlEncodedContent(field);
        return await browser.PostAsync(new Uri("/auth/signin", UriKind.Relative), content);
    }

    public static string AntiforgeryToken(string html)
    {
        var input = TokenInput().Match(html).Value;
        return WebUtility.HtmlDecode(TokenValue().Match(input).Groups[1].Value);
    }

    /// <summary>
    /// Downloads like an Export button: a form post to <paramref name="url"/> with the antiforgery token of a page this browser
    /// loaded (or <paramref name="token"/>; an empty one leaves it out).
    /// </summary>
    public static async Task<HttpResponseMessage> PostDownloadAsync(HttpClient browser, string url, string? token = null)
    {
        token ??= AntiforgeryToken(await browser.GetStringAsync(new Uri("/me", UriKind.Relative)));
        var fields = new Dictionary<string, string>();
        if (token.Length > 0)
        {
            fields["__RequestVerificationToken"] = token;
        }

        using var content = new FormUrlEncodedContent(fields);
        return await browser.PostAsync(new Uri(url, UriKind.Relative), content);
    }

    /// <summary><see cref="PostDownloadAsync"/>, for a download that must work: its text.</summary>
    public static async Task<string> DownloadStringAsync(HttpClient browser, string url)
    {
        using var response = await PostDownloadAsync(browser, url);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync();
    }

    public async ValueTask DisposeAsync()
    {
        _brokerSocket.Abort();
        await Task.WhenAll(_hubTask, _brokerTask).ContinueWith(_ => { }, TaskScheduler.Default);
        await Factory.DisposeAsync();
    }

    [GeneratedRegex("<input[^>]*__RequestVerificationToken[^>]*>")]
    private static partial Regex TokenInput();

    [GeneratedRegex("value=\"([^\"]+)\"")]
    private static partial Regex TokenValue();
}

public partial class SignInTests
{
    [Fact]
    public async Task Signing_in_through_the_broker_opens_the_profile()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");

        Assert.Equal(HttpStatusCode.Redirect, signIn.StatusCode);
        Assert.Equal("/me", signIn.Headers.Location?.OriginalString);
        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        Assert.Contains("Jordan Langley", profile, StringComparison.Ordinal);
        Assert.Contains("Homepage Admin", profile, StringComparison.Ordinal);
        Assert.Contains("jordan@personal.example", profile, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("jordan.langley", "wrong-password")]
    [InlineData("nobody.here", FakeDirectory.Password)]
    public async Task Failed_sign_ins_return_to_the_form_with_one_generic_error_and_no_session(string username, string password)
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, username, password);

        Assert.Equal(HttpStatusCode.Redirect, signIn.StatusCode);
        Assert.Equal("/signin?error=invalid_credentials", signIn.Headers.Location?.OriginalString);
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, profile.StatusCode);
    }

    [Fact]
    public async Task The_profile_needs_a_signed_in_user()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("http://localhost/signin?returnUrl=%2Fme", response.Headers.Location?.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://evil.example/")]
    [InlineData("//evil.example/")]
    [InlineData("/\\evil.example")]
    public async Task Sign_in_never_redirects_to_another_site(string returnUrl)
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, returnUrl);

        Assert.Equal("/", signIn.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Sign_in_posts_without_an_antiforgery_token_are_rejected()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["username"] = "jordan.langley", ["password"] = FakeDirectory.Password });

        using var response = await browser.PostAsync(new Uri("/auth/signin", UriKind.Relative), content, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Signing_out_ends_the_session()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);
        var page = PageField().Match(home).Groups[1].Value;
        string? signedOutFrom = null;
        portal.Factory.Services.GetRequiredService<Ship.Portal.Auth.SessionActivity>().SignedOut += (_, from) => signedOutFrom = from;
        using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(home), ["page"] = page });
        using var signOut = await browser.PostAsync(new Uri("/auth/signout", UriKind.Relative), content, ct);

        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        // The plain sign-in page, not "Your session has ended", and the page the button was on is told apart.
        Assert.Equal("/signin", signOut.Headers.Location?.OriginalString);
        Assert.NotEmpty(page);
        Assert.Equal(page, signedOutFrom);
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.Redirect, profile.StatusCode);
    }

    [Theory]
    [InlineData("/dock/surface/account-security", "/dock/surface/account-security")]
    [InlineData("/me", "/signin")]
    [InlineData("//evil.example/dock/surface/account-security", "/signin")]
    public async Task Switch_account_on_a_Dock_surface_signs_out_back_to_that_surface_only(string surface, string expected)
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();
        var home = await browser.GetStringAsync(new Uri("/", UriKind.Relative), ct);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(home),
            [Ship.Portal.Auth.ShipAuthentication.SurfaceReturnField] = surface,
        });

        using var signOut = await browser.PostAsync(new Uri("/auth/signout", UriKind.Relative), content, ct);

        Assert.Equal(expected, signOut.Headers.Location?.OriginalString);
    }

    [Theory]
    [InlineData("https://localhost", "__Host-")]
    [InlineData("http://localhost", "")]
    public async Task Over_https_the_session_cookie_is_a_Host_cookie_and_the_plain_name_is_ignored(string address, string prefix)
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false, BaseAddress = new Uri(address) });
        var ct = TestContext.Current.CancellationToken;
        using var signInPage = await browser.GetAsync(new Uri("/signin", UriKind.Relative), ct);
        var antiforgery = CookiePair(signInPage, prefix + "ship.antiforgery");
        using var signInForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(await signInPage.Content.ReadAsStringAsync(ct)),
            ["username"] = "jordan.langley",
            ["password"] = FakeDirectory.Password,
        });

        using var signedIn = await SendAsync(browser, HttpMethod.Post, "/auth/signin", antiforgery, signInForm);

        Assert.Equal("/", signedIn.Headers.Location?.OriginalString);
        var cookie = Assert.Single(SetCookies(signedIn), cookie => cookie.StartsWith(prefix + "ship.session=", StringComparison.Ordinal));
        var attributes = cookie.Split(';', StringSplitOptions.TrimEntries).Skip(1).Select(attribute => attribute.ToLowerInvariant()).ToList();
        Assert.Contains("path=/", attributes);
        Assert.Contains("httponly", attributes);
        Assert.Equal(prefix.Length > 0, attributes.Contains("secure"));
        Assert.DoesNotContain(attributes, attribute => attribute.StartsWith("domain=", StringComparison.Ordinal));
        var session = cookie.Split(';')[0];
        var value = session[(session.IndexOf('=', StringComparison.Ordinal) + 1)..];

        using var profile = await SendAsync(browser, HttpMethod.Get, "/me", session);
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
        if (prefix.Length > 0)
        {
            // Under its plain name (an old cookie, or one another site on the domain planted) it's ignored, and a planted
            // plain one next to the real one doesn't get in its way.
            using var plain = await SendAsync(browser, HttpMethod.Get, "/me", "ship.session=" + value);
            using var planted = await SendAsync(browser, HttpMethod.Get, "/me", $"ship.session=planted; {session}");
            Assert.Equal(HttpStatusCode.Redirect, plain.StatusCode);
            Assert.Equal(HttpStatusCode.OK, planted.StatusCode);
        }

        // Signing out deletes the same cookie.
        using var home = await SendAsync(browser, HttpMethod.Get, "/", $"{session}; {antiforgery}");
        using var signOutForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(await home.Content.ReadAsStringAsync(ct)),
        });
        using var signedOut = await SendAsync(browser, HttpMethod.Post, "/auth/signout", $"{session}; {antiforgery}", signOutForm);
        using var afterwards = await SendAsync(browser, HttpMethod.Get, "/me", session);

        Assert.Equal("/signin", signedOut.Headers.Location?.OriginalString);
        Assert.Contains(SetCookies(signedOut), deleted => deleted.StartsWith(prefix + "ship.session=;", StringComparison.Ordinal) &&
            deleted.Contains("path=/", StringComparison.OrdinalIgnoreCase) && deleted.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(HttpStatusCode.Redirect, afterwards.StatusCode);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void Only_the_exact_Host_prefix_counts_and_protected_cookies_under_other_names_are_dropped(bool plantedFirst, bool manyCookies)
    {
        // Some browsers enforce the prefix's rules only for that exact spelling, so "__host-" could have been planted. ASP.NET
        // Core merges names that differ only in case (with more than a few cookies, keeping the first name and the last
        // value), so this works on the header as sent.
        string[] real = ["__Host-ship.session=real", "__Host-ship.sessionC1=chunk"];
        string[] planted = ["ship.session=planted", "SHIP.SESSION=planted", "__host-ship.session=planted", "__HOST-ship.sessionC1=planted", "__host-ship.antiforgery=planted"];
        var others = manyCookies ? Enumerable.Range(0, 12).Select(i => $"other{i}=x") : [];
        string[] cookies = [.. plantedFirst ? planted.Concat(real) : real.Concat(planted), .. others, "ship-theme=dark"];
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Request.Headers.Cookie = Ship.Portal.Hosting.HostCookies.ForSecureRequest(string.Join("; ", cookies));

        var parsed = context.Request.Cookies;

        Assert.Equal("real", parsed["ship.session"]);
        Assert.Equal("chunk", parsed["ship.sessionC1"]);
        Assert.Null(parsed["ship.antiforgery"]);
        Assert.Null(parsed["__Host-ship.session"]);
        Assert.Equal("dark", parsed["ship-theme"]);
        Assert.Null(Ship.Portal.Hosting.HostCookies.ForSecureRequest("ship-theme=dark; other=1"));
    }
    private static IEnumerable<string> SetCookies(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var values) ? values : [];

    /// <summary>The <c>name=value</c> part of the cookie <paramref name="name"/> that <paramref name="response"/> set.</summary>
    private static string CookiePair(HttpResponseMessage response, string name) =>
        SetCookies(response).Single(cookie => cookie.StartsWith(name + "=", StringComparison.Ordinal)).Split(';')[0];

    private static async Task<HttpResponseMessage> SendAsync(HttpClient browser, HttpMethod method, string path, string cookies, HttpContent? content = null)
    {
        using var request = new HttpRequestMessage(method, new Uri(path, UriKind.Relative)) { Content = content };
        request.Headers.Add("Cookie", cookies);
        return await browser.SendAsync(request, TestContext.Current.CancellationToken);
    }
    [Fact]
    public async Task An_idle_session_is_signed_out_but_an_active_one_stays_signed_in()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        await using var portal = await PortalWithBroker.StartAsync(time);
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        time.Advance(TimeSpan.FromMinutes(20));
        Assert.Contains("Homepage Admin", await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct), StringComparison.Ordinal);

        time.Advance(TimeSpan.FromMinutes(20));
        Assert.Contains("Homepage Admin", await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct), StringComparison.Ordinal);

        time.Advance(Ship.Portal.Auth.SessionActivity.IdleTimeout);
        using var idle = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.Redirect, idle.StatusCode);
    }

    [Fact]
    public async Task Sign_out_requires_an_antiforgery_token()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        using var content = new FormUrlEncodedContent(new Dictionary<string, string>());
        using var forced = await browser.PostAsync(new Uri("/auth/signout", UriKind.Relative), content, ct);

        Assert.Equal(HttpStatusCode.BadRequest, forced.StatusCode);
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
    }

    [Fact]
    public async Task A_password_that_must_be_changed_is_shown_as_such()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        portal.Directory.ProfileMustChange = true;
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("Must be changed", profile, StringComparison.Ordinal);
        Assert.DoesNotContain("Doesn&#x27;t expire", profile, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_password_expired_past_changing_points_to_a_reset_not_the_change_page()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(
            new Uri($"/signin?error={BrokerErrorCodes.PasswordExpiredNoChange}", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("it's too old to change it here", page, StringComparison.Ordinal);
        Assert.Contains("href=\"/forgot\">Reset it with", page, StringComparison.Ordinal);
        Assert.DoesNotContain("Change it now", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_photo_is_served_separately_and_kept_out_of_the_page_state()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        portal.Directory.PhotoDataUrl = "data:image/png;base64," + Convert.ToBase64String(new byte[40_000]);
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var page = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        using var photo = await browser.GetAsync(new Uri("/me/photo", UriKind.Relative), ct);

        Assert.Contains("src=\"/me/photo\"", page, StringComparison.Ordinal);
        // The photo alone would add over 53,000 characters.
        Assert.True(page.Length < 45_000, $"page is {page.Length} characters");
        Assert.Equal("image/png", photo.Content.Headers.ContentType?.MediaType);
        Assert.Equal(40_000, (await photo.Content.ReadAsByteArrayAsync(ct)).Length);
        Assert.True(photo.Headers.CacheControl?.NoStore, "a shared URL must not be cached across users");
    }

    [Fact]
    public async Task An_expired_password_at_sign_in_leads_to_the_change_page_with_the_username_filled_in()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "old.timer", FakeDirectory.Password);
        var location = signIn.Headers.Location?.OriginalString;
        var signInPage = await browser.GetStringAsync(new Uri(location!, UriKind.Relative), ct);
        var changePage = await browser.GetStringAsync(new Uri("/password?user=old.timer", UriKind.Relative), ct);

        Assert.Equal("/signin?error=password_change_required&user=old.timer", location);
        Assert.Contains("href=\"/password?user=old.timer\"", signInPage, StringComparison.Ordinal);
        Assert.Contains("Current password", changePage, StringComparison.Ordinal);
        Assert.Contains("isn't one of your last 24 passwords", WebUtility.HtmlDecode(changePage), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Signed_out_visitors_land_on_the_sign_in_page()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        using var response = await browser.GetAsync(new Uri("/", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/signin", response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task One_client_gets_a_limited_number_of_password_attempts_per_minute()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        for (var i = 0; i < Ship.Portal.Auth.PasswordAttemptLimiter.PermitsPerMinute; i++)
        {
            (await PortalWithBroker.PostSignInAsync(browser, $"someone{i}", "wrong")).Dispose();
        }

        using var limited = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);

        Assert.Equal("/signin?error=throttled", limited.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task The_change_page_explains_rules_only_the_domain_controller_can_check()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var browser = portal.CreateBrowser();

        var page = await browser.GetStringAsync(new Uri("/password", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Contains("When you submit, we also check that it", page, StringComparison.Ordinal);
        Assert.Contains("You can change it again 1 day after the last change", page, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(20, "1 minute")]
    [InlineData(30 * 60, "30 minutes")]
    [InlineData(60 * 60, "1 hour")]
    [InlineData(90 * 60, "1 hour")]
    [InlineData(2 * 24 * 60 * 60, "2 days")]
    public void Durations_use_the_largest_whole_unit(int seconds, string expected)
    {
        Assert.Equal(expected, Ship.Portal.Components.Common.ShipText.Duration(TimeSpan.FromSeconds(seconds)));
    }

    [GeneratedRegex("name=\"page\" value=\"([^\"]+)\"")]
    private static partial Regex PageField();
}
