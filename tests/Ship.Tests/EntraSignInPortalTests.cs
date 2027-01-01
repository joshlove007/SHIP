using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Oidc;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Oidc;
using Ship.Portal.Settings;
using Ship.Tests.Broker;

namespace Ship.Tests.Hosting;

public sealed class EntraSignInPortalTests : IDisposable
{
    private readonly FakeEntra _entra = new();
    private readonly FakeEntraServer _server;

    public EntraSignInPortalTests() => _server = new FakeEntraServer(_entra);

    public void Dispose() => _server.Dispose();

    private Task<PortalWithBroker> StartAsync(Dictionary<string, string?>? policy = null, params (string Key, string Value)[] settings) =>
        StartAsync(policy, withCertificate: true, settings);

    private async Task<PortalWithBroker> StartAsync(
        Dictionary<string, string?>? policy, bool withCertificate, (string Key, string Value)[]? settings = null, Action<IServiceCollection>? brokerServices = null)
    {
        var factory = new PortalFactory(settings ?? [])
        {
            TestServices = services => services.AddHttpClient(EntraTokenClient.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _server),
        };
        var portal = await PortalWithBroker.StartAsync(
            policy: policy ?? FakeEntra.Policy(),
            brokerServices: services =>
            {
                services.AddSingleton<IEntraMetadata>(new EntraMetadata(_entra, TimeProvider.System, NullLogger<EntraMetadata>.Instance));
                brokerServices?.Invoke(services);
            },
            factory: factory);
        if (withCertificate)
        {
            _server.Certificate = portal.Factory.Services.GetRequiredService<EntraClientCertificate>().Create();
        }

        return portal;
    }

    /// <summary>Presses "Sign in with Microsoft" on the sign-in page (a form post with the page's antiforgery token) and returns where it goes on to.</summary>
    private static async Task<Uri> StartSignInAsync(HttpClient browser, string returnUrl = "/me", bool reauth = false)
    {
        using var start = await PostStartAsync(browser, returnUrl, reauth);
        return await AuthorizeUrlAsync(start);
    }

    /// <summary>
    /// The Microsoft address the answer to the form post goes on to: a page with a refresh and a link, not a redirect, so the
    /// sign-in page's form-action stays SHIP alone.
    /// </summary>
    private static async Task<Uri> AuthorizeUrlAsync(HttpResponseMessage start)
    {
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        Assert.True(start.Headers.CacheControl?.NoStore);
        var page = await start.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var refresh = WebUtility.HtmlDecode(Regex.Match(page, "<meta http-equiv=\"refresh\" content=\"0;url=([^\"]+)\"").Groups[1].Value);
        Assert.Contains($"href=\"{WebUtility.HtmlEncode(refresh)}\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", page, StringComparison.Ordinal);
        return new Uri(refresh);
    }

    private static async Task<HttpResponseMessage> PostStartAsync(HttpClient browser, string returnUrl = "/me", bool reauth = false, bool withToken = true)
    {
        var ct = TestContext.Current.CancellationToken;
        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);
        var form = new Dictionary<string, string> { ["returnUrl"] = returnUrl };
        if (withToken)
        {
            form["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(page);
        }

        if (reauth)
        {
            form["reauth"] = "1";
        }

        using var content = new FormUrlEncodedContent(form);
        return await browser.PostAsync(new Uri(EntraSignInEndpoints.StartPath, UriKind.Relative), content, ct);
    }

    private static Dictionary<string, string> Query(Uri uri) =>
        QueryHelpers.ParseQuery(uri.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

    private static Task<HttpResponseMessage> CallbackAsync(HttpClient browser, string query) =>
        browser.GetAsync(new Uri(EntraSignInEndpoints.CallbackPath + query, UriKind.Relative), TestContext.Current.CancellationToken);

    private const string PortalOrigin = "https://homepage.example.com";
    private const string ProfileSurface = "/dock/surface/account-profile";

    /// <summary>The policy with "Sign people in automatically" on, and optionally a portal paired with the profile surface.</summary>
    private static Dictionary<string, string?> Silent(bool on = true, bool docked = false)
    {
        var policy = FakeEntra.Policy();
        policy["EntraSignIn:SignInAutomatically"] = on ? "true" : "false";
        if (docked)
        {
            policy["Dock:Hosts:0:Origin"] = PortalOrigin;
            policy["Dock:Hosts:0:Capabilities:0"] = "surfaces";
            policy["Dock:Hosts:0:Surfaces:0"] = "account.profile";
        }

        return policy;
    }

    /// <summary>A browser's navigation, with what it says about itself.</summary>
    private static async Task<HttpResponseMessage> LoadAsync(
        HttpClient browser, string url, string? destination = "document", string site = "none", string? purpose = null, string? cookie = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(url, UriKind.Relative));
        if (cookie is not null)
        {
            request.Headers.Add("Cookie", cookie);
        }

        if (destination is not null)
        {
            request.Headers.Add("Sec-Fetch-Dest", destination);
            request.Headers.Add("Sec-Fetch-Mode", destination == "empty" ? "cors" : "navigate");
            request.Headers.Add("Sec-Fetch-Site", site);
        }

        if (purpose is not null)
        {
            request.Headers.Add("Sec-Purpose", purpose);
        }

        return await browser.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private static Task<HttpResponseMessage> FrameAsync(HttpClient browser, string url, string site = "same-origin", string? cookie = null) =>
        LoadAsync(browser, url, "iframe", site, cookie: cookie);

    // Set once a sign-in from Microsoft inside a frame finished in a browser: only then may a card go to Microsoft itself.
    private const string DirectWorks = EntraSignInEndpoints.DirectWorksCookie + "=1";

    private static Task<string> BodyAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

    private static void AssertSignInPage(HttpResponseMessage response, string page)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("action=\"/auth/entra/start\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("http-equiv=\"refresh\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("ship-auth-alert\" role=\"alert\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Someone_already_signed_in_to_Microsoft_gets_the_page_asked_for_without_the_sign_in_page()
    {
        await using var portal = await StartAsync(Silent());
        using var browser = portal.CreateBrowser();

        using var asked = await LoadAsync(browser, "/me");
        using var signIn = await LoadAsync(browser, asked.Headers.Location!.PathAndQuery);
        var authorize = await AuthorizeUrlAsync(signIn);
        var request = Query(authorize);
        using var callback = await LoadAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={request["state"]}", site: "cross-site");
        using var profile = await LoadAsync(browser, "/me");

        Assert.Equal("none", request["prompt"]);
        Assert.False(request.ContainsKey("max_age"));
        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        Assert.Contains("Jordan Langley", await BodyAsync(profile), StringComparison.Ordinal);
        // Signed in without a click: no second attempt for a moment, in case the session doesn't hold.
        Assert.Contains(callback.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith("ship.silent=waiting; max-age=60;", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("login_required")]
    [InlineData("interaction_required")]
    [InlineData("consent_required")]
    [InlineData("account_selection_required")]
    [InlineData("server_error")]
    [InlineData("disabled account")]
    [InlineData("no code")]
    public async Task A_silent_attempt_that_fails_shows_the_sign_in_page_without_an_error_and_is_not_repeated(string failure)
    {
        await using var portal = await StartAsync(Silent());
        if (failure == "disabled account")
        {
            _server.ChangeClaims = claims => claims["onprem_sid"] = FakeDirectory.Disabled.Sid;
        }

        using var browser = portal.CreateBrowser();
        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");
        var authorize = await AuthorizeUrlAsync(signIn);
        var answer = failure switch
        {
            "disabled account" => $"code={_server.Authorize(authorize)}",
            "no code" => "code=",
            _ => $"error={failure}",
        };

        using var callback = await LoadAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?{answer}&state={Query(authorize)["state"]}", site: "cross-site");
        using var shown = await LoadAsync(browser, callback.Headers.Location!.OriginalString);
        using var again = await LoadAsync(browser, "/signin?returnUrl=%2Fme");

        Assert.Equal("/signin?returnUrl=%2Fme&auto=off", callback.Headers.Location?.OriginalString);
        AssertSignInPage(shown, await BodyAsync(shown));
        AssertSignInPage(again, await BodyAsync(again));
    }

    [Fact]
    public async Task A_silent_answer_without_its_cookie_cannot_start_another_round()
    {
        await using var portal = await StartAsync(Silent());
        using var browser = portal.CreateBrowser();

        using var callback = await LoadAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state=silent.lost", site: "cross-site");
        using var shown = await LoadAsync(browser, callback.Headers.Location!.OriginalString);

        Assert.Equal("/signin?auto=off", callback.Headers.Location?.OriginalString);
        AssertSignInPage(shown, await BodyAsync(shown));
    }

    [Theory]
    [InlineData("/signin?error=admin_reauth_required&returnUrl=%2Fadmin", "document", null)]
    [InlineData("/signin?returnUrl=%2Foidc%2Fauthorize%3Fclient_id%3Dhomeport%26ship_reauth%3Ddemand", "document", null)]
    [InlineData("/signin?returnUrl=%2Fme&auto=off", "document", null)]
    [InlineData("/signin?returnUrl=%2Fme", "empty", null)]
    [InlineData("/signin?returnUrl=%2Fme", null, null)]
    [InlineData("/signin?returnUrl=%2Fme", "document", "prefetch")]
    public async Task Asking_again_scripts_and_prefetches_never_sign_in_by_themselves(string url, string? destination, string? purpose)
    {
        await using var portal = await StartAsync(Silent());
        using var browser = portal.CreateBrowser();

        using var response = await LoadAsync(browser, url, destination, purpose: purpose);
        var page = await BodyAsync(response);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("http-equiv=\"refresh\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain(response.Headers.TryGetValues("Set-Cookie", out var cookies) ? cookies : [], cookie => cookie.StartsWith("ship.silent=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_the_setting_off_nothing_signs_in_without_a_click()
    {
        await using var portal = await StartAsync(Silent(on: false, docked: true));
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();

        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");
        using var surface = await FrameAsync(browser, ProfileSurface, "same-site");
        using var start = await FrameAsync(browser, $"{EntraSignInEndpoints.SilentStartPath}?returnUrl=%2Fme");
        using var answer = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state=silent.lost", "cross-site");

        AssertSignInPage(signIn, await BodyAsync(signIn));
        Assert.DoesNotContain("data-ship-silent", await BodyAsync(surface), StringComparison.Ordinal);
        Assert.DoesNotContain("frame-src", surface.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NoContent, start.StatusCode);
        // The callback stays unframeable, as before there was a setting.
        Assert.Equal("/signin?error=entra_expired", answer.Headers.Location?.OriginalString);
        Assert.EndsWith("frame-ancestors 'none'", answer.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal("DENY", answer.Headers.GetValues("X-Frame-Options").Single());
    }

    [Fact]
    public async Task A_silent_sign_in_still_asks_for_SHIPs_own_second_factor()
    {
        var policy = Silent();
        policy["Authenticator:Enabled"] = "true";
        var files = new FakeAuthenticatorFiles();
        var key = new FixedAuthenticatorKey(6);
        var sid = FakeDirectory.Jordan.Sid;
        var secret = Authenticators.NewSecret();
        files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, DateTimeOffset.UtcNow, [], OtpFormat.Ship), sid, key.Value.Span);
        await using var portal = await StartAsync(policy, withCertificate: true, [], services =>
        {
            services.AddSingleton<IAuthenticatorStore>(files);
            services.AddSingleton<IAuthenticatorKey>(key);
        });
        using var browser = portal.CreateBrowser();
        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");
        var authorize = await AuthorizeUrlAsync(signIn);

        using var callback = await LoadAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}", site: "cross-site");
        using var profile = await LoadAsync(browser, "/me");

        Assert.Equal("/signin/code", callback.Headers.Location?.OriginalString);
        Assert.Equal(HttpStatusCode.Redirect, profile.StatusCode);

        var ct = TestContext.Current.CancellationToken;
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(await browser.GetStringAsync(new Uri("/signin/code", UriKind.Relative), ct)),
            ["code"] = Totp.Compute(secret, Totp.StepAt(DateTimeOffset.UtcNow)),
        });
        using var code = await browser.PostAsync(new Uri("/auth/signin/code", UriKind.Relative), form, ct);

        Assert.Equal("/me", code.Headers.Location?.OriginalString);
        // Still the silent sign-in, not a click.
        Assert.Contains(code.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith("ship.silent=waiting; max-age=60;", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_silent_sign_in_under_way_stops_when_this_browser_signs_out(bool atTheCode)
    {
        var policy = Silent();
        var files = new FakeAuthenticatorFiles();
        var key = new FixedAuthenticatorKey(6);
        var secret = Authenticators.NewSecret();
        if (atTheCode)
        {
            var sid = FakeDirectory.Jordan.Sid;
            policy["Authenticator:Enabled"] = "true";
            files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, DateTimeOffset.UtcNow, [], OtpFormat.Ship), sid, key.Value.Span);
        }

        await using var portal = await StartAsync(policy, withCertificate: true, [], services =>
        {
            services.AddSingleton<IAuthenticatorStore>(files);
            services.AddSingleton<IAuthenticatorKey>(key);
        });
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");
        var authorize = await AuthorizeUrlAsync(signIn);
        var callbackUrl = $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}";
        async Task SignOutInAnotherTabAsync()
        {
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(await browser.GetStringAsync(new Uri("/signin?auto=off", UriKind.Relative), ct)),
            });
            (await browser.PostAsync(new Uri("/auth/signout", UriKind.Relative), form, ct)).Dispose();
        }

        if (!atTheCode)
        {
            await SignOutInAnotherTabAsync();
        }

        using var callback = await LoadAsync(browser, callbackUrl, site: "cross-site");
        var last = callback;
        if (atTheCode)
        {
            var codePage = await browser.GetStringAsync(new Uri("/signin/code", UriKind.Relative), ct);
            await SignOutInAnotherTabAsync();
            using var form = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(codePage),
                ["code"] = Totp.Compute(secret, Totp.StepAt(DateTimeOffset.UtcNow)),
            });
            last = await browser.PostAsync(new Uri("/auth/signin/code", UriKind.Relative), form, ct);
        }

        using var profile = await LoadAsync(browser, "/me");

        Assert.Equal(atTheCode ? "/signin?error=invalid_session&returnUrl=%2Fme" : "/signin?returnUrl=%2Fme&auto=off", last.Headers.Location?.OriginalString);
        Assert.Equal(HttpStatusCode.Redirect, profile.StatusCode);
        Assert.DoesNotContain(last.Headers.TryGetValues("Set-Cookie", out var set) ? set : [], cookie => cookie.StartsWith("ship.silent=", StringComparison.Ordinal));
        last.Dispose();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_silent_sign_in_never_replaces_an_account_signed_in_by_hand_meanwhile(bool atTheCode)
    {
        var policy = Silent();
        var files = new FakeAuthenticatorFiles();
        var key = new FixedAuthenticatorKey(6);
        var secret = Authenticators.NewSecret();
        if (atTheCode)
        {
            var sid = FakeDirectory.Jordan.Sid;
            policy["Authenticator:Enabled"] = "true";
            files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, DateTimeOffset.UtcNow, [], OtpFormat.Ship), sid, key.Value.Span);
        }

        await using var portal = await StartAsync(policy, withCertificate: true, [], services =>
        {
            services.AddSingleton<IAuthenticatorStore>(files);
            services.AddSingleton<IAuthenticatorKey>(key);
        });
        portal.Directory.Add("1502", "alex.admin", "alex@personal.example");
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");
        var authorize = await AuthorizeUrlAsync(signIn);
        var callbackUrl = $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}";
        async Task SignInByHandAsync() => (await PortalWithBroker.PostSignInAsync(browser, "alex.admin", FakeDirectory.Password)).Dispose();
        HttpResponseMessage last;
        if (atTheCode)
        {
            using var callback = await LoadAsync(browser, callbackUrl, site: "cross-site");
            var pending = callback.Headers.GetValues("Set-Cookie").Single(cookie => cookie.StartsWith("ship.signin2=", StringComparison.Ordinal)).Split(';')[0];
            await SignInByHandAsync();
            // As when the two answers cross: the browser still holds the silent sign-in's second step.
            using var page = new HttpRequestMessage(HttpMethod.Get, new Uri("/signin/code", UriKind.Relative));
            page.Headers.Add("Cookie", pending);
            using var codePage = await browser.SendAsync(page, ct);
            using var post = new HttpRequestMessage(HttpMethod.Post, new Uri("/auth/signin/code", UriKind.Relative))
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(await BodyAsync(codePage)),
                    ["code"] = Totp.Compute(secret, Totp.StepAt(DateTimeOffset.UtcNow)),
                }),
            };
            post.Headers.Add("Cookie", pending);
            last = await browser.SendAsync(post, ct);
        }
        else
        {
            await SignInByHandAsync();
            last = await LoadAsync(browser, callbackUrl, site: "cross-site");
        }

        using (last)
        {
            Assert.Equal("/me", last.Headers.Location?.OriginalString);
            Assert.DoesNotContain(last.Headers.TryGetValues("Set-Cookie", out var set) ? set : [], cookie => cookie.StartsWith("ship.session=", StringComparison.Ordinal));
        }

        Assert.Contains("alex.admin", await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_late_silent_answer_leaves_a_clicked_sign_in_waiting_for_its_code_alone()
    {
        var policy = Silent();
        policy["Authenticator:Enabled"] = "true";
        var files = new FakeAuthenticatorFiles();
        var key = new FixedAuthenticatorKey(6);
        var sid = FakeDirectory.Jordan.Sid;
        files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(Authenticators.NewSecret(), DateTimeOffset.UtcNow, [], OtpFormat.Ship), sid, key.Value.Span);
        await using var portal = await StartAsync(policy, withCertificate: true, [], services =>
        {
            services.AddSingleton<IAuthenticatorStore>(files);
            services.AddSingleton<IAuthenticatorKey>(key);
        });
        using var browser = portal.CreateBrowser();
        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");
        var authorize = await AuthorizeUrlAsync(signIn);
        using var password = await PortalWithBroker.PostSignInAsync(browser, FakeDirectory.Jordan.SamAccountName, FakeDirectory.Password);

        using var callback = await LoadAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}", site: "cross-site");

        Assert.StartsWith("/signin/code", password.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.Equal("/signin?returnUrl=%2Fme&auto=off", callback.Headers.Location?.OriginalString);
        Assert.DoesNotContain(callback.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith("ship.signin2=", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("/dock/surface/account-security#authenticator", "/dock/surface/account-security?auto=off#authenticator")]
    [InlineData("/signin?returnUrl=%2Fme", "/signin?returnUrl=%2Fme&auto=off")]
    public void The_mark_against_signing_in_by_itself_goes_before_a_fragment(string url, string marked) =>
        Assert.Equal(marked, EntraSignInEndpoints.NotByItself(url));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_ended_account_is_not_signed_in_silently_in_any_browser_until_it_signs_in_by_hand(bool secondFactor)
    {
        var policy = Silent();
        var files = new FakeAuthenticatorFiles();
        var key = new FixedAuthenticatorKey(6);
        var sid = FakeDirectory.Jordan.Sid;
        if (secondFactor)
        {
            policy["Authenticator:Enabled"] = "true";
            files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(Authenticators.NewSecret(), DateTimeOffset.UtcNow, [], OtpFormat.Ship), sid, key.Value.Span);
        }

        await using var portal = await StartAsync(policy, withCertificate: true, [], services =>
        {
            services.AddSingleton<IAuthenticatorStore>(files);
            services.AddSingleton<IAuthenticatorKey>(key);
        });
        portal.Factory.Services.GetRequiredService<SessionRevocations>().SecureAccount(sid, "jordan.langley");
        // A browser with nothing left from before.
        using var browser = portal.CreateBrowser();
        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");
        var authorize = await AuthorizeUrlAsync(signIn);

        using var callback = await LoadAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}", site: "cross-site");

        // Not even as far as the code.
        Assert.Equal("/signin?returnUrl=%2Fme&auto=off", callback.Headers.Location?.OriginalString);
        Assert.DoesNotContain(callback.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith("ship.session=", StringComparison.Ordinal) || cookie.StartsWith("ship.signin2=", StringComparison.Ordinal));
        Assert.True(portal.Factory.Services.GetRequiredService<SessionActivity>().NeedsClick(sid, "jordan.langley"));
    }

    [Fact]
    public async Task After_signing_out_or_being_signed_out_SHIP_waits_for_a_click_but_not_after_going_idle()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var factory = new PortalFactory { TestServices = services => services.AddSingleton<TimeProvider>(time) };
        await using var portal = await PortalWithBroker.StartAsync(
            portalTime: time, policy: Silent(), factory: factory,
            brokerServices: services => services.AddSingleton<IEntraMetadata>(new EntraMetadata(_entra, time, NullLogger<EntraMetadata>.Instance)));
        var ct = TestContext.Current.CancellationToken;
        async Task<bool> GoesSilentAsync(HttpClient browser)
        {
            using var asked = await LoadAsync(browser, "/me");
            using var signIn = await LoadAsync(browser, asked.Headers.Location!.PathAndQuery);
            return (await BodyAsync(signIn)).Contains("prompt=none", StringComparison.Ordinal);
        }

        using var idle = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(idle, "jordan.langley", FakeDirectory.Password)).Dispose();
        time.Advance(SessionActivity.IdleTimeout + TimeSpan.FromMinutes(1));
        Assert.True(await GoesSilentAsync(idle));

        using var signedOut = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(signedOut, "jordan.langley", FakeDirectory.Password)).Dispose();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(await signedOut.GetStringAsync(new Uri("/me", UriKind.Relative), ct)),
        });
        using var signOut = await signedOut.PostAsync(new Uri("/auth/signout", UriKind.Relative), form, ct);
        Assert.Contains(signOut.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith("ship.silent=out; max-age=", StringComparison.Ordinal));
        Assert.False(await GoesSilentAsync(signedOut));

        using var ended = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(ended, "jordan.langley", FakeDirectory.Password)).Dispose();
        portal.Factory.Services.GetRequiredService<SessionActivity>().EndAll(FakeDirectory.Jordan.Sid, null, null);
        Assert.False(await GoesSilentAsync(ended));
        // The next sign-in by hand lifts it.
        time.Advance(TimeSpan.FromSeconds(1));
        using var again = await PortalWithBroker.PostSignInAsync(ended, "jordan.langley", FakeDirectory.Password);
        Assert.Equal("/", again.Headers.Location?.OriginalString);
        time.Advance(SessionActivity.IdleTimeout + TimeSpan.FromMinutes(1));
        Assert.True(await GoesSilentAsync(ended));
    }

    [Fact]
    public async Task An_apps_sign_out_is_remembered_too()
    {
        const string issuer = "https://ship.example.test";
        var policy = Silent();
        policy["OidcClients:Issuer"] = issuer;
        var factory = new PortalFactory(("Ship:Hosting:PublicUrl", issuer));
        await using var portal = await PortalWithBroker.StartAsync(
            policy: policy, factory: factory, brokerServices: services => services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore()));
        using var browser = portal.CreateBrowser();

        using var logout = await LoadAsync(browser, OidcEndpoints.EndSessionPath);
        using var signIn = await LoadAsync(browser, "/signin?returnUrl=%2Fme");

        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        AssertSignInPage(signIn, await BodyAsync(signIn));
    }

    [Fact]
    public async Task In_a_portals_frame_a_hidden_frame_signs_in_and_hands_the_page_back()
    {
        await using var portal = await StartAsync(Silent(docked: true));
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();
        var offer = $"{EntraSignInEndpoints.SilentStartPath}?returnUrl={Uri.EscapeDataString(ProfileSurface)}";

        using var crossSite = await FrameAsync(browser, ProfileSurface, "cross-site");
        using var launcher = await FrameAsync(browser, "/in-own-window?page=%2Fsignin%3FreturnUrl%3D%252Fme", "same-site");
        // Loaded by SHIP's own frame (the portal's own load goes to Microsoft itself, below).
        using var surface = await FrameAsync(browser, ProfileSurface);
        using var notOurs = await FrameAsync(browser, offer, "same-site");
        using var topLevel = await LoadAsync(browser, offer, site: "same-origin");
        using var start = await FrameAsync(browser, offer);
        var authorize = start.Headers.Location!;
        using var callback = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}", "cross-site");
        var done = await BodyAsync(callback);
        using var signedIn = await FrameAsync(browser, ProfileSurface);

        Assert.DoesNotContain("data-ship-silent", await BodyAsync(crossSite), StringComparison.Ordinal);
        Assert.Contains("data-ship-silent=\"/auth/entra/silent?returnUrl=%2Fme\"", await BodyAsync(launcher), StringComparison.Ordinal);
        Assert.Contains($"data-ship-silent=\"{offer}\"", await BodyAsync(surface), StringComparison.Ordinal);
        var policy = surface.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("frame-src 'self' https://login.microsoftonline.com;", policy, StringComparison.Ordinal);
        Assert.Contains("form-action 'self';", policy, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.NoContent, notOurs.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, topLevel.StatusCode);
        Assert.Equal("none", Query(authorize)["prompt"]);
        Assert.Contains($"data-ship-silent-result=\"{ProfileSurface}\"", done, StringComparison.Ordinal);
        Assert.EndsWith($"frame-ancestors 'self' {PortalOrigin}", callback.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.False(callback.Headers.Contains("X-Frame-Options"));
        Assert.DoesNotContain("data-ship-silent", await BodyAsync(signedIn), StringComparison.Ordinal);
        // A frame asked to sign in again never offers it, so another frame's sign-in doesn't move it either.
        using var again = await FrameAsync(portal.CreateBrowser(), "/in-own-window?page=%2Fsignin%3Ferror%3Dadmin_reauth_required", "same-site");
        Assert.DoesNotContain("data-ship-silent", await BodyAsync(again), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_card_the_portal_loads_signed_out_goes_to_Microsoft_in_its_own_frame_and_straight_back_signed_in()
    {
        await using var portal = await StartAsync(Silent(docked: true));
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();

        using var crossSite = await FrameAsync(browser, ProfileSurface, "cross-site");
        using var fetched = await LoadAsync(browser, ProfileSurface, "empty", "same-site", cookie: DirectWorks);
        using var card = await FrameAsync(browser, ProfileSurface, "same-site", DirectWorks);
        var authorize = card.Headers.Location!;
        var state = Query(authorize)["state"];
        // Within the minute another card shows as before, with the hidden frame.
        using var second = await FrameAsync(browser, ProfileSurface, "same-site", DirectWorks);
        using var back = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={state}", "cross-site");
        using var signedIn = await FrameAsync(browser, back.Headers.Location!.OriginalString, "same-origin");

        Assert.Equal(HttpStatusCode.OK, crossSite.StatusCode);
        Assert.NotEqual(HttpStatusCode.Redirect, fetched.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, card.StatusCode);
        Assert.Equal("none", Query(authorize)["prompt"]);
        Assert.StartsWith("silent.direct.account-profile.", state, StringComparison.Ordinal);
        Assert.Equal("no-store", card.Headers.CacheControl?.ToString());
        Assert.Contains("data-ship-silent", await BodyAsync(second), StringComparison.Ordinal);
        // Back to the card itself (a redirect, so the browser keeps its #fragment), marked so frame.js tells the other frames.
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        Assert.Equal(ProfileSurface + "?auto=done", back.Headers.Location!.OriginalString);
        Assert.Contains("data-ship-signed-in=\"true\"", await BodyAsync(signedIn), StringComparison.Ordinal);
        Assert.Contains(back.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith(DirectWorks + ";", StringComparison.Ordinal));
        Assert.Contains(back.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith(EntraSignInEndpoints.DirectOffCookie + "=;", StringComparison.Ordinal));
        // The attempt is over once the callback is reached.
        Assert.Contains(card.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith(EntraSignInEndpoints.DirectTriedCookie + "=", StringComparison.Ordinal) &&
            cookie.Contains("max-age=2592000", StringComparison.OrdinalIgnoreCase));
        // The mark goes as the card leaves: only this trip's callback sets it again.
        Assert.Contains(card.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith(EntraSignInEndpoints.DirectWorksCookie + "=;", StringComparison.Ordinal));
        Assert.Contains(back.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith(EntraSignInEndpoints.DirectTriedCookie + "=;", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_card_whose_trip_to_Microsoft_never_came_back_clears_the_mark_and_the_cards_use_the_hidden_frame()
    {
        await using var portal = await StartAsync(Silent(docked: true));
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        string Tried(TimeSpan ago) => $"{EntraSignInEndpoints.DirectTriedCookie}={(DateTimeOffset.UtcNow - ago).ToUnixTimeSeconds()}; {DirectWorks}";

        // Another card loading while a trip is under way asks the old way, and counts nothing against the frame.
        using var underWay = await FrameAsync(portal.CreateBrowser(), ProfileSurface, "same-site", Tried(TimeSpan.FromSeconds(2)));
        // No callback within a while: the frame can't get there and back (the portal's CSP, a page Microsoft won't let be framed).
        using var lost = await FrameAsync(portal.CreateBrowser(), ProfileSurface, "same-site", Tried(TimeSpan.FromSeconds(30)));
        using var garbled = await FrameAsync(portal.CreateBrowser(), ProfileSurface, "same-site", $"{EntraSignInEndpoints.DirectTriedCookie}=x; {DirectWorks}");

        Assert.Equal(HttpStatusCode.OK, underWay.StatusCode);
        Assert.Contains("data-ship-silent", await BodyAsync(underWay), StringComparison.Ordinal);
        Assert.False(underWay.Headers.TryGetValues("Set-Cookie", out var kept) && kept.Any(cookie =>
            cookie.StartsWith(EntraSignInEndpoints.DirectWorksCookie, StringComparison.Ordinal) || cookie.StartsWith(EntraSignInEndpoints.DirectOffCookie, StringComparison.Ordinal)));
        foreach (var failed in new[] { lost, garbled })
        {
            Assert.Equal(HttpStatusCode.OK, failed.StatusCode);
            Assert.Contains("data-ship-silent", await BodyAsync(failed), StringComparison.Ordinal);
            var cookies = failed.Headers.GetValues("Set-Cookie").ToList();
            Assert.Contains(cookies, cookie => cookie.StartsWith(EntraSignInEndpoints.DirectWorksCookie + "=;", StringComparison.Ordinal));
            Assert.Contains(cookies, cookie => cookie.StartsWith(EntraSignInEndpoints.DirectOffCookie + "=1;", StringComparison.Ordinal));
            Assert.Contains(cookies, cookie => cookie.StartsWith(EntraSignInEndpoints.DirectTriedCookie + "=;", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task With_a_portal_whose_CSP_keeps_Microsoft_out_a_browser_loses_one_card_load_then_uses_the_hidden_frame_for_30_days()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var factory = new PortalFactory
        {
            TestServices = services =>
            {
                services.AddHttpClient(EntraTokenClient.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _server);
                services.AddSingleton<TimeProvider>(time);
            },
        };
        await using var portal = await PortalWithBroker.StartAsync(
            portalTime: time, policy: Silent(docked: true), factory: factory,
            brokerServices: services => services.AddSingleton<IEntraMetadata>(new EntraMetadata(_entra, time, NullLogger<EntraMetadata>.Instance)));
        _server.Certificate = portal.Factory.Services.GetRequiredService<EntraClientCertificate>().Create();
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();
        static bool Sets(HttpResponseMessage response, string prefix) =>
            response.Headers.TryGetValues("Set-Cookie", out var cookies) && cookies.Any(cookie => cookie.StartsWith(prefix, StringComparison.Ordinal));

        // Neither worked nor failed here yet: one card may try. The portal's frame-src blocks Microsoft, so nothing comes back.
        using var tried = await FrameAsync(browser, ProfileSurface, "same-site");
        time.Advance(TimeSpan.FromSeconds(30));
        using var next = await FrameAsync(browser, ProfileSurface, "same-site");

        // The hidden frame is held to SHIP's CSP, not the portal's: it signs in, but proves nothing about the card's frame.
        using var start = await FrameAsync(browser, $"{EntraSignInEndpoints.SilentStartPath}?returnUrl={Uri.EscapeDataString(ProfileSurface)}");
        var authorize = start.Headers.Location!;
        using var hidden = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}", "cross-site");
        time.Advance(SessionActivity.IdleTimeout + TimeSpan.FromMinutes(1));
        using var afterIdle = await FrameAsync(browser, ProfileSurface, "same-site");

        Assert.Equal(HttpStatusCode.Redirect, tried.StatusCode);
        Assert.Equal("login.microsoftonline.com", tried.Headers.Location!.Host);
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
        Assert.Contains("data-ship-silent", await BodyAsync(next), StringComparison.Ordinal);
        var off = next.Headers.GetValues("Set-Cookie").Single(cookie => cookie.StartsWith(EntraSignInEndpoints.DirectOffCookie + "=1", StringComparison.Ordinal));
        Assert.Contains("max-age=2592000", off, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", off, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", off, StringComparison.OrdinalIgnoreCase);
        Assert.True(Sets(next, EntraSignInEndpoints.DirectTriedCookie + "=;"));
        Assert.Contains($"data-ship-silent-result=\"{ProfileSurface}\"", await BodyAsync(hidden), StringComparison.Ordinal);
        Assert.False(Sets(hidden, EntraSignInEndpoints.DirectWorksCookie));
        Assert.False(Sets(hidden, EntraSignInEndpoints.DirectOffCookie));
        // Signed out again (idle): still the hidden frame, with no second lost load.
        Assert.Equal(HttpStatusCode.OK, afterIdle.StatusCode);
        Assert.Null(afterIdle.Headers.Location);
        // A trip that never came back, with no card opened for 5 minutes after it: still noticed at the next one.
        using var later = portal.CreateBrowser();
        using var laterTried = await FrameAsync(later, ProfileSurface, "same-site", DirectWorks);
        time.Advance(TimeSpan.FromMinutes(5));
        using var laterNext = await FrameAsync(later, ProfileSurface, "same-site");
        Assert.Equal(HttpStatusCode.Redirect, laterTried.StatusCode);
        Assert.True(Sets(laterTried, EntraSignInEndpoints.DirectWorksCookie + "=;"));
        Assert.Equal(HttpStatusCode.OK, laterNext.StatusCode);
        Assert.True(Sets(laterNext, EntraSignInEndpoints.DirectOffCookie + "=1"));

        // A browser marked off, even with the old mark, never goes.
        using var marked = await FrameAsync(portal.CreateBrowser(), ProfileSurface, "same-site", $"{EntraSignInEndpoints.DirectOffCookie}=1; {DirectWorks}");
        Assert.Equal(HttpStatusCode.OK, marked.StatusCode);
    }

    [Fact]
    public async Task A_cards_trip_that_signs_nobody_in_goes_back_to_the_card_as_it_was_and_the_cards_ask_as_before_until_one_works()
    {
        await using var portal = await StartAsync(Silent(docked: true));
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();
        using var card = await FrameAsync(browser, ProfileSurface, "same-site", DirectWorks);

        using var refused = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state={Query(card.Headers.Location!)["state"]}", "cross-site");
        using var asItWas = await FrameAsync(browser, refused.Headers.Location!.OriginalString, "same-origin");
        using var next = await FrameAsync(browser, ProfileSurface, "same-site");
        // A lost cookie is asked for once more from SHIP itself, then the card shows as it was.
        using var other = portal.CreateBrowser();
        using var lost = await FrameAsync(other, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state=silent.direct.account-profile.lost", "cross-site");
        using var still = await FrameAsync(other, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state=silent.direct.account-profile.lost&again=1");
        using var forged = await FrameAsync(other, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state=silent.direct.elsewhere.lost&again=1");

        Assert.Equal(ProfileSurface + "?auto=off", refused.Headers.Location!.OriginalString);
        // Off for 30 days: the cards use the hidden frame, whatever it signs in.
        Assert.Contains(refused.Headers.GetValues("Set-Cookie"), cookie => cookie.StartsWith(EntraSignInEndpoints.DirectOffCookie + "=1;", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.OK, asItWas.StatusCode);
        Assert.DoesNotContain("data-ship-silent", await BodyAsync(asItWas), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
        Assert.Contains("data-ship-silent", await BodyAsync(next), StringComparison.Ordinal);
        // Asked again by a script that keeps the card's #fragment (a refresh would drop it), with the refresh only without script.
        var onward = await BodyAsync(lost);
        Assert.Contains("data-ship-onward=\"/auth/entra/callback?error=login_required&amp;state=silent.direct.account-profile.lost&amp;again=1\"", onward, StringComparison.Ordinal);
        Assert.Contains("<script src=\"/js/onward.js\"></script>", onward, StringComparison.Ordinal);
        Assert.Contains("<noscript><meta http-equiv=\"refresh\"", onward, StringComparison.Ordinal);
        Assert.Equal(ProfileSurface + "?auto=off", still.Headers.Location!.OriginalString);
        // A state naming no card is any other silent answer: the hidden frame's empty result.
        Assert.Contains("data-ship-silent-result=\"\"", await BodyAsync(forged), StringComparison.Ordinal);
    }

    [Fact]
    public async Task In_a_frame_a_failed_attempt_changes_nothing_and_a_lost_cookie_is_asked_for_once_more()
    {
        await using var portal = await StartAsync(Silent(docked: true));
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();
        using var start = await FrameAsync(browser, $"{EntraSignInEndpoints.SilentStartPath}?returnUrl=%2Fme");

        using var refused = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state={Query(start.Headers.Location!)["state"]}", "cross-site");
        using var surface = await FrameAsync(browser, ProfileSurface);
        using var lost = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state=silent.lost", "cross-site");
        var bounce = await BodyAsync(lost);
        using var still = await FrameAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?error=login_required&state=silent.lost&again=1");
        using var tab = await LoadAsync(browser, "/signin?returnUrl=%2Fme");

        Assert.Contains("data-ship-silent-result=\"\"", await BodyAsync(refused), StringComparison.Ordinal);
        // The frame leaves no mark: a browser that keeps Microsoft's cookie from frames still signs in a tab of SHIP's own.
        Assert.Contains("data-ship-silent", await BodyAsync(surface), StringComparison.Ordinal);
        Assert.Equal("none", Query(await AuthorizeUrlAsync(tab))["prompt"]);
        Assert.Contains("url=/auth/entra/callback?error=login_required&amp;state=silent.lost&amp;again=1\"", bounce, StringComparison.Ordinal);
        Assert.Contains("data-ship-silent-result=\"\"", await BodyAsync(still), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_visit_that_would_open_inside_a_portal_asks_Microsoft_in_the_tab_first(bool signedInToMicrosoft)
    {
        var policy = Silent();
        policy["Dock:Hosts:0:Origin"] = PortalOrigin;
        policy["Dock:Hosts:0:OpenInside"] = "true";
        await using var portal = await StartAsync(policy);
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();

        using var visit = await LoadAsync(browser, "/me", site: "cross-site");
        var authorize = await AuthorizeUrlAsync(visit);
        var answer = signedInToMicrosoft ? $"code={_server.Authorize(authorize)}" : "error=login_required";
        using var callback = await LoadAsync(browser, $"{EntraSignInEndpoints.CallbackPath}?{answer}&state={Query(authorize)["state"]}", site: "cross-site");
        using var back = await LoadAsync(browser, callback.Headers.Location!.OriginalString, site: "cross-site");

        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        Assert.StartsWith($"{PortalOrigin}/tab/SHIP?at=", (await OpenInPortalTests.LeavingToAsync(back))?.OriginalString, StringComparison.Ordinal);
        Assert.Equal(signedInToMicrosoft, callback.Headers.GetValues("Set-Cookie").Any(cookie => cookie.StartsWith("ship.session=", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Admins_are_told_when_Microsoft_sends_no_sign_in_time(bool sent)
    {
        var policy = FakeEntra.Policy();
        policy["Admin:Group"] = FakeDirectory.AdminGroup;
        await using var portal = await StartAsync(policy);
        _server.ChangeClaims = claims =>
        {
            if (!sent)
            {
                claims.Remove("auth_time");
            }
        };
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        var authorize = await StartSignInAsync(browser);
        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");

        var users = await browser.GetStringAsync(new Uri("/admin/users", UriKind.Relative), ct);

        Assert.Equal(!sent, users.Contains("Add the auth_time optional claim to your app registration", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Signing_in_with_Microsoft_runs_the_code_flow_and_opens_a_session()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signInPage = await browser.GetAsync(new Uri("/signin", UriKind.Relative), ct);
        var page = await signInPage.Content.ReadAsStringAsync(ct);
        Assert.Contains("Sign in with Microsoft", page, StringComparison.Ordinal);
        Assert.Contains("<form method=\"post\" action=\"/auth/entra/start\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("name=\"reauth\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("data-ship-popup-reload", page, StringComparison.Ordinal);
        // The form's answer goes on to Microsoft by itself, so form-action stays SHIP alone.
        Assert.Contains("form-action 'self';", signInPage.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);

        var authorize = await StartSignInAsync(browser);
        var request = Query(authorize);
        Assert.Equal($"https://login.microsoftonline.com/{FakeEntra.TenantId}/oauth2/v2.0/authorize", authorize.GetLeftPart(UriPartial.Path));
        Assert.Equal(FakeEntra.ClientId, request["client_id"]);
        Assert.Equal("code", request["response_type"]);
        Assert.Equal("http://localhost/auth/entra/callback", request["redirect_uri"]);
        Assert.Equal("openid profile", request["scope"]);
        Assert.Equal("S256", request["code_challenge_method"]);
        Assert.False(request.ContainsKey("prompt"));

        var code = _server.Authorize(authorize);
        using var callback = await CallbackAsync(browser, $"?code={code}&state={request["state"]}");

        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        Assert.Contains("Jordan Langley", await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct), StringComparison.Ordinal);
        var redeemed = Assert.Single(_server.TokenRequests);
        Assert.True(redeemed.ProofChecked, redeemed.Problem);
        Assert.False(redeemed.Form.ContainsKey("client_secret"));
    }

    [Fact]
    public async Task Coming_back_from_Microsoft_stays_in_SHIP_though_SHIP_always_opens_inside_a_portal()
    {
        var policy = FakeEntra.Policy();
        policy["Dock:Hosts:0:Origin"] = "https://homepage.example.com";
        policy["Dock:Hosts:0:OpenInside"] = "true";
        await using var portal = await StartAsync(policy);
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();
        async Task<HttpResponseMessage> VisitAsync()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/me", UriKind.Relative));
            request.Headers.Add("Sec-Fetch-Dest", "document");
            request.Headers.Add("Sec-Fetch-Site", "cross-site");
            return await browser.SendAsync(request, TestContext.Current.CancellationToken);
        }

        var authorize = await StartSignInAsync(browser, reauth: true);
        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");
        using var back = await VisitAsync();
        using var later = await VisitAsync();

        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        Assert.Equal(HttpStatusCode.OK, back.StatusCode);
        Assert.Null(await OpenInPortalTests.LeavingToAsync(back));
        Assert.StartsWith("https://homepage.example.com/tab/SHIP?at=", (await OpenInPortalTests.LeavingToAsync(later))?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_framed_Microsoft_sign_in_offers_a_manual_reload_when_the_popup_cannot_tell_the_frame()
    {
        var policy = FakeEntra.Policy();
        policy["Dock:Hosts:0:Origin"] = "https://homepage.example.com";
        policy["Dock:Hosts:0:AccountPages"] = "true";
        await using var portal = await StartAsync(policy);
        await portal.Factory.Services.GetRequiredService<Ship.Portal.Embedding.DockHosts>().RefreshNowAsync();
        using var browser = portal.CreateBrowser();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/signin?returnUrl=%2Fme", UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Dest", "iframe");
        request.Headers.Add("Sec-Fetch-Site", "same-origin");
        request.Headers.Add("Cookie", "ship-frame-host=https%3A%2F%2Fhomepage.example.com");
        using var response = await browser.SendAsync(request, TestContext.Current.CancellationToken);
        var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("data-ship-popup-kind=\"signin\"", page, StringComparison.Ordinal);
        Assert.Contains("data-ship-popup-reload hidden>Finished? Reload", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Starting_takes_a_form_post_with_antiforgery_and_the_address_alone_changes_nothing()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        var authorize = await StartSignInAsync(browser);

        // What another page could do while that sign-in is under way in the popup: point a frame or an image at the address,
        // or post the form without SHIP's page.
        using var loaded = await browser.GetAsync(new Uri(EntraSignInEndpoints.StartPath + "?returnUrl=%2Fadmin&reauth=1", UriKind.Relative), ct);
        using var forged = await PostStartAsync(browser, "/admin", withToken: false);
        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");

        Assert.Equal("/signin?returnUrl=%2Fadmin", loaded.Headers.Location?.OriginalString);
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        // The sign-in under way kept its flow cookie, so it still finishes.
        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Over_https_the_flow_and_session_cookies_are_Host_cookies_and_the_round_trip_works()
    {
        await using var portal = await StartAsync();
        using var browser = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true,
            BaseAddress = new Uri("https://localhost"),
        });
        var ct = TestContext.Current.CancellationToken;

        using var start = await PostStartAsync(browser);
        var flow = Assert.Single(start.Headers.GetValues("Set-Cookie"), cookie => cookie.Contains("ship.entra=", StringComparison.Ordinal));
        var authorize = await AuthorizeUrlAsync(start);
        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");

        // The prefix needs Path=/, so the flow cookie isn't limited to /auth/entra over https.
        Assert.StartsWith("__Host-ship.entra=", flow, StringComparison.Ordinal);
        Assert.Contains("path=/;", flow, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", flow, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("https://localhost/auth/entra/callback", Query(authorize)["redirect_uri"]);
        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        var set = callback.Headers.GetValues("Set-Cookie").ToList();
        Assert.Contains(set, cookie => cookie.StartsWith("__Host-ship.entra=;", StringComparison.Ordinal) && cookie.Contains("path=/;", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(set, cookie => cookie.StartsWith("__Host-ship.session=", StringComparison.Ordinal));
        Assert.Contains("Jordan Langley", await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct), StringComparison.Ordinal);
    }
    [Fact]
    public async Task A_client_secret_replaces_the_certificate_when_one_is_configured()
    {
        await using var portal = await StartAsync(null, ("Ship:EntraSignIn:ClientSecret", FakeEntraServer.ClientSecret));
        using var browser = portal.CreateBrowser();
        var authorize = await StartSignInAsync(browser);

        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");

        Assert.Equal("/me", callback.Headers.Location?.OriginalString);
        var redeemed = Assert.Single(_server.TokenRequests);
        Assert.True(redeemed.ProofChecked, redeemed.Problem);
        Assert.False(redeemed.Form.ContainsKey("client_assertion"));
    }

    [Fact]
    public async Task Without_Entra_in_the_broker_policy_there_is_no_button_and_no_flow()
    {
        await using var portal = await StartAsync(new Dictionary<string, string?>());
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signInPage = await browser.GetAsync(new Uri("/signin", UriKind.Relative), ct);
        var page = await signInPage.Content.ReadAsStringAsync(ct);
        using var start = await PostStartAsync(browser, "/");

        Assert.DoesNotContain("Sign in with Microsoft", page, StringComparison.Ordinal);
        Assert.Contains("form-action 'self';", signInPage.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal("/signin?error=entra_disabled", start.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task A_callback_with_the_wrong_state_or_from_another_browser_is_refused_and_changes_nothing()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        using var otherBrowser = portal.CreateBrowser();
        var authorize = await StartSignInAsync(browser);
        var code = _server.Authorize(authorize);
        var state = Query(authorize)["state"];

        using var elsewhere = await CallbackAsync(otherBrowser, $"?code={code}&state={state}");
        using var wrongState = await CallbackAsync(browser, $"?code={code}&state=forged");
        // What another page pointing an image or a frame at the address does.
        using var bare = await CallbackAsync(browser, string.Empty);

        Assert.Equal("/signin?error=entra_expired", elsewhere.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=entra_expired&returnUrl=%2Fme", wrongState.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=entra_expired&returnUrl=%2Fme", bare.Headers.Location?.OriginalString);
        Assert.Empty(_server.TokenRequests);

        // The sign-in under way still finishes, once; its flow is used up then.
        using var finished = await CallbackAsync(browser, $"?code={code}&state={state}");
        using var replayed = await CallbackAsync(browser, $"?code={code}&state={state}");

        Assert.Equal("/me", finished.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=entra_expired", replayed.Headers.Location?.OriginalString);
        Assert.Single(_server.TokenRequests);
    }

    [Fact]
    public async Task Cancelling_at_Microsoft_returns_to_sign_in_with_a_message()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        var authorize = await StartSignInAsync(browser);

        using var callback = await CallbackAsync(browser, $"?error=access_denied&error_description=cancelled&state={Query(authorize)["state"]}");
        var page = await browser.GetStringAsync(new Uri(callback.Headers.Location!.OriginalString, UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.Equal("/signin?error=entra_cancelled&returnUrl=%2Fme", callback.Headers.Location?.OriginalString);
        Assert.Contains("Sign in with Microsoft was cancelled.", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_account_the_broker_refuses_gets_the_brokers_reason_and_no_session()
    {
        await using var portal = await StartAsync();
        _server.ChangeClaims = claims => claims["onprem_sid"] = FakeDirectory.Disabled.Sid;
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        var authorize = await StartSignInAsync(browser);

        using var callback = await CallbackAsync(browser, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");
        var page = await browser.GetStringAsync(new Uri("/signin?error=entra_no_account", UriKind.Relative), ct);
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Equal("/signin?error=entra_no_account&returnUrl=%2Fme", callback.Headers.Location?.OriginalString);
        Assert.Contains("isn&#x27;t linked to an account that can sign in here", page, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, profile.StatusCode);
    }

    [Theory]
    [InlineData("admin_reauth_required")]
    [InlineData("questions_reauth_required")]
    public async Task Signing_in_again_for_an_action_that_needs_a_recent_sign_in_makes_Microsoft_ask_again(string error)
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();

        var page = await browser.GetStringAsync(new Uri($"/signin?error={error}&returnUrl=%2Fadmin", UriKind.Relative), TestContext.Current.CancellationToken);
        var authorize = await StartSignInAsync(browser, "/admin", reauth: true);
        var request = Query(authorize);

        Assert.Contains("<input type=\"hidden\" name=\"returnUrl\" value=\"/admin\" />", page, StringComparison.Ordinal);
        Assert.Contains("name=\"reauth\" value=\"1\"", page, StringComparison.Ordinal);
        Assert.Equal("login", request["prompt"]);
        Assert.Equal("0", request["max_age"]);
    }

    [Fact]
    public async Task Trying_Microsoft_again_for_an_apps_sign_in_still_makes_Microsoft_ask_again()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();
        const string returnUrl = "/oidc/authorize?client_id=homeport&ship_reauth=demand";
        var request = Query(await StartSignInAsync(browser, returnUrl, reauth: true));

        using var cancelled = await CallbackAsync(browser, $"?error=access_denied&state={request["state"]}");
        var page = await browser.GetStringAsync(cancelled.Headers.Location, TestContext.Current.CancellationToken);

        Assert.StartsWith("/signin?error=entra_cancelled&", cancelled.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.Contains("name=\"reauth\" value=\"1\"", page, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(5, true)]
    [InlineData(300, false)]
    public async Task A_Microsoft_sign_in_for_an_app_is_held_to_max_age_on_the_way_back(int secondsAway, bool code)
    {
        const string issuer = "https://ship.example.test";
        const string callback = "https://home.example.test/auth/callback";
        var time = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var policy = FakeEntra.Policy();
        policy["OidcClients:Issuer"] = issuer;
        policy["OidcClients:Clients:0:ClientId"] = "homeport";
        policy["OidcClients:Clients:0:Name"] = "HomePort";
        policy["OidcClients:Clients:0:RedirectUris:0"] = callback;
        policy["OidcClients:Clients:0:AllowedGroups:0"] = "everyone";
        policy["OidcClients:Clients:0:ClientSecretHash"] = OidcClientSecrets.Hash("the-homeport-client-secret-for-tests-only-0123");
        var factory = new PortalFactory(("Ship:Hosting:PublicUrl", issuer))
        {
            TestServices = services =>
            {
                services.AddSingleton<TimeProvider>(time);
                services.AddHttpClient(EntraTokenClient.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _server);
            },
        };
        await using var portal = await PortalWithBroker.StartAsync(
            portalTime: time, policy: policy, factory: factory,
            brokerServices: services =>
            {
                services.AddSingleton<IEntraMetadata>(new EntraMetadata(_entra, time, NullLogger<EntraMetadata>.Instance));
                services.AddSingleton<IOidcKeyStore>(new FakeOidcKeyStore());
            });
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Guid.NewGuid() });
        _server.Certificate = portal.Factory.Services.GetRequiredService<EntraClientCertificate>().Create();
        _server.ChangeClaims = claims => claims["auth_time"] = time.GetUtcNow().ToUnixTimeSeconds();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;
        var authorize = QueryHelpers.AddQueryString(OidcEndpoints.AuthorizePath, new Dictionary<string, string?>
        {
            ["response_type"] = "code", ["client_id"] = "homeport", ["redirect_uri"] = callback, ["scope"] = "openid", ["state"] = "s",
            ["nonce"] = "n", ["code_challenge"] = new string('a', 43), ["code_challenge_method"] = "S256", ["max_age"] = "0",
        });

        using var first = await browser.GetAsync(new Uri(authorize, UriKind.Relative), ct);
        var returnUrl = QueryHelpers.ParseQuery(first.Headers.Location!.OriginalString.Split('?', 2)[1])["returnUrl"].ToString();
        var microsoft = await StartSignInAsync(browser, returnUrl, reauth: true);
        using var signedIn = await CallbackAsync(browser, $"?code={_server.Authorize(microsoft)}&state={Query(microsoft)["state"]}");
        Assert.Equal(returnUrl, signedIn.Headers.Location?.OriginalString);
        time.Advance(TimeSpan.FromSeconds(secondsAway));
        using var back = await browser.GetAsync(signedIn.Headers.Location, ct);

        Assert.Equal(HttpStatusCode.OK, back.StatusCode);
        Assert.Contains(code ? $"url={callback}?code=" : $"url={callback}?error=login_required&", await back.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_admins_can_download_the_certificate_to_upload_to_Entra()
    {
        var policy = FakeEntra.Policy();
        policy["Admin:Group"] = FakeDirectory.AdminGroup;
        await using var portal = await StartAsync(policy);
        var ct = TestContext.Current.CancellationToken;
        using var anonymous = portal.CreateBrowser();
        using var admin = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(admin, "jordan.langley", FakeDirectory.Password)).Dispose();
        using var user = portal.CreateBrowser();
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        (await PortalWithBroker.PostSignInAsync(user, "jordan.langley", FakeDirectory.Password)).Dispose();

        using var asAnonymous = await anonymous.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);
        using var asUser = await user.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);
        portal.Directory.GroupMembers[FakeDirectory.AdminGroup].Add(FakeDirectory.Jordan.Sid);
        using var asAdmin = await admin.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.Redirect, asAnonymous.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, asUser.StatusCode);
        Assert.Equal(HttpStatusCode.OK, asAdmin.StatusCode);
        Assert.Equal(EntraSignInEndpoints.CertificateFileName, asAdmin.Content.Headers.ContentDisposition?.FileName);
        using var certificate = X509CertificateLoader.LoadCertificate(await asAdmin.Content.ReadAsByteArrayAsync(ct));
        Assert.False(certificate.HasPrivateKey);
        Assert.Equal(_server.Certificate!.Thumbprint, certificate.Thumbprint);
    }

    [Fact]
    public async Task The_certificate_is_only_made_when_an_admin_asks_for_it_in_Settings()
    {
        var policy = FakeEntra.Policy();
        policy["Admin:Group"] = FakeDirectory.AdminGroup;
        await using var portal = await StartAsync(policy, withCertificate: false);
        var ct = TestContext.Current.CancellationToken;
        var certificates = portal.Factory.Services.GetRequiredService<EntraClientCertificate>();
        using var scope = portal.Factory.Services.CreateScope();
        var panel = scope.ServiceProvider.GetServices<ISettingsPanel>().Single(panel => panel.Section == "EntraSignIn");
        var context = new SettingsPanelContext(await SignedInUserAsync(portal), new Uri("http://localhost/"));
        using var admin = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(admin, "jordan.langley", FakeDirectory.Password)).Dispose();

        using var before = await admin.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);
        var offered = await panel.DescribeAsync(context, ct);
        // Nor does a sign-in: without a certificate uploaded to Entra it can't work anyway.
        using var signingIn = portal.CreateBrowser();
        var authorize = await StartSignInAsync(signingIn);
        using var callback = await CallbackAsync(signingIn, $"?code={_server.Authorize(authorize)}&state={Query(authorize)["state"]}");

        Assert.Equal("/signin?error=entra_failed&returnUrl=%2Fme", callback.Headers.Location?.OriginalString);
        Assert.Empty(_server.TokenRequests);
        Assert.Equal(HttpStatusCode.NotFound, before.StatusCode);
        Assert.Null(certificates.Current);
        Assert.Empty(offered!.Links!);
        var create = Assert.Single(offered.Actions!);
        Assert.Equal("Create certificate", create.Label);

        // The button asks the broker again: a page left open after the admin lost the right can't create it.
        var admins = portal.Directory.GroupMembers[FakeDirectory.AdminGroup];
        var members = admins.ToList();
        admins.Clear();
        var refused = await create.RunAsync(context, null, ct);
        Assert.False(refused.Succeeded);
        Assert.Null(certificates.Current);
        foreach (var member in members)
        {
            admins.Add(member);
        }

        var created = await create.RunAsync(context, null, ct);
        using var after = await admin.GetAsync(new Uri(EntraSignInEndpoints.CertificatePath, UriKind.Relative), ct);
        var shown = await panel.DescribeAsync(context, ct);

        Assert.True(created.Succeeded, created.Message);
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
        Assert.Contains(shown!.Items!, item => item.Value == certificates.Current!.Thumbprint);
        Assert.Single(shown.Links!);
        Assert.Empty(shown.Actions!);
    }

    /// <summary>Signs jordan.langley in and returns the user the portal sees for that session.</summary>
    private static async Task<ClaimsPrincipal> SignedInUserAsync(PortalWithBroker portal)
    {
        var ct = TestContext.Current.CancellationToken;
        using var browser = portal.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        using var page = await browser.GetAsync(new Uri("/signin", UriKind.Relative), ct);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(await page.Content.ReadAsStringAsync(ct)),
            ["username"] = "jordan.langley",
            ["password"] = FakeDirectory.Password,
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("/auth/signin", UriKind.Relative)) { Content = form };
        request.Headers.Add("Cookie", page.Headers.GetValues("Set-Cookie").Single(cookie => cookie.StartsWith("ship.antiforgery=", StringComparison.Ordinal)).Split(';')[0]);
        using var signedIn = await browser.SendAsync(request, ct);
        var session = signedIn.Headers.GetValues("Set-Cookie").Single(cookie => cookie.StartsWith("ship.session=", StringComparison.Ordinal)).Split(';')[0];
        var options = portal.Factory.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(CookieAuthenticationDefaults.AuthenticationScheme);
        return options.TicketDataFormat.Unprotect(session["ship.session=".Length..])!.Principal;
    }

    /// <summary>
    /// Microsoft's authorize and token endpoints, as far as the portal sees them: hands out codes for authorize requests and
    /// redeems them for ID tokens only with the right PKCE verifier, redirect URI and client credential.
    /// </summary>
    private sealed class FakeEntraServer(FakeEntra entra) : HttpMessageHandler
    {
        public const string ClientSecret = "not-a-real-secret";
        private static readonly int[] InvalidGrantCodes = [70008];

        private readonly Dictionary<string, Dictionary<string, string>> _codes = [];

        public X509Certificate2? Certificate { get; set; }

        public Action<Dictionary<string, object>>? ChangeClaims { get; set; }

        public List<(Dictionary<string, string> Form, bool ProofChecked, string? Problem)> TokenRequests { get; } = [];

        /// <summary>What Microsoft does when the person signs in: remembers the request and returns a code.</summary>
        public string Authorize(Uri authorizeUrl)
        {
            var code = "code-" + Guid.NewGuid().ToString("N");
            _codes[code] = QueryHelpers.ParseQuery(authorizeUrl.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
            return code;
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal($"https://login.microsoftonline.com/{FakeEntra.TenantId}/oauth2/v2.0/token", request.RequestUri?.ToString());
            var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken)).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
            var problem = Check(form, request.RequestUri!.ToString());
            TokenRequests.Add((form, problem is null, problem));
            if (problem is not null)
            {
                return Json(HttpStatusCode.BadRequest, new { error = "invalid_grant", error_codes = InvalidGrantCodes });
            }

            var claims = FakeEntra.Claims(DateTimeOffset.UtcNow);
            claims["nonce"] = _codes[form["code"]]["nonce"];
            ChangeClaims?.Invoke(claims);
            return Json(HttpStatusCode.OK, new { token_type = "Bearer", id_token = entra.IdToken(claims) });
        }

        private string? Check(Dictionary<string, string> form, string endpoint)
        {
            if (!_codes.TryGetValue(form.GetValueOrDefault("code") ?? string.Empty, out var authorize))
            {
                return "unknown code";
            }

            if (form.GetValueOrDefault("grant_type") != "authorization_code" || form.GetValueOrDefault("client_id") != FakeEntra.ClientId ||
                form.GetValueOrDefault("redirect_uri") != authorize["redirect_uri"])
            {
                return "grant type, client or redirect URI don't match";
            }

            var verifier = form.GetValueOrDefault("code_verifier") ?? string.Empty;
            if (Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))) != authorize["code_challenge"])
            {
                return "PKCE verifier doesn't match the challenge";
            }

            if (form.TryGetValue("client_secret", out var secret))
            {
                return secret == ClientSecret ? null : "wrong client secret";
            }

            return form.GetValueOrDefault("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" &&
                   form.TryGetValue("client_assertion", out var assertion) && IsValidAssertion(assertion, endpoint)
                ? null
                : "client assertion missing or not signed by the portal's certificate";
        }

        private bool IsValidAssertion(string assertion, string endpoint)
        {
            var parts = assertion.Split('.');
            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]));
            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
            var certificate = Certificate!;
            using var key = certificate.GetRSAPublicKey()!;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            return header.RootElement.GetProperty("alg").GetString() == "PS256" &&
                   header.RootElement.GetProperty("x5t#S256").GetString() == Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)) &&
                   key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Base64Url.DecodeFromChars(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pss) &&
                   payload.RootElement.GetProperty("aud").GetString() == endpoint &&
                   payload.RootElement.GetProperty("iss").GetString() == FakeEntra.ClientId &&
                   payload.RootElement.GetProperty("sub").GetString() == FakeEntra.ClientId &&
                   payload.RootElement.GetProperty("exp").GetInt64() > now;
        }

        private static HttpResponseMessage Json(HttpStatusCode status, object body) => new(status)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, new MediaTypeHeaderValue("application/json")),
        };
    }
}
