using System.Net;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Authenticator;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Profile;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public partial class AuthenticatorPortalTests
{
    private readonly FakeAuthenticatorFiles _files = new();
    private readonly FixedAuthenticatorKey _key = new(6);

    private async Task<PortalWithBroker> StartAsync(string signIn = "Optional") =>
        await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?> { ["Authenticator:Enabled"] = "true", ["Authenticator:SignIn"] = signIn },
            brokerServices: services =>
            {
                services.AddSingleton<IAuthenticatorStore>(_files);
                services.AddSingleton<IAuthenticatorKey>(_key);
            });

    private byte[] Enroll()
    {
        var secret = Authenticators.NewSecret();
        var sid = FakeDirectory.Jordan.Sid;
        _files.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, DateTimeOffset.UtcNow, [], OtpFormat.Ship), sid, _key.Value.Span);
        return secret;
    }

    private static string CurrentCode(byte[] secret) => Totp.Compute(secret, Totp.StepAt(DateTimeOffset.UtcNow));

    /// <summary>Loads <paramref name="page"/> for its antiforgery token and posts the code like the form does.</summary>
    private static async Task<HttpResponseMessage> PostCodeAsync(HttpClient browser, string page, string code)
    {
        var html = await browser.GetStringAsync(new Uri(page, UriKind.Relative));
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(html),
            ["code"] = code,
        });
        return await browser.PostAsync(new Uri("/auth/signin/code", UriKind.Relative), content);
    }

    [Fact]
    public async Task Signing_in_with_an_authenticator_asks_for_a_code_before_the_session_exists()
    {
        await using var portal = await StartAsync();
        var secret = Enroll();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");
        Assert.Equal("/signin/code", signIn.Headers.Location?.OriginalString);
        using var notYet = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.Redirect, notYet.StatusCode);

        using var wrong = await PostCodeAsync(browser, "/signin/code", "000000");
        Assert.Equal("/signin/code?error=authenticator_invalid_code", wrong.Headers.Location?.OriginalString);
        Assert.Contains("That code didn&#x27;t work", await browser.GetStringAsync(new Uri(wrong.Headers.Location!.OriginalString, UriKind.Relative), ct), StringComparison.Ordinal);

        using var right = await PostCodeAsync(browser, "/signin/code", CurrentCode(secret));
        Assert.Equal("/me", right.Headers.Location?.OriginalString);
        var profile = await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct);
        Assert.Contains("Authenticator app", profile, StringComparison.Ordinal);
        Assert.Contains("On. You'll be asked for a code when you sign in.", System.Net.WebUtility.HtmlDecode(profile), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_sign_in_waiting_for_its_code_cant_finish_once_the_accounts_sessions_were_ended()
    {
        await using var portal = await StartAsync();
        var secret = Enroll();
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");
        // Meanwhile the owner used a "Wasn't me" link (a password reset or an admin would do the same).
        portal.Factory.Services.GetRequiredService<SessionRevocations>().SecureAccount(FakeDirectory.Jordan.Sid, "jordan.langley");
        using var code = await PostCodeAsync(browser, "/signin/code", CurrentCode(secret));
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Equal("/signin/code", signIn.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=invalid_session&returnUrl=%2Fme", code.Headers.Location?.OriginalString);
        Assert.Equal(HttpStatusCode.Redirect, profile.StatusCode);
        Assert.Empty(portal.Factory.Services.GetRequiredService<SessionActivity>().ListFor(FakeDirectory.Jordan.Sid));
    }

    [Fact]
    public async Task A_sign_in_setting_up_an_authenticator_cant_save_one_once_the_accounts_sessions_were_ended()
    {
        await using var portal = await StartAsync(signIn: "RequiredForEveryone");
        using var browser = portal.CreateBrowser();

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");
        var setup = await browser.GetStringAsync(new Uri("/signin/setup", UriKind.Relative), TestContext.Current.CancellationToken);
        var secret = Base32.Decode(GroupedKey().Match(setup).Groups[1].Value)!;
        // The owner reset the password meanwhile: even the right code never reaches the broker, and nothing is saved.
        portal.Factory.Services.GetRequiredService<SessionRevocations>().PasswordRecovered(FakeDirectory.Jordan.Sid, "jordan.langley");
        using var code = await PostCodeAsync(browser, "/signin/setup", CurrentCode(secret));

        Assert.Equal("/signin/setup", signIn.Headers.Location?.OriginalString);
        Assert.Equal("/signin?error=invalid_session&returnUrl=%2Fme", code.Headers.Location?.OriginalString);
        Assert.False(_files.Files.ContainsKey(FakeDirectory.Jordan.Sid));
    }

    [Fact]
    public async Task An_authenticator_the_broker_lost_is_refused_at_sign_in_once_the_portal_saw_it()
    {
        await using var portal = await StartAsync();
        Enroll();
        using (var first = portal.CreateBrowser())
        {
            using var asked = await PostSignInAsync(first, "jordan.langley");
            Assert.Equal("/signin/code", asked.Headers.Location?.OriginalString);
        }

        // The broker's data folder is rebuilt, so it has no authenticator for Jordan any more.
        _files.Files.Clear();
        using var browser = portal.CreateBrowser();
        using var byName = await PostSignInAsync(browser, "jordan.langley@example.test");
        using var byDomain = await PostSignInAsync(browser, @"EXAMPLE\jordan.langley");
        using var byAlias = await PostSignInAsync(browser, @"EXAMPLE\jordan.langley@example.test");
        using var me = await browser.GetAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken);

        Assert.StartsWith($"/signin?error={AuthenticatorErrorCodes.Unavailable}", byName.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.StartsWith($"/signin?error={AuthenticatorErrorCodes.Unavailable}", byDomain.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.StartsWith($"/signin?error={AuthenticatorErrorCodes.Unavailable}", byAlias.Headers.Location?.OriginalString, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, me.StatusCode);
    }

    [Fact]
    public async Task A_sign_in_finished_without_a_code_isnt_remembered_as_an_authenticator()
    {
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("""{ "Authenticator": { "Enabled": true, "SignIn": "RequiredForEveryone" } }""");
        await using var portal = await PortalWithBroker.StartAsync(policyFile: file, brokerServices: services =>
        {
            services.AddSingleton<IAuthenticatorStore>(_files);
            services.AddSingleton<IAuthenticatorKey>(_key);
        });
        using var browser = portal.CreateBrowser();
        using var signIn = await PostSignInAsync(browser, "jordan.langley");
        Assert.Equal("/signin/setup", signIn.Headers.Location?.OriginalString);

        // Authenticator apps are turned off while Jordan is on the set-up page: the broker lets him in without a code.
        file.Edit("""{ "Authenticator": { "Enabled": false } }""");
        using var finished = await PostCodeAsync(browser, "/signin/setup", "123456");

        Assert.Equal("/me", finished.Headers.Location?.OriginalString);
        Assert.False(portal.Factory.Services.GetRequiredService<EnrolledAuthenticators>().Contains(FakeDirectory.Jordan.Sid));
    }

    private static Task<HttpResponseMessage> PostSignInAsync(HttpClient browser, string username) =>
        PortalWithBroker.PostSignInAsync(browser, username, FakeDirectory.Password, "/me");

    [Fact]
    public async Task A_code_without_a_sign_in_waiting_for_it_goes_back_to_sign_in()
    {
        await using var portal = await StartAsync();
        using var browser = portal.CreateBrowser();

        var page = await browser.GetStringAsync(new Uri("/signin/code", UriKind.Relative), TestContext.Current.CancellationToken);
        using var posted = await PostCodeAsync(browser, "/signin", "123456");

        Assert.Contains("This sign-in has expired", page, StringComparison.Ordinal);
        Assert.Equal("/signin?error=authenticator_challenge_expired", posted.Headers.Location?.OriginalString);
    }

    [Theory]
    [InlineData(false, "questions")]
    [InlineData(true, "authenticator")]
    public async Task An_expired_second_step_returns_to_the_surface_card_from_its_form_but_not_to_an_ordinary_or_unsafe_target(bool setup, string card)
    {
        await using var portal = await StartAsync(signIn: setup ? "RequiredForEveryone" : "Optional");
        if (!setup)
        {
            Enroll();
        }

        const string surface = "/dock/surface/account-security";
        var target = $"{surface}#{card}";
        var step = setup ? "/signin/setup" : "/signin/code";
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, target);
        Assert.Equal($"{step}?returnUrl={Uri.EscapeDataString(target)}", signIn.Headers.Location?.OriginalString);
        var form = await browser.GetStringAsync(new Uri(signIn.Headers.Location!.OriginalString, UriKind.Relative), TestContext.Current.CancellationToken);
        var hidden = Regex.Match(StepForm(form), "name=\"returnUrl\" value=\"([^\"]*)\"");
        Assert.True(hidden.Success);
        Assert.Equal(target, WebUtility.HtmlDecode(hidden.Groups[1].Value));

        // A fresh browser has its own antiforgery token but no pending sign-in cookie, as after expiry.
        using var poster = portal.CreateBrowser();
        var tokenPage = await poster.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);
        var token = PortalWithBroker.AntiforgeryToken(tokenPage);
        async Task<HttpResponseMessage> PostAsync(string? value)
        {
            var fields = new Dictionary<string, string> { ["__RequestVerificationToken"] = token, ["code"] = "123456" };
            if (value is not null)
            {
                fields["returnUrl"] = value;
            }

            using var content = new FormUrlEncodedContent(fields);
            return await poster.PostAsync(new Uri("/auth/signin/code", UriKind.Relative), content, TestContext.Current.CancellationToken);
        }

        using var expired = await PostAsync(WebUtility.HtmlDecode(hidden.Groups[1].Value));
        Assert.Equal($"/signin?error={AuthenticatorErrorCodes.ChallengeExpired}&returnUrl={Uri.EscapeDataString(target)}", expired.Headers.Location?.OriginalString);
        foreach (var invalid in new[] { null, "/me#questions", "//evil.example", "/dock/surface/unknown#questions", $"{surface}\\evil", $"{surface}#bad fragment" })
        {
            using var refused = await PostAsync(invalid);
            Assert.Equal($"/signin?error={AuthenticatorErrorCodes.ChallengeExpired}", refused.Headers.Location?.OriginalString);
        }

        // The ordinary target is still not put in either form (and the cookie remains authoritative while present).
        using var ordinary = portal.CreateBrowser();
        using var ordinarySignIn = await PortalWithBroker.PostSignInAsync(ordinary, "jordan.langley", FakeDirectory.Password, "/me");
        var ordinaryForm = await ordinary.GetStringAsync(new Uri(ordinarySignIn.Headers.Location!.OriginalString, UriKind.Relative), TestContext.Current.CancellationToken);
        Assert.DoesNotMatch("name=\"returnUrl\"", StepForm(ordinaryForm));
        using var cookie = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(ordinaryForm),
            ["code"] = "wrong",
            ["returnUrl"] = target,
        });
        using var stillPending = await ordinary.PostAsync(new Uri("/auth/signin/code", UriKind.Relative), cookie, TestContext.Current.CancellationToken);
        Assert.Equal($"{step}?error={AuthenticatorErrorCodes.InvalidCode}", stillPending.Headers.Location?.OriginalString);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_popup_second_step_keeps_its_fixed_completion_target_through_retry_and_expiry(bool setup)
    {
        await using var portal = await StartAsync(signIn: setup ? "RequiredForEveryone" : "Optional");
        if (!setup)
        {
            Enroll();
        }

        const string target = "/auth/popup-done";
        var step = setup ? "/signin/setup" : "/signin/code";
        var query = $"?returnUrl={Uri.EscapeDataString(target)}";
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, target);
        Assert.Equal(step + query, signIn.Headers.Location?.OriginalString);
        var form = await browser.GetStringAsync(new Uri(signIn.Headers.Location!.OriginalString, UriKind.Relative), TestContext.Current.CancellationToken);
        var hidden = Regex.Match(StepForm(form), "name=\"returnUrl\" value=\"([^\"]*)\"");
        Assert.True(hidden.Success);
        Assert.Equal(target, WebUtility.HtmlDecode(hidden.Groups[1].Value));
        Assert.Contains($"/signin{query}", WebUtility.HtmlDecode(form), StringComparison.Ordinal);
        var withOrdinaryQuery = await browser.GetStringAsync(new Uri(step + "?returnUrl=%2Fme", UriKind.Relative), TestContext.Current.CancellationToken);
        Assert.Contains($"/signin{query}", WebUtility.HtmlDecode(withOrdinaryQuery), StringComparison.Ordinal);

        // The fixed popup target is also carried when the cookie is gone and the retry is from the step URL.
        using var poster = portal.CreateBrowser();
        var retry = await poster.GetStringAsync(new Uri(step + query, UriKind.Relative), TestContext.Current.CancellationToken);
        Assert.Contains($"/signin{query}", WebUtility.HtmlDecode(retry), StringComparison.Ordinal);
        var token = PortalWithBroker.AntiforgeryToken(await poster.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken));
        async Task<HttpResponseMessage> PostAsync(string value)
        {
            using var content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["__RequestVerificationToken"] = token,
                ["code"] = "123456",
                ["returnUrl"] = value,
            });
            return await poster.PostAsync(new Uri("/auth/signin/code", UriKind.Relative), content, TestContext.Current.CancellationToken);
        }

        using var expired = await PostAsync(WebUtility.HtmlDecode(hidden.Groups[1].Value));
        Assert.Equal($"/signin?error={AuthenticatorErrorCodes.ChallengeExpired}&returnUrl={Uri.EscapeDataString(target)}", expired.Headers.Location?.OriginalString);
        foreach (var invalid in new[] { target + "?next=/me", target + "#x", "/auth/popup-done-other", "//evil.example/auth/popup-done" })
        {
            using var refused = await PostAsync(invalid);
            Assert.Equal($"/signin?error={AuthenticatorErrorCodes.ChallengeExpired}", refused.Headers.Location?.OriginalString);
        }
        Assert.Equal(step + "?error=wrong&returnUrl=" + Uri.EscapeDataString(target), SecondFactorSignIn.PageWithError(setup, "wrong", target));
    }

    private static string StepForm(string html)
    {
        var match = Regex.Match(html, """<form\b[^>]*action="/auth/signin/code"[^>]*>(.*?)</form>""", RegexOptions.Singleline);
        Assert.True(match.Success);
        return match.Groups[1].Value;
    }

    [Fact]
    public async Task When_one_is_required_signing_in_sets_it_up_and_shows_the_recovery_codes_once()
    {
        await using var portal = await StartAsync(signIn: "RequiredForEveryone");
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");
        Assert.Equal("/signin/setup", signIn.Headers.Location?.OriginalString);
        using var setupPage = await browser.GetAsync(new Uri("/signin/setup", UriKind.Relative), ct);
        var setup = await setupPage.Content.ReadAsStringAsync(ct);
        Assert.True(setupPage.Headers.CacheControl?.NoStore, "the page shows a secret");
        Assert.Contains("<svg", setup, StringComparison.Ordinal);
        var secret = Base32.Decode(GroupedKey().Match(setup).Groups[1].Value)!;

        using var finished = await PostCodeAsync(browser, "/signin/setup", CurrentCode(secret));
        Assert.Equal("/signin/recovery-codes?returnUrl=%2Fme", finished.Headers.Location?.OriginalString);
        var page = new Uri(finished.Headers.Location!.OriginalString, UriKind.Relative);
        var codes = await browser.GetStringAsync(page, ct);
        // Loading the page again (or another page pointing a frame at it) doesn't use the codes up, and neither does a post
        // without the page's antiforgery token.
        var again = await browser.GetStringAsync(page, ct);
        using var withoutToken = new FormUrlEncodedContent(new Dictionary<string, string> { ["returnUrl"] = "/me" });
        using var forged = await browser.PostAsync(new Uri("/auth/signin/recovery-codes", UriKind.Relative), withoutToken, ct);
        var afterForged = await browser.GetStringAsync(page, ct);

        Assert.Equal(10, RecoveryCode().Count(codes));
        Assert.Equal(RecoveryCode().Matches(codes).Select(match => match.Value), RecoveryCode().Matches(again).Select(match => match.Value));
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(10, RecoveryCode().Count(afterForged));
        Assert.Contains("<form method=\"post\" action=\"/auth/signin/recovery-codes\">", codes, StringComparison.Ordinal);
        Assert.Contains("name=\"returnUrl\" value=\"/me\"", codes, StringComparison.Ordinal);
        // The theme button posts and reloads the page, so it isn't offered there.
        Assert.DoesNotContain("action=\"/theme\"", codes, StringComparison.Ordinal);
        Assert.True(_files.Files.ContainsKey(FakeDirectory.Jordan.Sid));

        // "I've saved them" lets go of them.
        using var withToken = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(afterForged),
            ["returnUrl"] = "/me",
        });
        using var saved = await browser.PostAsync(new Uri("/auth/signin/recovery-codes", UriKind.Relative), withToken, ct);
        var afterSaved = await browser.GetStringAsync(page, ct);

        Assert.Equal("/me", saved.Headers.Location?.OriginalString);
        Assert.Equal(0, RecoveryCode().Count(afterSaved));
        Assert.Contains("The recovery codes were already shown", afterSaved, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_code_from_the_app_resets_a_forgotten_password_through_the_portal_without_email()
    {
        await using var portal = await PortalWithBroker.StartAsync(
            policy: new Dictionary<string, string?>
            {
                ["Authenticator:Enabled"] = "true",
                ["Recovery:Enabled"] = "true",
                ["Recovery:EmailCode"] = "Off",
                ["Recovery:Authenticator"] = "Required",
            },
            brokerServices: services =>
            {
                services.AddSingleton<IAuthenticatorStore>(_files);
                services.AddSingleton<IAuthenticatorKey>(_key);
            });
        var secret = Enroll();
        var recovery = portal.Factory.Services.GetRequiredService<Ship.Portal.Broker.RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;
        const string session = "portal-session-0123456789";

        var started = await recovery.StartAsync("203.0.113.9", "jordan.langley", session, await BotCheckSolver.SolveAsync(portal, Ship.Portal.BotCheck.BotCheckPurpose.Recovery, "203.0.113.9"), ct);
        var verified = await recovery.AuthenticatorAsync("203.0.113.9", "jordan.langley", CurrentCode(secret), session, ct);
        var reset = await recovery.ResetAsync("203.0.113.9", verified.Value!.ResetToken!, session, "Brand-New-Secret-42", ct);

        Assert.True(started.Value is { CodeOffered: false, AuthenticatorOffered: true });
        Assert.Equal("jordan.langley", reset.Value?.SamAccountName);
    }

    [GeneratedRegex(@"<code[^>]*>([A-Z2-7 ]{20,})</code>")]
    private static partial Regex GroupedKey();

    [GeneratedRegex(@"<code>[a-z2-9]{5}-[a-z2-9]{5}</code>")]
    private static partial Regex RecoveryCode();
}
