using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class RecoveryPortalTests
{
    private const string PortalSession = "portal-session-0123456789";
    private static readonly Dictionary<string, string?> Enabled = new() { ["Recovery:Enabled"] = "true" };

    [Fact]
    public async Task The_sign_in_page_links_to_the_forgot_password_flow_which_starts_with_the_username()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(new FakeMailer()));
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        var signIn = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);
        using var forgot = await browser.GetAsync(new Uri("/forgot", UriKind.Relative), ct);
        var page = await forgot.Content.ReadAsStringAsync(ct);

        Assert.Contains("href=\"/forgot\"", signIn, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, forgot.StatusCode);
        Assert.Contains("Forgot your password?", page, StringComparison.Ordinal);
        Assert.Contains("Username", page, StringComparison.Ordinal);
        Assert.Contains("href=\"/signin\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Tab_goes_from_the_username_to_the_password_and_only_then_to_the_forgot_links()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled);
        using var browser = portal.CreateBrowser();

        var page = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), TestContext.Current.CancellationToken);

        string[] order = ["id=\"username\"", "id=\"password\"", "href=\"/forgot\"", "href=\"/forgot-username\""];
        var places = order.Select(part => page.IndexOf(part, StringComparison.Ordinal)).ToList();
        Assert.All(places, place => Assert.True(place >= 0));
        Assert.Equal(places.Order(), places);
    }

    [Fact]
    public async Task A_code_from_the_recovery_email_resets_the_password_through_the_portal()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;

        var started = await recovery.StartAsync("203.0.113.5", "jordan.langley", PortalSession, await Proof(portal, "203.0.113.5"), ct);
        var code = FakeMailer.CodeIn(await mailer.NextAsync());
        var verified = await recovery.VerifyAsync("203.0.113.5", "jordan.langley", code, PortalSession, ct);
        var reset = await recovery.ResetAsync("203.0.113.5", verified.Value!.ResetToken!, PortalSession, "Brand-New-Secret-42", ct);

        Assert.Equal(8, started.Value?.CodeLength);
        Assert.Equal("jordan.langley", reset.Value?.SamAccountName);
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", "Brand-New-Secret-42");
        Assert.Equal("/", signIn.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task A_finished_recovery_can_just_unlock_through_the_portal_and_the_page_says_so()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;

        await recovery.StartAsync("203.0.113.5", "jordan.langley", PortalSession, await Proof(portal, "203.0.113.5"), ct);
        var verified = await recovery.VerifyAsync("203.0.113.5", "jordan.langley", FakeMailer.CodeIn(await mailer.NextAsync()), PortalSession, ct);
        var unlocked = await recovery.UnlockAsync("203.0.113.5", verified.Value!.ResetToken!, PortalSession, ct);

        Assert.True(verified.Value.CanUnlock);
        Assert.Equal("jordan.langley", unlocked.Value?.SamAccountName);
        using var browser = portal.CreateBrowser();
        Assert.Contains("href=\"/forgot?for=unlock\"", await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct), StringComparison.Ordinal);
        Assert.Contains("Unlock your account", await browser.GetStringAsync(new Uri("/forgot?for=unlock", UriKind.Relative), ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_reset_whose_answer_is_lost_still_signs_the_account_out_since_the_password_may_be_set()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;
        using var browser = portal.CreateBrowser();
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password);
        using var before = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);

        await recovery.StartAsync("203.0.113.5", "jordan.langley", PortalSession, await Proof(portal, "203.0.113.5"), ct);
        var code = FakeMailer.CodeIn(await mailer.NextAsync());
        var verified = await recovery.VerifyAsync("203.0.113.5", "jordan.langley", code, PortalSession, ct);
        portal.Directory.LoseResetResponses = true;
        var reset = await recovery.ResetAsync("203.0.113.5", verified.Value!.ResetToken!, PortalSession, "Brand-New-Secret-42", ct, verified.Value.SamAccountName);
        using var after = await browser.GetAsync(new Uri("/me", UriKind.Relative), ct);

        Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        Assert.Equal(BrokerErrorCodes.BrokerError, reset.ErrorCode);
        Assert.NotEqual(HttpStatusCode.OK, after.StatusCode);
    }

    [Fact]
    public async Task Each_client_gets_a_limited_number_of_recovery_attempts()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(new FakeMailer()));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;

        for (var i = 0; i < RecoveryClient.PermitLimit; i++)
        {
            Assert.NotNull((await recovery.StartAsync("203.0.113.5", $"nobody{i}", PortalSession, await Proof(portal, "203.0.113.5"), ct)).Value);
        }

        var limited = await recovery.StartAsync("203.0.113.5", "nobody", PortalSession, await Proof(portal, "203.0.113.5"), ct);
        var otherClient = await recovery.StartAsync("198.51.100.7", "nobody", PortalSession, await Proof(portal, "198.51.100.7"), ct);

        Assert.Equal(BrokerErrorCodes.Throttled, limited.ErrorCode);
        Assert.NotNull(otherClient.Value);
    }

    [Fact]
    public async Task Setting_the_new_password_shares_the_per_client_password_attempt_limit()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(new FakeMailer()));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var limiter = portal.Factory.Services.GetRequiredService<Ship.Portal.Auth.PasswordAttemptLimiter>();
        while (limiter.TryAcquire("203.0.113.9"))
        {
        }

        var reset = await recovery.ResetAsync("203.0.113.9", "r1.token.sig", PortalSession, "Brand-New-Secret-42", TestContext.Current.CancellationToken);

        Assert.Equal(BrokerErrorCodes.Throttled, reset.ErrorCode);
    }

    [Fact]
    public async Task Without_mail_on_the_broker_the_portal_hears_that_recovery_is_unavailable()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled);
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();

        var started = await recovery.StartAsync("203.0.113.5", "jordan.langley", PortalSession, await Proof(portal, "203.0.113.5"), TestContext.Current.CancellationToken);

        Assert.Equal(RecoveryErrorCodes.Unavailable, started.ErrorCode);
    }

    [Fact]
    public async Task Sign_in_links_to_forgot_username_which_asks_for_the_recovery_email()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(new FakeMailer()));
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        var signIn = await browser.GetStringAsync(new Uri("/signin", UriKind.Relative), ct);
        using var forgot = await browser.GetAsync(new Uri("/forgot-username", UriKind.Relative), ct);
        var page = WebUtility.HtmlDecode(await forgot.Content.ReadAsStringAsync(ct));

        Assert.Contains("href=\"/forgot-username\"", signIn, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, forgot.StatusCode);
        Assert.Contains("Forgot your username?", page, StringComparison.Ordinal);
        Assert.Contains("Recovery email", page, StringComparison.Ordinal);
        Assert.Contains("Email my username", page, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Username_reminders_answer_every_address_alike_and_need_the_bot_check_and_the_clients_recovery_budget()
    {
        var mailer = new FakeMailer();
        await using var portal = await PortalWithBroker.StartAsync(policy: Enabled, brokerServices: services => services.AddSingleton<IBrokerMailer>(mailer));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();
        var ct = TestContext.Current.CancellationToken;

        var known = await recovery.UsernameAsync("203.0.113.5", FakeDirectory.JordanRecoveryEmail, await Proof(portal, "203.0.113.5"), ct);
        var unknown = await recovery.UsernameAsync("203.0.113.5", "nobody@personal.example", await Proof(portal, "203.0.113.5"), ct);
        var unproven = await recovery.UsernameAsync("203.0.113.5", FakeDirectory.JordanRecoveryEmail, null, ct);
        for (var i = 3; i < RecoveryClient.PermitLimit; i++)
        {
            Assert.NotNull((await recovery.StartAsync("203.0.113.5", $"nobody{i}", PortalSession, await Proof(portal, "203.0.113.5"), ct)).Value);
        }

        var limited = await recovery.UsernameAsync("203.0.113.5", FakeDirectory.JordanRecoveryEmail, await Proof(portal, "203.0.113.5"), ct);

        Assert.Equal(known.Value!.Message, unknown.Value!.Message);
        Assert.Equal(BrokerErrorCodes.Denied, unproven.ErrorCode);
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, (await mailer.NextAsync()).To);
        Assert.Equal(BrokerErrorCodes.Throttled, limited.ErrorCode);
        Assert.Equal(1, await mailer.CountAfterSettlingAsync(1));
    }
    private static Task<Ship.Portal.BotCheck.BotCheckProof> Proof(PortalWithBroker portal, string client) =>
        BotCheckSolver.SolveAsync(portal, Ship.Portal.BotCheck.BotCheckPurpose.Recovery, client);
}
