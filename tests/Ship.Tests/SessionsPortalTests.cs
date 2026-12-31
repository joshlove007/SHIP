using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.SecureAccount;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public class SessionsPortalTests
{
    private const string AdminSession = "portal-session-0123456789";
    private const string Windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    private const string Android = "Mozilla/5.0 (Android 15; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0";

    private static readonly Dictionary<string, string?> Policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Notifications:PortalAddress"] = "https://passwords.example.test",
    };

    private static async Task<HttpClient> SignInAsync(PortalWithBroker portal, string username = "jordan.langley", string userAgent = Windows)
    {
        var browser = portal.CreateBrowser();
        browser.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent);
        using var signIn = await PortalWithBroker.PostSignInAsync(browser, username, FakeDirectory.Password);
        Assert.Equal(HttpStatusCode.Redirect, signIn.StatusCode);
        Assert.DoesNotContain("error", signIn.Headers.Location?.OriginalString, StringComparison.Ordinal);
        return browser;
    }

    private static async Task<bool> IsSignedInAsync(HttpClient browser)
    {
        using var profile = await browser.GetAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken);
        return profile.StatusCode == HttpStatusCode.OK;
    }

    private static void LetAnnSignIn(PortalWithBroker portal)
    {
        var ann = FakeDirectory.Ann.Summary;
        portal.Directory.Replace(new DirectoryAccount(ann.Sid, ann.SamAccountName, ann.UserPrincipalName, ann.DisplayName, "CN=Ann Example,CN=Users,DC=example,DC=test", true));
    }

    private static async Task<ClaimsPrincipal> AdminAsync(PortalWithBroker portal)
    {
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();
        var jordan = (await broker.SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, AdminSession, TestContext.Current.CancellationToken)).Value!;
        return new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, "jordan.langley"), new Claim(ClaimTypes.PrimarySid, jordan.Account.Sid), new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, AdminSession)],
            "test"));
    }

    [Fact]
    public async Task My_profile_shows_where_youre_signed_in_with_this_device_marked()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy);
        using var laptop = await SignInAsync(portal);
        using var phone = await SignInAsync(portal, userAgent: Android);

        var page = WebUtility.HtmlDecode(await laptop.GetStringAsync(new Uri("/me", UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("Where you're signed in", page, StringComparison.Ordinal);
        Assert.Contains("Chrome on Windows", page, StringComparison.Ordinal);
        Assert.Contains("Firefox on Android", page, StringComparison.Ordinal);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(page, "This device"));
        Assert.Contains("Sign out everywhere else", page, StringComparison.Ordinal);
        Assert.Contains("Password", page, StringComparison.Ordinal);
    }

    [Fact]
    public void The_session_keeps_what_the_ticket_records_about_the_sign_in_and_knows_nothing_for_older_sessions()
    {
        var guid = Guid.Parse("6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b");
        var mfaAt = new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);
        var signIn = new SignInResult("t2.x.y", mfaAt.AddHours(8), FakeDirectory.Jordan.ToSummary(), Amr: ["pwd", "otp", "mfa"], ObjectGuid: guid, MfaAt: mfaAt);

        var facts = ShipClaims.SignInFactsOf(new ClaimsPrincipal(new ClaimsIdentity(ShipClaims.SignInFactClaims(signIn), "test")));
        var older = ShipClaims.SignInFactsOf(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, "t1.x.y")], "test")));

        Assert.Equal(["pwd", "otp", "mfa"], facts.Amr);
        Assert.Equal(guid, facts.ObjectGuid);
        Assert.Equal(mfaAt, facts.MfaAt);
        Assert.Empty(older.Amr);
        Assert.Null(older.ObjectGuid);
        Assert.Null(older.MfaAt);
        Assert.Equal("6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b", ShipClaims.DockPersonOf(new ClaimsPrincipal(new ClaimsIdentity(ShipClaims.SignInFactClaims(signIn), "test"))));
        Assert.Null(ShipClaims.DockPersonOf(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.Ticket, "t1.x.y")], "test"))));
        Assert.Null(ShipClaims.DockPersonOf(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ShipClaims.ObjectGuid, Guid.Empty.ToString())], "test"))));
    }

    [Fact]
    public async Task Changing_a_password_signs_out_the_accounts_other_sessions()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy);
        LetAnnSignIn(portal);
        using var laptop = await SignInAsync(portal);
        using var phone = await SignInAsync(portal, userAgent: Android);
        using var ann = await SignInAsync(portal, "ann.example");
        var broker = portal.Factory.Services.GetRequiredService<BrokerClient>();

        // As on the change password page before signing in (an expired password, say): nothing here is kept.
        var changed = await broker.ChangePasswordAsync("jordan.langley", FakeDirectory.Password, "Brand-New-Passw0rd", null, null, TestContext.Current.CancellationToken);

        Assert.NotNull(changed.Value);
        Assert.False(await IsSignedInAsync(laptop));
        Assert.False(await IsSignedInAsync(phone));
        Assert.True(await IsSignedInAsync(ann));
    }

    [Fact]
    public async Task An_admin_signs_a_user_out_everywhere_and_a_reset_does_the_same()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy, factory: new PortalFactory { TestServices = services => services.AddFakeLogging() });
        LetAnnSignIn(portal);
        using var annLaptop = await SignInAsync(portal, "ann.example");
        using var admin = await SignInAsync(portal);
        var principal = await AdminAsync(portal);
        using var scope = portal.Factory.Services.CreateScope();
        var client = scope.ServiceProvider.GetRequiredService<AdminClient>();
        var ct = TestContext.Current.CancellationToken;

        var userPage = WebUtility.HtmlDecode(await admin.GetStringAsync(new Uri($"/admin/users/{FakeDirectory.Ann.Summary.Id:D}", UriKind.Relative), ct));
        var signedOut = await client.SignOutSessionsAsync(principal, FakeDirectory.Ann.Summary.Id, ct);
        var annSignedIn = await IsSignedInAsync(annLaptop);
        using var annPhone = await SignInAsync(portal, "ann.example", Android);
        var reset = await client.ResetPasswordAsync(principal, FakeDirectory.Ann.Summary, "Brand-New-Passw0rd", false, false, null, ct);

        Assert.Contains("SHIP sessions", userPage, StringComparison.Ordinal);
        Assert.Contains("Sign out all sessions", userPage, StringComparison.Ordinal);
        Assert.Contains("Chrome on Windows", userPage, StringComparison.Ordinal);
        Assert.NotNull(signedOut.Value);
        Assert.False(annSignedIn);
        Assert.NotNull(reset.Value);
        Assert.False(await IsSignedInAsync(annPhone));
        Assert.True(await IsSignedInAsync(admin));
        var logs = portal.Factory.Services.GetFakeLogCollector().GetSnapshot();
        Assert.Contains(logs, record => record.Id.Id == 5215 && record.Message.Contains("jordan.langley", StringComparison.Ordinal) && record.Message.Contains("ann.example", StringComparison.Ordinal));
        Assert.Contains(logs, record => record.Id.Id == 5214 && record.Message.Contains("ann.example", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_reset_that_only_partly_applied_ends_the_users_sessions_even_when_they_cant_be_read_back()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy);
        LetAnnSignIn(portal);
        using var ann = await SignInAsync(portal, "ann.example");
        var principal = await AdminAsync(portal);
        using var scope = portal.Factory.Services.CreateScope();
        var client = scope.ServiceProvider.GetRequiredService<AdminClient>();
        var id = FakeDirectory.Ann.Summary.Id;
        portal.Directory.NextChangeOutcome = Ship.Broker.Core.Admin.AdminChangeOutcome.PartiallyApplied;
        portal.Directory.OnForcedChange = () => portal.Directory.SidUnreadable.Add(id);

        var reset = await client.ResetPasswordAsync(principal, FakeDirectory.Ann.Summary, "Brand-New-Passw0rd", false, false, null, TestContext.Current.CancellationToken);

        Assert.Equal(AdminErrorCodes.PartiallyApplied, reset.ErrorCode);
        Assert.False(await IsSignedInAsync(ann));
    }

    [Fact]
    public async Task A_wasnt_me_link_signs_the_account_out_everywhere_and_otherwise_says_nothing()
    {
        IServiceProvider? brokerServices = null;
        await using var portal = await PortalWithBroker.StartAsync(
            policy: Policy, brokerServices: services => services.AddSingleton<ISecureLinkKey>(new FixedSecureLinkKey(3)), brokerBuilt: provider => brokerServices = provider);
        using var laptop = await SignInAsync(portal);
        using var phone = await SignInAsync(portal, userAgent: Android);
        var links = brokerServices!.GetRequiredService<SecureAccountLinks>();
        var token = links.CreateToken(FakeDirectory.Jordan, TimeSpan.FromDays(7));
        var tampered = token[..^4] + (token[^4] == 'x' ? 'y' : 'x') + token[^3..];
        using var visitor = portal.CreateBrowser();

        // Opening the link (as a mail scanner would) changes nothing.
        var opened = await visitor.GetStringAsync(new Uri($"/secure-account?t={Uri.EscapeDataString(token)}", UriKind.Relative), TestContext.Current.CancellationToken);
        var stillSignedIn = await IsSignedInAsync(laptop);
        var forTampered = await PostAsync(visitor, tampered);
        var first = await PostAsync(visitor, token);
        // Signed in again, then the link tried again moments later (as after an answer that never arrived): it repeats.
        using var later = await SignInAsync(portal);
        var again = await PostAsync(visitor, token);
        var done = WebUtility.HtmlDecode(await visitor.GetStringAsync(new Uri(first, UriKind.Relative), TestContext.Current.CancellationToken));
        var invalid = WebUtility.HtmlDecode(await visitor.GetStringAsync(new Uri(forTampered, UriKind.Relative), TestContext.Current.CancellationToken));

        Assert.Contains("Secure my account", opened, StringComparison.Ordinal);
        Assert.True(stillSignedIn);
        Assert.Equal("/secure-account?result=invalid", forTampered);
        Assert.Equal("/secure-account?result=done", first);
        Assert.Equal("/secure-account?result=done", again);
        Assert.False(await IsSignedInAsync(laptop));
        Assert.False(await IsSignedInAsync(phone));
        Assert.False(await IsSignedInAsync(later));
        Assert.Contains("signed out of SHIP everywhere", done, StringComparison.Ordinal);
        Assert.Contains("href=\"/forgot\"", done, StringComparison.Ordinal);
        Assert.Contains("This link can't be used.", invalid, StringComparison.Ordinal);
        // The pages name nobody (tokens on them are random, so look for the names themselves).
        Assert.DoesNotContain("jordan.langley", invalid + done, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Jordan Langley", invalid + done, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string> PostAsync(HttpClient browser, string token)
    {
        var page = await browser.GetStringAsync(new Uri($"/secure-account?t={Uri.EscapeDataString(token)}", UriKind.Relative));
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = PortalWithBroker.AntiforgeryToken(page),
            ["token"] = token,
        });
        using var response = await browser.PostAsync(new Uri(SecureAccountEndpoints.PostPath, UriKind.Relative), form);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return response.Headers.Location!.OriginalString;
    }
}
