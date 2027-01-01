using Ship.Broker.Core.History;
using System.Net;
using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Ship.Portal.Auth;
using Ship.Channel;
using Ship.Portal.Components.Admin;
using Ship.Portal.Broker;
using Ship.Portal.Settings;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>The console's Overview: what it lists as a change, its menu entry, and the answers it remembers.</summary>
public class AdminOverviewTests
{
    private static readonly Dictionary<string, string?> AdminPolicy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };

    [Theory]
    [InlineData("admin", 7010, true)]
    [InlineData("queries", 7350, false)]
    [InlineData("history", 7500, false)]
    [InlineData("hygiene", 7640, false)]
    [InlineData("hygiene", 7657, false)]
    [InlineData("signin", 1001, false)]
    public void Only_changes_are_listed_not_reads_or_sign_ins(string feature, int eventId, bool listed) =>
        Assert.Equal(listed, OverviewReader.IsChange(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, eventId, feature, AdminActivityOutcome.Succeeded, null, "jordan.langley", null, [], "x")));

    [Theory]
    [InlineData(8420, "Signed an ID token for ann.example to the app homeport, with the key 3q2-7wEAAAAaEjRWeJq83vA0Nu8-3q2-7wEAAAAa.", null)]
    [InlineData(8013, "An import by jordan.langley kept the stronger \"Confirm it's you\" choices that were already set.", null)]
    [InlineData(8455, "The app homeport read the directory feed (users): 12 items.", null)]
    [InlineData(8001, "Settings changed by jordan.langley in Dock: Hosts = [https://home.example.com].", "jordan.langley changed the Docking settings.")]
    [InlineData(8001, "Settings changed by jordan.langley in OidcClients: Clients = 1 item.", "jordan.langley changed the Apps (sign in with SHIP) settings.")]
    [InlineData(8021, "jordan.langley paired https://home.example.com (HomePort) as a Dock host: capabilities theme, sections, surfaces account.profile.", "jordan.langley paired HomePort as a home portal.")]
    [InlineData(8402, "jordan.langley switched the OpenID Connect signing key to 3q2-7wEAAAAaEjRWeJq83vA0Nu8-3q2-7wEAAAAa. The replaced key x stays published.", "jordan.langley switched to the next signing key for apps.")]
    [InlineData(8407, "jordan.langley couldn't change the OpenID Connect signing key (switch): the next key isn't ready yet.", null)]
    [InlineData(8410, "josh registered the app homeport (HomePort: family) to sign in with SHIP: redirect URIs https://home.example.com/cb (main), who may sign in: Family, scopes openid, second factor required: False.", "josh registered the app HomePort: family.")]
    [InlineData(8451, "josh turned the read-only directory feed on for the app homeport (HomePort: family). It reads the people and groups its sign-in shows it.", "josh turned the directory feed on for HomePort: family.")]
    [InlineData(8021, "josh paired https://home.example.com (Home (beta)) as a Dock host: capabilities theme, surfaces none.", "josh paired Home (beta) as a home portal.")]
    [InlineData(8412, "josh removed the app 3f2b8c1e-4d5a-4b6c-8e7f-0a1b2c3d4e5f (Old app): it can't sign anyone in with SHIP any more.", "josh removed the app Old app.")]
    [InlineData(8412, "josh removed the app 3f2b8c1e-4d5a-4b6c-8e7f-0a1b2c3d4e5f (): it can't sign anyone in with SHIP any more.", "josh removed the app 3f2b8c1e-4d5a-4b6c-8e7f-0a1b2c3d4e5f.")]
    [InlineData(8413, "josh made a new client secret for the app grafana. The old one stops working; only the new one's hash is kept.", "josh made a new client secret for the app grafana.")]
    [InlineData(7010, "Admin jordan.langley unlocked ann.example (Ann (Office): main): the lockout ended.", "Admin jordan.langley unlocked ann.example.")]
    [InlineData(7301, "Admin jordan.langley was shown the recovery key of WS-ANN, key abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ (x).", "Admin jordan.langley was shown the recovery key of WS-ANN.")]
    [InlineData(8411, "jordan.langley changed the app homeport: redirect URIs. Who may sign in now: Family, second factor required: False.", "jordan.langley changed the app homeport.")]
    [InlineData(7301, "Admin jordan.langley was shown the BitLocker recovery password of WS-ANN, key ID 1a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d (recovery object x).", "Admin jordan.langley was shown the BitLocker recovery password of WS-ANN.")]
    [InlineData(7010, "Admin jordan.langley unlocked ann.example.", "Admin jordan.langley unlocked ann.example.")]
    [InlineData(7201, "Admin josh: rename of ann.example (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Ann Example,OU=Family,OU=People,DC=home,DC=example,DC=com) succeeded: CN=Ann Example,OU=Family,OU=People,DC=home,DC=example,DC=com to CN=Ann Smith,OU=Family,OU=People,DC=home,DC=example,DC=com.", "Admin josh: rename of ann.example succeeded.", "josh")]
    [InlineData(7560, "Helpdesk sam.help: reset password for ann.example (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Ann Example,OU=Family,DC=home,DC=example,DC=com) succeeded; checked with a code by email.", "Helpdesk sam.help: reset password for ann.example succeeded.", "sam.help")]
    [InlineData(7001, "Admin josh: unlock for ann.example (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Ann Example,DC=home,DC=example,DC=com) succeeded.", "Admin josh: unlock for ann.example succeeded.", "josh")]
    [InlineData(7101, "Admin josh: add members on Staff (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Staff,DC=home,DC=example,DC=com) succeeded.", "Admin josh: add members on Staff succeeded.", "josh")]
    [InlineData(7683, "Admin josh: import row 3 (ann.example, plan 7c1e): created.", "Admin josh: import row 3, ann.example: created.", "josh")]
    [InlineData(7004, "Admin Ann Lee: reset password for bob (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Bob,DC=home,DC=example,DC=com) only partly applied: the password was reset, the rest wasn't.", "Admin Ann Lee: reset password for bob, only partly done.", "Ann Lee")]
    [InlineData(7201, "Admin Ann Lee: rename of bob (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Bob,DC=home,DC=example,DC=com) succeeded: CN=Bob to CN=Robert.", "Admin Ann Lee: rename of bob succeeded.", "Ann Lee")]
    [InlineData(7560, "Helpdesk Ann Lee: reset password for bob (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Bob,DC=home,DC=example,DC=com) succeeded; checked with a code by email.", "Helpdesk Ann Lee: reset password for bob succeeded.", "Ann Lee")]
    [InlineData(7001, "Admin Ann Lee: reset password for bob (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Bob,DC=home,DC=example,DC=com) succeeded.", "Admin Ann Lee: reset password for bob succeeded.", "Ann Lee")]
    [InlineData(7101, "Admin josh: add members on Sales: West (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Sales: West,DC=home,DC=example,DC=com) succeeded.", "Admin josh: add members on Sales: West succeeded.", "josh")]
    [InlineData(7101, "Admin josh: add members on Jobs failed Team (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Jobs failed Team,DC=home,DC=example,DC=com) succeeded.", "Admin josh: add members on Jobs failed Team succeeded.", "josh")]
    [InlineData(7101, "Admin josh: add members on Refused: West (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Refused: West,DC=home,DC=example,DC=com) succeeded.", "Admin josh: add members on Refused: West succeeded.", "josh")]
    [InlineData(7004, "Admin josh: reset password for Jobs failed (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Jobs failed,DC=home,DC=example,DC=com) only partly applied: the password was reset, the rest wasn't.", "Admin josh: reset password for Jobs failed, only partly done.", "josh")]
    [InlineData(7204, "Admin josh: rename of bob (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Bob,DC=home,DC=example,DC=com) only partly applied: displayName changed, but renaming it failed: The object already exists.", "Admin josh: rename of bob, only partly done.", "josh")]
    [InlineData(7001, "Admin josh: unlock for bob (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Bob,DC=home,DC=example,DC=com) succeeded: one earlier try failed: busy.", "Admin josh: unlock for bob succeeded.", "josh")]
    [InlineData(7101, "Admin josh: add members on The succeeded team (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=The succeeded team,DC=home,DC=example,DC=com) succeeded.", "Admin josh: add members on The succeeded team succeeded.", "josh")]
    [InlineData(7101, "Admin josh: add members on Ops; Night (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Ops; Night,DC=home,DC=example,DC=com) succeeded.", "Admin josh: add members on Ops; Night succeeded.", "josh")]
    [InlineData(7101, "Admin josh: add members on Sales: West (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11): 2 added.", "Admin josh: add members on Sales: West.", "josh")]
    [InlineData(7101, "Admin josh: add members on Sales: West (6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11, CN=Sales: West,DC=home,DC=example,DC=com): 2 added: ann; bob.", "Admin josh: add members on Sales: West.", "josh")]
    [InlineData(7683, "Admin josh: import row 4 (ann.example, plan 7c1e): already that way.", null, "josh")]
    [InlineData(7364, "Admin josh: bulk plan 7c1e (disable) was applied: 0 changed, 5 failed.", null, "josh")]
    [InlineData(7685, "Admin josh: import (users, plan 7c1e) was applied: 0 rows done, 0 already that way, 0 skipped, 5 failed, 0 not applied.", null, "josh")]
    [InlineData(7360, "Admin josh previewed a bulk change: 5 to change.", null, "josh")]
    [InlineData(7353, "Admin josh saved query \"Stale: 90 days\" (7c1e), shared.", "Admin josh saved query \"Stale: 90 days\", shared.", "josh")]
    [InlineData(7806, "Sign-in finished with the passkey \"Laptop\" for ann.example (amr hwk).", null)]
    [InlineData(7800, "ann.example added the passkey \"Laptop\" (can be synced: True).", null)]
    [InlineData(7804, "Admin josh removed the passkeys of ann.example (2; -1 for a file that couldn't be read).", "Admin josh removed the passkeys of ann.example.")]
    [InlineData(7567, "Helpdesk sam.help: a set-password link for ann.example was sent to their recovery email; it works until 2027-01-02 10:00:00Z.", "Helpdesk sam.help: a set-password link for ann.example was sent to their recovery email.", "sam.help")]
    [InlineData(7403, "Admin josh: ann.example was told at their recovery email that their password was reset.", "Admin josh: ann.example was told at their recovery email that their password was reset.", "josh")]
    [InlineData(7020, "Admin jordan.langley offboarded or locked down ann.example: 0 of 5 steps done.", null)]
    [InlineData(7004, "Admin jordan.langley: reset password for ann.example only partly applied: the password was reset, the rest wasn't.", "Admin jordan.langley: reset password for ann.example, only partly done.")]
    [InlineData(7571, "Helpdesk sam.help: reset password for ann.example only partly applied: the password was reset, the rest wasn't; by phone.", "Helpdesk sam.help: reset password for ann.example, only partly done.", "sam.help")]
    [InlineData(7204, "Admin jordan.langley: rename of Staff (group) only partly applied: the display name changed, but the object's name didn't: in use.", "Admin jordan.langley: rename of Staff, only partly done.")]
    [InlineData(7402, "Admin jordan.langley: account settings for ann.example only partly applied: \"User cannot change password\" was turned off, but the other changes weren't saved.", "Admin jordan.langley: account settings for ann.example, only partly done.")]
    [InlineData(7453, "Admin jordan.langley: restoring Ann Example only partly applied: 1 of the OUs it was in were restored, then Staff wasn't (gone).", "Admin jordan.langley: restoring Ann Example, only partly done.")]
    [InlineData(7020, "Admin jordan.langley offboarded or locked down ann.example: 3 of 5 steps done.", "Admin jordan.langley offboarded or locked down ann.example.")]
    public void Recent_changes_read_as_news_without_key_ids_or_details(int eventId, string message, string? expected, string actor = "jordan.langley") =>
        Assert.Equal(expected, OverviewChanges.Headline(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, eventId, AdminActivityFeatures.Of(eventId)?.Key,
            AdminActivityOutcome.Succeeded, null, actor, null, [], message)));

    // Outcome comes from the log level: a warning is a refusal, except for the changes logged as warnings and those only
    // partly applied, which are logged once part of them was done.
    [Theory]
    [InlineData(7004, true)]
    [InlineData(7204, true)]
    [InlineData(7402, true)]
    [InlineData(7453, true)]
    [InlineData(7571, true)]
    [InlineData(7401, true)]
    [InlineData(7002, false)]
    [InlineData(7536, false)]
    [InlineData(7362, false)]
    [InlineData(8407, false)]
    public void A_warning_counts_as_a_change_only_when_something_was_done(int eventId, bool change) =>
        Assert.Equal(change, OverviewReader.IsChange(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, eventId, AdminActivityFeatures.Of(eventId)?.Key,
            AdminActivityOutcome.Refused, null, "jordan.langley", null, [], "x")));

    [Fact]
    public void A_long_change_is_cut_at_a_word()
    {
        var headline = OverviewChanges.Headline(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, 7010, "admin", AdminActivityOutcome.Succeeded, null,
            "jordan.langley", null, [], "Admin jordan.langley " + string.Concat(Enumerable.Repeat("changed something rather long ", 10))))!;

        Assert.True(headline.Length <= OverviewChanges.MaxLength, headline);
        Assert.EndsWith("…", headline, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_a_second_factor_at_sign_in_the_overview_says_so_once_instead_of_counting_people()
    {
        const string Session = "portal-session-overview-2fa-0123";
        await using var portal = await PortalWithBroker.StartAsync(policy: new Dictionary<string, string?>(AdminPolicy) { ["Authenticator:Enabled"] = "false" });
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));
        using var scope = portal.Factory.Services.CreateScope();

        var value = await scope.ServiceProvider.GetRequiredService<OverviewReader>().NoAuthenticatorAsync(principal, false);

        Assert.Equal(OverviewReader.NoSecondFactor.Figure, value.Figure);
        Assert.Contains("doesn't offer a second factor", value.Note, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(150, true)]
    [InlineData(OverviewReader.MaxChangePages * AdminActivityRequest.MaxPageSize + 50, false)]
    public async Task Recent_changes_read_past_what_SHIP_did_by_itself_and_say_so_when_they_stop(int noise, bool found)
    {
        const string Session = "portal-session-overview-noise-01";
        var log = new FakeAuditLog(TimeProvider.System);
        var start = DateTimeOffset.UtcNow.AddMinutes(-30);
        log.Add(8001, AuditLogLevel.Information, "Category: Ship.Broker.Core.Settings.SettingsService\nEventId: 8001\nActor: jordan.langley\n\n" +
            "Settings changed by jordan.langley in Dock: Hosts = [https://home.example.com].", start);
        // An ID token at each sign-in and a portal reading the feed every minute, all newer than the change.
        for (var i = 0; i < noise; i++)
        {
            log.Add(8420, AuditLogLevel.Information, "Category: Ship.Broker.Core.Oidc.OidcIdTokenOperation\nEventId: 8420\nActor: ann.example\n\n" +
                "Signed an ID token for ann.example to the app homeport, with the key 3q2-7wEAAAAaEjRWeJq83vA0Nu8.", start.AddSeconds(1 + (i * 0.1)));
        }

        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));
        using var scope = portal.Factory.Services.CreateScope();

        var value = await scope.ServiceProvider.GetRequiredService<OverviewReader>().RecentAsync(principal, false);

        Assert.Null(value.Error);
        if (found)
        {
            Assert.Contains(value.Lines!, line => line.Text.EndsWith("jordan.langley changed the Docking settings.", StringComparison.Ordinal));
        }
        else
        {
            Assert.Empty(value.Lines!);
            Assert.Equal("No changes in the latest activity. Activity has everything.", value.Note);
        }
    }

    [Theory]
    [InlineData(BrokerErrorCodes.UnknownOperation, false)]
    [InlineData(BrokerErrorCodes.BrokerError, true)]
    public async Task When_the_second_factor_check_fails_only_an_old_broker_counts_people(string errorCode, bool failed)
    {
        const string Session = "portal-session-overview-mine-01";
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, wrapBroker: inner => new Failing(inner, request =>
            request.Operation == AuthenticatorOperations.Mine, errorCode));
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));
        using var scope = portal.Factory.Services.CreateScope();

        var value = await scope.ServiceProvider.GetRequiredService<OverviewReader>().NoAuthenticatorAsync(principal, false);

        Assert.Equal(failed, value.Error is not null);
        // An old broker: the enrollment report decides (apps are off here, so it's the one warning, not a count).
        if (!failed)
        {
            Assert.Equal(OverviewReader.NoSecondFactor.Figure, value.Figure);
        }
    }

    [Fact]
    public async Task Refusals_never_fill_recent_changes()
    {
        const string Session = "portal-session-overview-refused-1";
        var log = new FakeAuditLog(TimeProvider.System);
        var start = DateTimeOffset.UtcNow.AddMinutes(-30);
        log.Add(8001, AuditLogLevel.Information, "Category: Ship.Broker.Core.Settings.SettingsService\nEventId: 8001\nActor: jordan.langley\n\n" +
            "Settings changed by jordan.langley in Dock: Hosts = [https://home.example.com].", start);
        // Seven refused changes after it, each as the log has it (a warning).
        for (var i = 0; i < 7; i++)
        {
            log.Add(8407, AuditLogLevel.Warning, "Category: Ship.Broker.Core.Oidc.OidcKeyRotation\nEventId: 8407\nActor: jordan.langley\n\n" +
                "jordan.langley couldn't change the OpenID Connect signing key (switch): the next key isn't ready yet.", start.AddMinutes(1 + i));
            log.Add(7002, AuditLogLevel.Warning, "Category: Ship.Broker.Core.Admin.AdminActions\nEventId: 7002\nActor: jordan.langley\n\n" +
                "Admin jordan.langley: unlock for ann.example refused: not allowed.", start.AddMinutes(1 + i).AddSeconds(30));
        }

        // A change logged as a warning still counts.
        log.Add(7401, AuditLogLevel.Warning, "Category: Ship.Broker.Core.Admin.AdminActions\nEventId: 7401\nActor: jordan.langley\n\n" +
            "Admin jordan.langley made ann.example easier to attack: password never expires.", start.AddMinutes(10));
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register);
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));
        using var scope = portal.Factory.Services.CreateScope();

        var value = await scope.ServiceProvider.GetRequiredService<OverviewReader>().RecentAsync(principal, false);

        Assert.Null(value.Error);
        Assert.Collection(value.Lines!,
            line => Assert.EndsWith("Admin jordan.langley made ann.example easier to attack.", line.Text, StringComparison.Ordinal),
            line => Assert.EndsWith("jordan.langley changed the Docking settings.", line.Text, StringComparison.Ordinal));
    }

    [Fact]
    public async Task When_a_later_page_of_activity_fails_recent_changes_keep_what_the_first_found()
    {
        const string Session = "portal-session-overview-pages-01";
        var log = new FakeAuditLog(TimeProvider.System);
        var start = DateTimeOffset.UtcNow.AddMinutes(-30);
        // More than a page of them, so there is a second page to read.
        for (var i = 0; i < AdminActivityRequest.MaxPageSize + 10; i++)
        {
            log.Add(8420, AuditLogLevel.Information, "Category: Ship.Broker.Core.Oidc.OidcIdTokenOperation\nEventId: 8420\nActor: ann.example\n\n" +
                "Signed an ID token for ann.example to the app homeport.", start.AddSeconds(i));
        }

        log.Add(8001, AuditLogLevel.Information, "Category: Ship.Broker.Core.Settings.SettingsService\nEventId: 8001\nActor: jordan.langley\n\n" +
            "Settings changed by jordan.langley in Dock: Hosts = [https://home.example.com].", start.AddMinutes(5));
        var activityReads = 0;
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register, wrapBroker: inner => new Failing(inner, request =>
            request.Operation == AdminHistoryOperations.Activity && Interlocked.Increment(ref activityReads) > 1));
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));
        using var scope = portal.Factory.Services.CreateScope();

        var value = await scope.ServiceProvider.GetRequiredService<OverviewReader>().RecentAsync(principal, false);

        Assert.Null(value.Error);
        Assert.Equal(2, activityReads);
        Assert.Equal("The latest changes found. Activity has everything.", value.Note);
        Assert.Contains(value.Lines!, line => line.Text.EndsWith("jordan.langley changed the Docking settings.", StringComparison.Ordinal));
    }

    private sealed class Failing(IBrokerRequestHandler inner, Func<BrokerRequest, bool> fails, string errorCode = BrokerErrorCodes.BrokerError) : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            fails(request) ? Task.FromResult(BrokerResponse.Fail(request.Id, errorCode, "That can't be read right now.")) : inner.HandleAsync(request, cancellationToken);
    }

    [Fact]
    public void Scheduled_work_has_no_actor_and_is_not_listed() =>
        Assert.False(OverviewReader.IsChange(new AdminActivityEvent(1, DateTimeOffset.UnixEpoch, 7643, "hygiene", AdminActivityOutcome.Succeeded, null, null, null, [], "x")));

    [Fact]
    public void Both_modes_list_the_overview_first()
    {
        Assert.Equal(AdminShell.OverviewSection, AdminShell.SectionsFor(ShipMode.CompanyAd)[0].Href);
        Assert.Equal(AdminShell.OverviewSection, AdminShell.SectionsFor(ShipMode.Home)[0].Href);
    }

    [Fact]
    public async Task Admin_opens_the_overview_with_its_tiles()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy);
        using var browser = portal.CreateBrowser();
        (await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password)).Dispose();

        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/admin", UriKind.Relative), TestContext.Current.CancellationToken));

        foreach (var title in new[] { "Locked out", "Passwords expiring", "No authenticator app", "Stale accounts", "Broker and domain controller", "Recent changes" })
        {
            Assert.Contains($">{title}</a>", page, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_remembered_answer_is_the_same_admins_and_failures_are_not_kept()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider();
        var cache = new OverviewCache(time);
        var reads = 0;
        Task<OverviewValue> Read() => Task.FromResult(new OverviewValue($"{++reads}", "n"));

        Assert.Equal("1", (await cache.GetAsync("a", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        Assert.Equal("1", (await cache.GetAsync("a", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        Assert.Equal("2", (await cache.GetAsync("b", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        Assert.Equal("3", (await cache.GetAsync("a", "stale", true, OverviewCache.Lifetime, Read)).Figure);
        time.Advance(OverviewCache.Lifetime);
        Assert.Equal("4", (await cache.GetAsync("a", "stale", false, OverviewCache.Lifetime, Read)).Figure);
        await cache.GetAsync("c", "stale", false, OverviewCache.Lifetime, () => Task.FromResult(OverviewValue.Failed("no")));
        Assert.Equal("5", (await cache.GetAsync("c", "stale", false, OverviewCache.Lifetime, Read)).Figure);
    }

    [Fact]
    public async Task A_reload_within_the_window_asks_the_broker_nothing_so_logs_no_new_reads()
    {
        const string Session = "portal-session-overview-0123456";
        var asked = new List<string>();
        var log = new FakeAuditLog(TimeProvider.System);
        await using var portal = await PortalWithBroker.StartAsync(policy: AdminPolicy, brokerServices: log.Register, wrapBroker: inner => new Recording(inner, asked));
        var ct = TestContext.Current.CancellationToken;
        var jordan = (await portal.Factory.Services.GetRequiredService<BrokerClient>().SignInWithPasswordAsync("jordan.langley", FakeDirectory.Password, Session, ct)).Value!;
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ShipClaims.Ticket, jordan.Ticket), new Claim(ShipClaims.PortalSession, Session), new Claim(ClaimTypes.PrimarySid, FakeDirectory.Jordan.Sid)], "test"));

        async Task<List<OverviewValue>> OpenAsync()
        {
            // A new scope each time, as a reload is a new circuit.
            using var scope = portal.Factory.Services.CreateScope();
            var reader = scope.ServiceProvider.GetRequiredService<OverviewReader>();
            return
            [
                await reader.LockedOutAsync(principal, false), await reader.ExpiringAsync(principal, false), await reader.NoAuthenticatorAsync(principal, false),
                await reader.StaleAsync(principal, false), await reader.RecentAsync(principal, false),
            ];
        }

        var first = await OpenAsync();
        var reads = asked.Count;
        var second = await OpenAsync();

        Assert.All(first, value => Assert.Null(value.Error));
        Assert.Equal(reads, asked.Count);
        Assert.All(second, value => Assert.NotNull(value.AsOf));
        // Names are never remembered for these: figures only.
        Assert.All(second.Take(4), value => Assert.Null(value.Lines));
    }

    private sealed class Recording(IBrokerRequestHandler inner, List<string> asked) : IBrokerRequestHandler
    {
        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
        {
            lock (asked)
            {
                asked.Add(request.Operation);
            }

            return inner.HandleAsync(request, cancellationToken);
        }
    }
}
