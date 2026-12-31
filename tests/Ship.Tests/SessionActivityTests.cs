using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Auth;

namespace Ship.Tests.Hosting;

public class SessionActivityTests
{
    private const string JordanSid = "S-1-5-21-1-2-3-1001";
    private const string AnnSid = "S-1-5-21-1-2-3-2001";

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));

    private SessionDetails Jordan(string device = "Chrome on Windows") =>
        new(JordanSid, "jordan.langley", device, "192.0.2.10", SignInMethods.Password, _time.GetUtcNow().AddHours(8));

    private SessionDetails Ann() => new(AnnSid, "ann.example", "Safari on iPhone", "192.0.2.20", SignInMethods.Microsoft, _time.GetUtcNow().AddHours(8));

    private static ClaimsPrincipal SignedIn(string sid, string portalSession) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.Name, "someone"), new Claim(ClaimTypes.PrimarySid, sid), new Claim(ShipClaims.PortalSession, portalSession),
            new Claim(ShipClaims.TicketExpires, DateTimeOffset.UtcNow.AddYears(5).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture))], "test"));

    [Fact]
    public void Sessions_stay_active_while_used_and_end_when_idle_or_ended()
    {
        var activity = new SessionActivity(_time);
        activity.Start("a");
        activity.Start("b");

        _time.Advance(TimeSpan.FromMinutes(25));
        activity.Touch("a");
        _time.Advance(TimeSpan.FromMinutes(10));

        Assert.True(activity.IsActive("a"));
        Assert.False(activity.IsActive("b"));

        activity.End("a");
        activity.Touch("a");
        Assert.False(activity.IsActive("a"));
        Assert.False(activity.IsActive(null));
    }

    [Fact]
    public void Sessions_the_portal_has_never_seen_are_not_active_even_after_a_touch()
    {
        // After a portal restart nothing is known, so old cookies stop working instead of coming back to life.
        var activity = new SessionActivity(_time);

        activity.Touch("from-before-restart");

        Assert.False(activity.IsActive("from-before-restart"));
    }

    [Fact]
    public void Sessions_are_listed_per_account_and_survive_a_restart_with_only_hashes_on_disk()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, SessionStore.FileName);
        SessionActivity Open() => new(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);
        var activity = Open();
        activity.Start("portal-session-laptop-0001", Jordan());
        _time.Advance(TimeSpan.FromMinutes(1));
        activity.Start("portal-session-phone-00002", Jordan("Firefox on Android"));
        activity.Start("portal-session-ann-0000003", Ann());

        var listed = activity.ListFor(JordanSid);
        var restarted = Open();
        activity.End("portal-session-phone-00002");
        var afterEnd = Open();

        Assert.Equal(["Firefox on Android", "Chrome on Windows"], listed.Select(session => session.Device));
        Assert.Equal([SessionActivity.IdOf("portal-session-phone-00002"), SessionActivity.IdOf("portal-session-laptop-0001")], listed.Select(session => session.Id));
        Assert.True(restarted.IsActive("portal-session-laptop-0001"));
        Assert.Equal(2, restarted.ListFor(JordanSid).Count);
        Assert.False(afterEnd.IsActive("portal-session-phone-00002"));
        Assert.True(afterEnd.IsActive("portal-session-ann-0000003"));
        Assert.DoesNotContain("portal-session", File.ReadAllText(path), StringComparison.Ordinal);
    }

    [Fact]
    public void A_session_list_that_cant_be_read_signs_everyone_out_rather_than_guess()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, SessionStore.FileName);
        new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance).Start("portal-session-laptop-0001", Jordan());
        File.WriteAllText(path, """{ "Version": 2, "Sessions": [] """);

        var restarted = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);

        Assert.False(restarted.IsActive("portal-session-laptop-0001"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void After_an_account_wide_end_only_a_clicked_sign_in_allows_silent_ones_again_across_restarts(bool bySid)
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, SessionStore.FileName);
        SessionActivity Open() => new(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);
        SessionDetails Silent() => Jordan() with { ProvedAt = _time.GetUtcNow(), Silent = true };
        // No session to end: it was pruned, expired or closed long ago.
        Open().EndAll(bySid ? JordanSid : null, "jordan.langley", null);
        _time.Advance(TimeSpan.FromDays(30));
        var restarted = Open();

        Assert.False(restarted.Start("silent-after-end", Silent()));
        Assert.True(restarted.Start("ann", Ann() with { Silent = true }));
        Assert.False(Open().Start("silent-again", Silent()));

        Assert.True(restarted.Start("clicked", Jordan() with { ProvedAt = _time.GetUtcNow() }));
        Assert.True(Open().Start("silent-after-click", Silent()));
    }

    [Fact]
    public void Sessions_ended_while_the_list_can_be_neither_saved_nor_removed_dont_come_back_after_a_restart()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, SessionStore.FileName);
        var store = new StuckStore(path);
        var activity = new SessionActivity(_time, store, NullLogger<SessionActivity>.Instance);
        activity.Start("laptop", Jordan());
        activity.Start("ann", Ann());
        var started = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromMinutes(1));

        store.Stuck = true;
        new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance).SecureAccount(JordanSid, "jordan.langley");
        var restarted = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);

        Assert.False(restarted.IsActive("laptop"));
        // Which accounts' sessions ended isn't known from the old file, so it starts empty and nothing under way finishes.
        Assert.False(restarted.IsActive("ann"));
        Assert.False(restarted.Start("ann-under-way", Ann() with { ProvedAt = started }));

        // Once a save works again the list is trusted again.
        store.Stuck = false;
        activity.Start("phone", Jordan());
        var later = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);
        Assert.True(later.IsActive("phone"));
        Assert.True(later.IsActive("ann"));
        Assert.False(later.IsActive("laptop"));
        Assert.False(later.Start("jordan-under-way", Jordan() with { ProvedAt = started }));
    }

    [Fact]
    public void After_a_list_that_cant_be_used_no_sign_in_under_way_then_finishes_even_after_the_next_save_and_restart()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, SessionStore.FileName);
        File.WriteAllText(path, "{");
        var started = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromMinutes(1));
        var damaged = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);
        _time.Advance(TimeSpan.FromMinutes(1));

        Assert.True(damaged.Start("ann", Ann() with { ProvedAt = _time.GetUtcNow() }));
        var restarted = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);

        Assert.True(restarted.IsActive("ann"));
        Assert.False(restarted.Start("jordan-under-way", Jordan() with { ProvedAt = started }));
    }

    [Fact]
    public void An_admin_signing_out_all_sessions_of_their_own_account_ends_the_one_they_use_too()
    {
        var activity = new SessionActivity(_time);
        var revocations = new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance);
        activity.Start("admin-laptop", Jordan());
        activity.Start("admin-phone", Jordan("Firefox on Android"));

        // A password reset of their own keeps it (they're still the one who knows it) ...
        Assert.Equal(1, revocations.PasswordResetByAdmin(SignedIn(JordanSid, "admin-laptop"), JordanSid, "jordan.langley"));
        Assert.True(activity.IsActive("admin-laptop"));
        // ... "Sign out all sessions" means all of them.
        Assert.Equal(1, revocations.SignOutByAdmin(SignedIn(JordanSid, "admin-laptop"), JordanSid, "jordan.langley"));
        Assert.False(activity.IsActive("admin-laptop"));
    }

    [Fact]
    public void Users_sign_out_their_own_other_sessions_only_and_everywhere_else_keeps_this_one()
    {
        var activity = new SessionActivity(_time);
        var revocations = new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance);
        activity.Start("laptop", Jordan());
        activity.Start("phone", Jordan("Firefox on Android"));
        activity.Start("tablet", Jordan("Safari on iPad"));
        activity.Start("ann", Ann());
        var jordan = SignedIn(JordanSid, "laptop");

        Assert.False(revocations.SignOutOne(jordan, SessionActivity.IdOf("ann")));
        Assert.False(revocations.SignOutOne(jordan, SessionActivity.IdOf("laptop")));
        Assert.True(revocations.SignOutOne(jordan, SessionActivity.IdOf("phone")));
        Assert.False(activity.IsActive("phone"));
        Assert.Equal(1, revocations.SignOutOthers(jordan));

        Assert.True(activity.IsActive("laptop"));
        Assert.False(activity.IsActive("tablet"));
        Assert.True(activity.IsActive("ann"));
    }

    [Fact]
    public void A_password_change_ends_every_other_session_of_the_account_and_keeps_the_one_it_was_made_from()
    {
        var activity = new SessionActivity(_time);
        var revocations = new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance);
        activity.Start("laptop", Jordan());
        activity.Start("phone", Jordan());
        activity.Start("ann", Ann());

        Assert.Equal(1, revocations.PasswordChanged(JordanSid, "jordan.langley", SignedIn(JordanSid, "laptop")));
        Assert.True(activity.IsActive("laptop"));
        Assert.False(activity.IsActive("phone"));

        // Changed from the sign-in page (not signed in), or by someone signed in as another account: nothing is kept.
        Assert.Equal(1, revocations.PasswordChanged(JordanSid, "jordan.langley", SignedIn(AnnSid, "ann")));
        Assert.False(activity.IsActive("laptop"));
        Assert.True(activity.IsActive("ann"));

        // An older broker that sends no SID after a recovery reset: matched by username.
        Assert.Equal(1, revocations.PasswordRecovered(null, "ANN.EXAMPLE"));
        Assert.False(activity.IsActive("ann"));

        // An older broker's helpdesk answers name the account by username only, and its reset ends the helper's own session too.
        activity.Start("ann-again", Ann());
        activity.Start("jordan-again", Jordan());
        Assert.Equal(1, revocations.PasswordResetByAdmin(SignedIn(AnnSid, "ann-again"), null, "ann.example"));
        Assert.Equal(1, revocations.PasswordSetWithLink(null, "jordan.langley"));
        Assert.Empty(activity.ListFor(AnnSid));
        Assert.Empty(activity.ListFor(JordanSid));

        // With the SID, sessions from before a rename end too.
        activity.Start("ann-renamed", Ann() with { Account = "ann.old" });
        activity.Start("jordan-renamed", Jordan() with { Account = "jordan.old" });
        Assert.Equal(1, revocations.PasswordResetByAdmin(SignedIn(JordanSid, "jordan-again"), AnnSid, "ann.example"));
        Assert.Equal(1, revocations.PasswordSetWithLink(JordanSid, "jordan.langley"));
        Assert.Empty(activity.ListFor(AnnSid));
        Assert.Empty(activity.ListFor(JordanSid));
    }

    [Fact]
    public void A_sign_in_under_way_when_the_accounts_sessions_end_cant_finish_afterwards_even_after_a_restart()
    {
        using var folder = new TempDirectory();
        var path = Path.Combine(folder.Path, SessionStore.FileName);
        var activity = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);
        var started = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromMinutes(1));
        new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance).SecureAccount(JordanSid, "jordan.langley");
        _time.Advance(TimeSpan.FromMinutes(1));
        var restarted = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);

        Assert.False(activity.Start("under-way", Jordan() with { ProvedAt = started }));
        Assert.False(restarted.Start("under-way", Jordan() with { ProvedAt = started }));
        Assert.False(restarted.IsActive("under-way"));
        Assert.True(restarted.Start("signed-in-since", Jordan() with { ProvedAt = _time.GetUtcNow() }));
        Assert.True(restarted.Start("ann", Ann() with { ProvedAt = started }));

        // A list that can't be read can't say whose sessions ended, so nothing under way before then finishes.
        File.WriteAllText(path, "{");
        var damaged = new SessionActivity(_time, new SessionStore(path), NullLogger<SessionActivity>.Instance);
        Assert.False(damaged.Start("ann-again", Ann() with { ProvedAt = started }));
    }

    [Fact]
    public void An_account_keeps_at_most_its_limit_of_sessions_and_the_least_recently_used_goes()
    {
        var activity = new SessionActivity(_time);
        for (var i = 0; i < SessionActivity.MaxPerAccount; i++)
        {
            activity.Start($"session-{i:D4}", Jordan());
            _time.Advance(TimeSpan.FromSeconds(1));
        }

        activity.Touch("session-0000");
        activity.Start("session-new", Jordan());

        Assert.Equal(SessionActivity.MaxPerAccount, activity.ListFor(JordanSid).Count);
        Assert.True(activity.IsActive("session-0000"));
        Assert.False(activity.IsActive("session-0001"));
        Assert.True(activity.IsActive("session-new"));
    }

    [Fact]
    public async Task Open_circuits_of_an_ended_session_sign_out_at_once_and_others_stay()
    {
        var activity = new SessionActivity(_time);
        activity.Start("laptop", Jordan());
        activity.Start("phone", Jordan());
        activity.Start("ann", Ann());
        using var laptop = Circuit(activity, SignedIn(JordanSid, "laptop"));
        using var phone = Circuit(activity, SignedIn(JordanSid, "phone"));
        using var ann = Circuit(activity, SignedIn(AnnSid, "ann"));
        var changes = 0;
        phone.AuthenticationStateChanged += _ => changes++;

        new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance).SignOutOthers(SignedIn(JordanSid, "laptop"));

        Assert.True((await laptop.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.False((await phone.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.True((await ann.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.Equal(1, changes);
    }

    [Fact]
    public async Task Signing_out_leaves_the_page_it_was_done_on_to_the_form_post_and_sends_its_other_tabs_to_sign_in()
    {
        var activity = new SessionActivity(_time);
        activity.Start("laptop", Jordan());
        activity.Start("phone", Jordan());
        activity.Start("tablet", Jordan());
        var (here, hereNavigation) = Page();
        var (otherTab, otherTabNavigation) = Page();
        var (phonePage, _) = Page();
        using var hereCircuit = Circuit(activity, SignedIn(JordanSid, "laptop"), here);
        using var otherTabCircuit = Circuit(activity, SignedIn(JordanSid, "laptop"), otherTab);
        using var phoneCircuit = Circuit(activity, SignedIn(JordanSid, "phone"), phonePage);

        // A sign-out naming a page of another session leaves that page alone.
        activity.End("tablet", phonePage.PageId);
        activity.End("laptop", here.PageId);
        here.Go("/signin?error=invalid_session&returnUrl=%2Fme");
        otherTab.Go("/signin?error=invalid_session&returnUrl=%2Fme");

        Assert.False((await hereCircuit.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.False((await otherTabCircuit.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.True((await phoneCircuit.GetAuthenticationStateAsync()).User.Identity?.IsAuthenticated);
        Assert.Equal((true, false, false), (here.SignedOutHere, otherTab.SignedOutHere, phonePage.SignedOutHere));
        Assert.Empty(hereNavigation.Visited);
        Assert.Equal(["https://ship.example.com/signin?error=invalid_session&returnUrl=%2Fme"], otherTabNavigation.Visited);
    }

    [Fact]
    public async Task A_page_whose_browser_is_away_goes_to_sign_in_once_it_is_back()
    {
        var (page, navigation) = Page();
        var handler = new SignInRedirectCircuitHandler(page);

        await handler.OnConnectionDownAsync(null!, TestContext.Current.CancellationToken);
        page.Go("/signin?returnUrl=%2Fme");
        page.Go("/signin?error=invalid_session&returnUrl=%2Fme");
        Assert.Empty(navigation.Visited);

        await handler.OnConnectionUpAsync(null!, TestContext.Current.CancellationToken);
        await handler.OnConnectionDownAsync(null!, TestContext.Current.CancellationToken);
        await handler.OnConnectionUpAsync(null!, TestContext.Current.CancellationToken);

        Assert.Equal(["https://ship.example.com/signin?error=invalid_session&returnUrl=%2Fme"], navigation.Visited);
    }

    [Fact]
    public async Task An_open_circuit_ignores_input_once_its_session_has_ended_even_from_a_client_that_stays()
    {
        var activity = new SessionActivity(_time);
        activity.Start("phone", Jordan());
        activity.Start("visitor-page", Ann());
        using var phone = Circuit(activity, SignedIn(JordanSid, "phone"));
        using var handler = new SessionActivityCircuitHandler(phone, activity, _time);
        await handler.OnCircuitOpenedAsync(null!, TestContext.Current.CancellationToken);
        using var anonymous = new ShipAuthenticationStateProvider(NullLoggerFactory.Instance, activity, _time);
        anonymous.SetAuthenticationState(Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity()))));
        using var anonymousHandler = new SessionActivityCircuitHandler(anonymous, activity, _time);
        await anonymousHandler.OnCircuitOpenedAsync(null!, TestContext.Current.CancellationToken);
        var handled = 0;
        var input = handler.CreateInboundActivityHandler(_ => { handled++; return Task.CompletedTask; });
        var anonymousInput = anonymousHandler.CreateInboundActivityHandler(_ => { handled += 10; return Task.CompletedTask; });

        await input(null!);
        new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance).SecureAccount(JordanSid, "jordan.langley");
        // Say a password reset dialog was open with the old principal: its click never reaches the page.
        await input(null!);
        await anonymousInput(null!);

        Assert.Equal(11, handled);
    }

    [Fact]
    public async Task A_circuit_opened_before_signing_in_is_checked_for_the_first_user_it_sees()
    {
        var activity = new SessionActivity(_time);
        activity.Start("phone", Jordan());
        using var provider = new ShipAuthenticationStateProvider(NullLoggerFactory.Instance, activity, _time);
        provider.SetAuthenticationState(Task.FromResult(new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity()))));
        using var handler = new SessionActivityCircuitHandler(provider, activity, _time);
        await handler.OnCircuitOpenedAsync(null!, TestContext.Current.CancellationToken);
        var handled = 0;
        var input = handler.CreateInboundActivityHandler(_ => { handled++; return Task.CompletedTask; });

        await input(null!);
        provider.SetAuthenticationState(Task.FromResult(new AuthenticationState(SignedIn(JordanSid, "phone"))));
        await input(null!);
        new SessionRevocations(activity, NullLogger<SessionRevocations>.Instance).SecureAccount(JordanSid, "jordan.langley");
        await input(null!);

        Assert.Equal(2, handled);
    }

    [Fact]
    public async Task An_idle_circuit_is_signed_out_and_one_in_use_stays_signed_in()
    {
        var activity = new SessionActivity(_time);
        activity.Start("busy", Jordan());
        activity.Start("idle", Jordan("Firefox on Android"));
        var busy = SignedIn(JordanSid, "busy");
        var idle = SignedIn(JordanSid, "idle");
        using var busyCircuit = Circuit(activity, busy);
        using var idleCircuit = Circuit(activity, idle);
        using var busyHandler = new SessionActivityCircuitHandler(busyCircuit, activity, _time);
        using var idleHandler = new SessionActivityCircuitHandler(idleCircuit, activity, _time);
        await busyHandler.OnCircuitOpenedAsync(null!, TestContext.Current.CancellationToken);
        await idleHandler.OnCircuitOpenedAsync(null!, TestContext.Current.CancellationToken);
        var (busyHandled, idleHandled) = (0, 0);
        var busyInput = busyHandler.CreateInboundActivityHandler(_ => { busyHandled++; return Task.CompletedTask; });
        var idleInput = idleHandler.CreateInboundActivityHandler(_ => { idleHandled++; return Task.CompletedTask; });

        // An hour of clicks inside the busy circuit, which sends no HTTP requests, and nothing in the other.
        for (var i = 0; i < 6; i++)
        {
            _time.Advance(TimeSpan.FromMinutes(10));
            await busyInput(null!);
        }

        await idleInput(null!);

        // What the circuit's revalidation decides, and whether input still reaches the page.
        Assert.True(ShipSession.IsActive(busy, activity, _time));
        Assert.False(ShipSession.IsActive(idle, activity, _time));
        Assert.Equal((6, 0), (busyHandled, idleHandled));
    }

    [Theory]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Edge on Windows")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari on iPhone")]
    [InlineData("Mozilla/5.0 (Android 15; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0", "Firefox on Android")]
    [InlineData("<script>alert(1)</script>", "Unknown browser")]
    [InlineData(null, "Unknown browser")]
    public void Browsers_are_described_with_fixed_names_only(string? userAgent, string expected) =>
        Assert.Equal(expected, UserAgentText.Describe(userAgent));

    /// <summary>A session list whose file, while <see cref="Stuck"/>, can be neither replaced nor removed (held open, say).</summary>
    private sealed class StuckStore(string path) : SessionStore(path)
    {
        public bool Stuck { get; set; }

        public override void Save(
            IReadOnlyCollection<SessionRecord> sessions, IReadOnlyDictionary<string, DateTimeOffset> ended, DateTimeOffset? everythingEnded,
            IReadOnlyDictionary<string, DateTimeOffset> needClick)
        {
            if (Stuck)
            {
                throw new IOException("The file is in use.");
            }

            base.Save(sessions, ended, everythingEnded, needClick);
        }

        public override void Delete()
        {
            if (Stuck)
            {
                throw new IOException("The file is in use.");
            }

            base.Delete();
        }
    }

    private ShipAuthenticationStateProvider Circuit(SessionActivity activity, ClaimsPrincipal user, SignInRedirect? redirect = null)
    {
        var provider = new ShipAuthenticationStateProvider(NullLoggerFactory.Instance, activity, _time, redirect);
        provider.SetAuthenticationState(Task.FromResult(new AuthenticationState(user)));
        return provider;
    }

    private static (SignInRedirect Redirect, RecordingNavigation Navigation) Page()
    {
        var navigation = new RecordingNavigation();
        return (new SignInRedirect(navigation), navigation);
    }

    private sealed class RecordingNavigation : NavigationManager
    {
        public RecordingNavigation() => Initialize("https://ship.example.com/", "https://ship.example.com/me");

        public List<string> Visited { get; } = [];

        protected override void NavigateToCore(string uri, NavigationOptions options) => Visited.Add(ToAbsoluteUri(uri).ToString());
    }
}
