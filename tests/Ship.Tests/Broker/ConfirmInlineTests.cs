using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>A confirm on the page is recorded by the broker, for that session, and starts its window.</summary>
public class ConfirmInlineTests
{
    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = TestBroker.Clock();
    private readonly InMemoryPolicyFile _file = new("""{ "Admin": { "Group": "SHIP Admins" } }""");
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(new FakeDirectory(), _time, policyFile: _file);

    private async Task<DateTimeOffset?> UntilAsync(SessionRequest session) =>
        (await Broker.SendAsync(_time, AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!.RecentSignInUntil;

    private Task<BrokerResponse> ConfirmAsync(SessionRequest session, string password) =>
        Broker.SendAsync(_time, AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: password, Record: true));

    [Fact]
    public async Task A_password_only_sign_in_does_not_start_the_window_and_a_confirm_does()
    {
        var session = await Broker.SignInAsync(_time);
        var signedIn = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromMinutes(6));

        Assert.True(await UntilAsync(session) <= _time.GetUtcNow());
        var wrong = await ConfirmAsync(session, "not-the-password");
        Assert.False(wrong.Success);
        Assert.True(await UntilAsync(session) <= _time.GetUtcNow());

        var right = await ConfirmAsync(session, FakeDirectory.Password);

        Assert.True(right.Success, right.ErrorMessage);
        // Eight hours from the confirm, and never past the session.
        var until = await UntilAsync(session);
        Assert.True(until > signedIn + TimeSpan.FromHours(7), $"{until}");
    }

    [Fact]
    public async Task A_confirm_counts_for_its_own_session_only()
    {
        var first = await Broker.SignInAsync(_time);
        var other = first with { PortalSessionId = first.PortalSessionId + "x" };
        _time.Advance(TimeSpan.FromMinutes(6));

        await ConfirmAsync(first, FakeDirectory.Password);

        // The ticket is bound to its own portal session, so another one gets nothing at all.
        Assert.False((await Broker.SendAsync(_time, AdminOperations.Capabilities, other)).Success);
        _time.Advance(TimeSpan.FromSeconds(1));
        var fresh = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(6));
        Assert.True(await UntilAsync(fresh) <= _time.GetUtcNow());
    }

    [Fact]
    public async Task A_framed_step_up_records_no_confirm()
    {
        var session = await Broker.SignInAsync(_time);
        _time.Advance(TimeSpan.FromMinutes(6));

        var framed = await Broker.SendAsync(_time, AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: FakeDirectory.Password));

        Assert.True(framed.Success, framed.ErrorMessage);
        Assert.True(await UntilAsync(session) <= _time.GetUtcNow());
    }

    [Fact]
    public void Every_time_uses_a_confirm_up_after_a_short_grace()
    {
        var (confirmations, ticket) = EveryTimeSession();
        confirmations.Record(ticket.Sid, "portal");
        var confirmed = ticket with { ConfirmedAt = _time.GetUtcNow() };

        Assert.True(Allowed(confirmed));
        _time.Advance(TimeSpan.FromSeconds(59));
        Assert.True(Allowed(confirmed));
        _time.Advance(TimeSpan.FromSeconds(2));
        Assert.False(Allowed(confirmed));

        // The next confirm is good for the next action.
        confirmations.Record(ticket.Sid, "portal");
        Assert.True(Allowed(ticket with { ConfirmedAt = _time.GetUtcNow() }));
    }

    [Fact]
    public void Every_time_an_unused_proof_only_waits_five_minutes()
    {
        var (_, ticket) = EveryTimeSession();
        _time.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));

        Assert.False(Allowed(ticket));
    }

    [Fact]
    public async Task A_bulk_action_asks_once_however_long_it_runs()
    {
        var (_, ticket) = EveryTimeSession();
        var plan = Guid.NewGuid();

        async Task<bool> PartAsync(Guid id)
        {
            await Task.Yield();
            ConfirmFlow.Join($"plan:{id:N}");
            return Allowed(ticket);
        }

        Assert.True(await PartAsync(plan));
        _time.Advance(TimeSpan.FromMinutes(10));
        Assert.True(await PartAsync(plan));
        Assert.False(await PartAsync(Guid.NewGuid()));
        Assert.False(Allowed(ticket));
    }

    [Fact]
    public void Only_listed_operations_read_and_none_of_them_shows_a_secret()
    {
        IReadOnlyCollection<string> registered = [];
        _ = TestBroker.Create(new FakeDirectory(), _time, policyFile: _file,
            built: services => registered = services.GetServices<Ship.Broker.Core.Operations.IBrokerOperation>().Select(item => item.Name).ToList());

        Assert.All(ConfirmFlow.ReadOnlyOperations, name => Assert.Contains(name, registered));
        Assert.DoesNotContain(ConfirmFlow.ReadOnlyOperations, name =>
            name.StartsWith("admin.laps.", StringComparison.Ordinal) || name.StartsWith("admin.bitlocker.", StringComparison.Ordinal) ||
            name.Contains("reveal", StringComparison.Ordinal) || name.Contains("secret", StringComparison.Ordinal));
        Assert.All(ConfirmFlow.SingleRequestOperations, name => Assert.Contains(name, registered));

        // Every operation named like a read is on the list or left off on purpose, so a new one is a choice, not a guess.
        string[] notReads = [AdminSecretOperations.Laps, AdminSecretOperations.BitLockerKeys];
        var namedLikeReads = registered.Where(name => name.EndsWith("preview", StringComparison.OrdinalIgnoreCase) ||
            name[(name.LastIndexOf('.') + 1)..] is "mine" or "status" or "get" or "list" or "capabilities" or "options" or "search" or "catalog");
        Assert.Equal(namedLikeReads.Except(notReads).Order(StringComparer.Ordinal), ConfirmFlow.ReadOnlyOperations.Order(StringComparer.Ordinal));

        // A name that only looks like a read isn't one any more.
        ConfirmFlow.Begin("admin.something.get");
        Assert.False(ConfirmFlow.Reading);
        ConfirmFlow.Begin(AdminOperations.SearchUsers);
        Assert.True(ConfirmFlow.Reading);
        ConfirmFlow.Begin(AdminSecretOperations.RevealLaps);
        Assert.True(ConfirmFlow.Alone);
        Assert.False(ConfirmFlow.Reading);
    }

    [Fact]
    public void The_store_forgets_sessions_nobody_used_for_a_session_lifetime()
    {
        var confirmations = new ConfirmationStore(_time);
        for (var i = 0; i < 50; i++)
        {
            confirmations.UseFor($"S-1-5-21-{i}", "portal");
        }

        confirmations.Record("S-1-5-21-0", "portal");
        Assert.Equal(50, confirmations.Count);
        _time.Advance(SessionTicketService.Lifetime + ConfirmationStore.PruneEvery);
        confirmations.UseFor("S-1-5-21-new", "portal");

        Assert.Equal(1, confirmations.Count);
    }

    [Fact]
    public void A_full_store_asks_a_new_session_and_keeps_its_confirm()
    {
        var confirmations = new ConfirmationStore(_time);
        for (var i = 0; i < ConfirmationStore.MaxSessions; i++)
        {
            confirmations.UseFor($"S-1-5-21-{i}", "portal");
        }

        var now = _time.GetUtcNow();
        var ticket = new SessionTicket("S-1-5-21-late", "admin", "password", now, now.AddHours(10), now, ["pwd"]) { Use = confirmations.UseFor("S-1-5-21-late", "portal") };

        // Just signed in would count, but a use can't be remembered, so it asks.
        Assert.False(Allowed(ticket));
        Assert.Equal(ConfirmationStore.MaxSessions, confirmations.Count);

        confirmations.Record("S-1-5-21-late", "portal");
        var confirmed = ticket with { ConfirmedAt = _time.GetUtcNow(), Use = confirmations.UseFor("S-1-5-21-late", "portal") };
        Assert.True(Allowed(confirmed));
    }

    private bool Allowed(SessionTicket ticket) => ticket.IsRecentSignIn(ConfirmGroup.ProtectedAccounts, TimeSpan.FromMinutes(15), _time.GetUtcNow());

    // No Admin settings at all: every group asks every time.
    private (ConfirmationStore Confirmations, SessionTicket Ticket) EveryTimeSession()
    {
        var confirmations = new ConfirmationStore(_time);
        var now = _time.GetUtcNow();
        var ticket = new SessionTicket("S-1-5-21-1", "admin", "password", now, now.AddHours(10), now, ["pwd"])
        {
            Use = confirmations.UseFor("S-1-5-21-1", "portal"),
        };
        return (confirmations, ticket);
    }

    [Fact]
    public void A_step_up_is_used_once_and_an_older_proof_never_counts_as_new_again()
    {
        var use = new ConfirmationStore(_time).UseFor("S-1-5-21-7", "portal");
        var a = _time.GetUtcNow();
        var b = a + TimeSpan.FromMinutes(1);

        Assert.True(use.TakeStepUp(a));
        Assert.True(use.TakeStepUp(b));
        // Ticket A again (an older cookie, say): not new, and not usable.
        Assert.True(use.SteppedUp(a));
        Assert.False(use.TakeStepUp(a));
        Assert.False(use.TakeStepUp(b));
    }
}
