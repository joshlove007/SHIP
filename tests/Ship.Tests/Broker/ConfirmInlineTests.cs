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
        Broker.SendAsync(_time, AuthenticatorOperations.StepUp, new AuthenticatorStepUpRequest(session, Password: password));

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
}
