using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class RecoverySetupTests
{
    private readonly FakeDirectory _directory = new();
    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = TestBroker.Clock();

    private IBrokerRequestHandler Broker(UsedTokenStorage? storage = null, params (string Key, string Value)[] extra)
    {
        var policy = new Dictionary<string, string?>
        {
            ["Recovery:Enabled"] = "true",
            ["Recovery:RequireSetup"] = "true",
            ["Recovery:SetupSkips"] = "2",
        };
        foreach (var (key, value) in extra)
        {
            policy[key] = value;
        }

        return TestBroker.Create(_directory, _time, policy: policy, services: services =>
        {
            services.AddSingleton<IBrokerMailer>(new FakeMailer());
            if (storage is not null)
            {
                services.AddSingleton(storage);
            }
        });
    }

    private async Task<RecoverySetupStatus> AskAsync(IBrokerRequestHandler broker, SessionRequest session, string operation = RecoveryOperations.SetupStatus) =>
        (await broker.SendAsync(_time, operation, session)).PayloadAs<RecoverySetupStatus>()!;

    [Fact]
    public async Task Someone_with_a_recovery_email_is_asked_again_only_after_a_year()
    {
        using var folder = new TempDirectory();
        var broker = Broker(new UsedTokenStorage(folder.Path));
        var session = await broker.SignInAsync(_time);

        var first = await AskAsync(broker, session);
        _time.Advance(TimeSpan.FromDays(366));
        session = await broker.SignInAsync(_time);
        var later = await AskAsync(broker, session);
        var confirmed = await AskAsync(broker, session, RecoveryOperations.SetupConfirm);

        Assert.True(first is { Applies: true, Complete: true, ConfirmDue: false, Due: false });
        Assert.True(later is { ConfirmDue: true, Due: true, SkipsLeft: 2 });
        Assert.False(confirmed.Due);
    }

    [Fact]
    public async Task One_session_uses_one_skip_and_the_count_survives_a_restart()
    {
        using var folder = new TempDirectory();
        var storage = new UsedTokenStorage(folder.Path);
        var broker = Broker(storage, ("Recovery:EmailCode", "Off"), ("Recovery:SecurityQuestions", "Required"), ("SecurityQuestions:Enabled", "true"));
        var session = await broker.SignInAsync(_time);

        await AskAsync(broker, session, RecoveryOperations.SetupSkip);
        var again = await AskAsync(broker, session, RecoveryOperations.SetupSkip);
        var restarted = Broker(storage, ("Recovery:EmailCode", "Off"), ("Recovery:SecurityQuestions", "Required"), ("SecurityQuestions:Enabled", "true"));
        var after = await AskAsync(restarted, await restarted.SignInAsync(_time));

        Assert.True(again is { Skipped: true, Due: false, SkipsLeft: 1 });
        // The test signs in with the same portal session id, so it still counts as skipped.
        Assert.True(after is { Complete: false, Skipped: true, SkipsLeft: 1 });
    }

    [Theory]
    [InlineData("Recovery:EmailCode", "Off")]
    [InlineData("Profile:EditableAttributes:0", "mobile")]
    public async Task Nobody_is_asked_for_something_they_cannot_set_up(string key, string value)
    {
        _directory.Recovery[FakeDirectory.Jordan.Sid] = (null, 0, [FakeDirectory.DomainUsers]);
        // Questions are required but switched off, or the recovery email isn't theirs to edit.
        var broker = key.StartsWith("Recovery", StringComparison.Ordinal)
            ? Broker(extra: [(key, value), ("Recovery:SecurityQuestions", "Required")])
            : Broker(extra: [(key, value)]);

        var status = await AskAsync(broker, await broker.SignInAsync(_time));

        Assert.False(status.Applies);
        Assert.False(status.Due);
    }
}
