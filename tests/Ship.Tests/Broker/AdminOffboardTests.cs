using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminOffboardTests
{
    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy);

    private static readonly Guid Ann = FakeDirectory.Ann.Summary.Id;

    private async Task<BrokerResponse> ApplyAsync(SessionRequest session, Guid target, bool removeGroups) =>
        await Broker.SendAsync(_time, AdminOffboardOperations.Apply, new AdminOffboardRequest(session, target.ToString("D"), removeGroups));

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await Broker.SendAsync(_time, operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private List<string> Values(Guid id, string name) => _directory.Object(id).Values.GetValueOrDefault(name) ?? [];

    [Fact]
    public async Task Offboarding_disables_resets_the_password_and_records_the_groups_it_removes_so_they_can_be_added_back()
    {
        var session = await Broker.SignInAsync(_time);
        var request = new AdminUserRequest(session, Ann.ToString("D"));

        var preview = await OkAsync<AdminOffboardPreview>(AdminOffboardOperations.Preview, request);
        var done = (await ApplyAsync(session, Ann, removeGroups: true)).PayloadAs<AdminOffboardResult>()!;
        var record = Values(Ann, OffboardRecord.Attribute);
        var emptied = Values(FakeDirectory.StaffGroupId, "member").Count;
        var recorded = await OkAsync<AdminOffboardPreview>(AdminOffboardOperations.Preview, request);
        var restored = await OkAsync<AdminOffboardResult>(AdminOffboardOperations.Restore, request);

        Assert.Equal(["Staff"], preview.Groups.Select(group => group.Name));
        Assert.Null(preview.Blocker);
        Assert.All(done.Steps, step => Assert.True(step.Done, step.Message));
        Assert.Contains($"disable {Ann} by jordan.langley", _directory.AdminCalls);
        Assert.Contains($"reset {Ann} by jordan.langley", _directory.AdminCalls);
        Assert.Equal(["SHIP-groups:3110"], record);
        Assert.Equal(["Staff"], recorded.Recorded.Select(group => group.Name));
        Assert.All(restored.Steps, step => Assert.True(step.Done, step.Message));
        Assert.Equal(emptied + 1, Values(FakeDirectory.StaffGroupId, "member").Count);
        Assert.Empty(Values(Ann, OffboardRecord.Attribute));
    }

    [Fact]
    public async Task Lock_down_keeps_the_groups()
    {
        var session = await Broker.SignInAsync(_time);

        var done = (await ApplyAsync(session, Ann, removeGroups: false)).PayloadAs<AdminOffboardResult>()!;

        Assert.True(done.Disabled);
        Assert.Contains(Values(FakeDirectory.StaffGroupId, "member"), member => member.Contains("Ann", StringComparison.Ordinal));
        Assert.Empty(Values(Ann, OffboardRecord.Attribute));
    }

    [Fact]
    public async Task Groups_stay_when_they_cannot_be_recorded_on_the_account()
    {
        _directory.Object(Ann).Values[OffboardRecord.Attribute] = ["User_keep me"];
        var session = await Broker.SignInAsync(_time);

        var done = (await ApplyAsync(session, Ann, removeGroups: true)).PayloadAs<AdminOffboardResult>()!;

        Assert.Contains(done.Steps, step => step is { Step: AdminOffboardSteps.Groups, Done: false });
        Assert.Contains(Values(FakeDirectory.StaffGroupId, "member"), member => member.Contains("Ann", StringComparison.Ordinal));
        Assert.Equal(["User_keep me"], Values(Ann, OffboardRecord.Attribute));
    }

    [Fact]
    public async Task Nothing_changes_for_your_own_account_or_with_an_old_sign_in()
    {
        var session = await Broker.SignInAsync(_time);
        var self = await ApplyAsync(session, FakeDirectory.JordanAsTarget.Summary.Id, removeGroups: true);
        _time.Advance(TimeSpan.FromMinutes(20));
        var stale = await ApplyAsync(session, Ann, removeGroups: true);

        Assert.Equal(AdminErrorCodes.SelfAction, self.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("disable", StringComparison.Ordinal) || call.StartsWith("reset", StringComparison.Ordinal) || call.StartsWith("modify", StringComparison.Ordinal));
    }
}
