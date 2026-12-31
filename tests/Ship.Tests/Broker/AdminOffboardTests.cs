using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Notifications;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminOffboardTests
{
    private readonly Microsoft.Extensions.Time.Testing.FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    private IReminderStateStore _state = new InMemoryReminderStateStore();

    private OffboardStore Store => new(_state);

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory, _time, policy: _policy, services: services => services.AddSingleton(Store));

    private static readonly Guid Ann = FakeDirectory.Ann.Summary.Id;

    private async Task<BrokerResponse> ApplyAsync(SessionRequest session, Guid target, bool removeGroups, params Guid[] shown) =>
        await Broker.SendAsync(_time, AdminOffboardOperations.Apply,
            new AdminOffboardRequest(session, target.ToString("D"), removeGroups, Groups: shown.Length > 0 ? shown : [FakeDirectory.StaffGroupId]));

    private bool AnnIsStaff() => Values(FakeDirectory.StaffGroupId, "member").Any(member => member.Contains("Ann", StringComparison.Ordinal));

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
        var record = Store.Read(Ann);
        var emptied = Values(FakeDirectory.StaffGroupId, "member").Count;
        var recorded = await OkAsync<AdminOffboardPreview>(AdminOffboardOperations.Preview, request);
        var restored = await OkAsync<AdminOffboardResult>(AdminOffboardOperations.Restore,
            new AdminOffboardRestoreRequest(session, request.Target, [FakeDirectory.StaffGroupId]));

        Assert.Equal(["Staff"], preview.Groups.Select(group => group.Name));
        Assert.Null(preview.Blocker);
        Assert.All(done.Steps, step => Assert.True(step.Done, step.Message));
        Assert.Contains($"disable {Ann} by jordan.langley", _directory.AdminCalls);
        Assert.Contains($"reset {Ann} by jordan.langley", _directory.AdminCalls);
        Assert.Equal([FakeDirectory.StaffGroupId], record);
        Assert.Equal(["Staff"], recorded.Recorded.Select(group => group.Name));
        Assert.All(restored.Steps, step => Assert.True(step.Done, step.Message));
        Assert.Equal(emptied + 1, Values(FakeDirectory.StaffGroupId, "member").Count);
        Assert.Empty(Store.Read(Ann));
    }

    [Fact]
    public async Task Lock_down_keeps_the_groups()
    {
        var session = await Broker.SignInAsync(_time);

        var done = (await ApplyAsync(session, Ann, removeGroups: false)).PayloadAs<AdminOffboardResult>()!;

        Assert.True(done.Disabled);
        Assert.True(AnnIsStaff());
        Assert.Empty(Store.Read(Ann));
    }

    [Fact]
    public async Task Groups_stay_when_they_cannot_be_recorded()
    {
        _state = new BrokenState();
        var session = await Broker.SignInAsync(_time);

        var done = (await ApplyAsync(session, Ann, removeGroups: true)).PayloadAs<AdminOffboardResult>()!;

        Assert.Contains(done.Steps, step => step is { Step: AdminOffboardSteps.Groups, Done: false });
        Assert.True(AnnIsStaff());
    }

    [Fact]
    public async Task A_step_that_fails_is_reported_beside_the_ones_that_ran()
    {
        var session = await Broker.SignInAsync(_time);
        _directory.AdminReadThrows.Add(FakeDirectory.StaffGroupId);

        var response = await ApplyAsync(session, Ann, removeGroups: true);

        var done = response.PayloadAs<AdminOffboardResult>()!;
        Assert.True(done.Disabled);
        Assert.Contains(done.Steps, step => step is { Step: AdminOffboardSteps.Password, Done: true });
        Assert.Contains(done.Steps, step => step is { Step: AdminOffboardSteps.Groups, Done: false });
    }

    [Fact]
    public async Task A_group_added_after_the_preview_is_left_and_said_so()
    {
        var session = await Broker.SignInAsync(_time);

        var done = (await ApplyAsync(session, Ann, removeGroups: true, Guid.NewGuid())).PayloadAs<AdminOffboardResult>()!;

        Assert.Contains(done.Steps, step => step is { Step: AdminOffboardSteps.Groups, Done: false } && step.Message.Contains("Staff", StringComparison.Ordinal));
        Assert.True(AnnIsStaff());
    }

    [Fact]
    public async Task Restore_never_adds_the_admin_group_or_a_group_the_admin_was_not_shown()
    {
        Store.Write(Ann, [FakeDirectory.ShipAdminsGroupId, FakeDirectory.StaffGroupId]);
        var session = await Broker.SignInAsync(_time);
        var before = Values(FakeDirectory.ShipAdminsGroupId, "member").Count;

        var restored = await OkAsync<AdminOffboardResult>(AdminOffboardOperations.Restore,
            new AdminOffboardRestoreRequest(session, Ann.ToString("D"), [FakeDirectory.ShipAdminsGroupId]));

        Assert.All(restored.Steps.Where(step => step.Step == AdminOffboardSteps.Groups), step => Assert.False(step.Done, step.Message));
        Assert.Equal(before, Values(FakeDirectory.ShipAdminsGroupId, "member").Count);
        Assert.Equal(2, Store.Read(Ann).Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Restore_never_adds_a_group_nested_in_the_admin_or_a_help_desk_group(bool helpdesk)
    {
        var parent = helpdesk ? FakeDirectory.DomainAdminsGroupId : FakeDirectory.ShipAdminsGroupId;
        if (helpdesk)
        {
            _policy["Helpdesk:Groups:0"] = "Domain Admins";
        }

        Store.Write(Ann, [FakeDirectory.StaffGroupId]);
        _directory.Object(parent).Values["member"].Add(_directory.Object(FakeDirectory.StaffGroupId).DistinguishedName);
        _directory.Object(FakeDirectory.StaffGroupId).Values["member"].RemoveAll(member => member.Contains("Ann", StringComparison.Ordinal));
        var session = await Broker.SignInAsync(_time);

        var restored = await OkAsync<AdminOffboardResult>(AdminOffboardOperations.Restore,
            new AdminOffboardRestoreRequest(session, Ann.ToString("D"), [FakeDirectory.StaffGroupId]));

        Assert.Contains(restored.Steps, step => step is { Step: AdminOffboardSteps.Groups, Done: false } && step.Message.Contains("by hand", StringComparison.Ordinal));
        Assert.False(AnnIsStaff());
        Assert.Equal([FakeDirectory.StaffGroupId], Store.Read(Ann));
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

    private sealed class BrokenState : IReminderStateStore
    {
        public string? Read() => throw new IOException("The disk is gone.");

        public void Write(string text) => throw new IOException("The disk is gone.");
    }
}
