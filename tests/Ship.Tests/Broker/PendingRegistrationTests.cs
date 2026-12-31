using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Registration;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class PendingRegistrationTests
{
    private const string Email = "pat@personal.example";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly AdminUserDetails _pat;
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Registration:Enabled"] = "true",
        ["Registration:CreateIn"] = "OU=Staff,DC=example,DC=test",
        ["Registration:UpnSuffix"] = "example.test",
        ["Registration:RequireApproval"] = "true",
        ["Registration:NotifyAddresses:0"] = "it@example.test",
    };

    private IBrokerRequestHandler? _broker;

    public PendingRegistrationTests() => _pat = _directory.AddPendingUser("Pat Pending", "pat.pending", Email);

    private IBrokerRequestHandler Broker => _broker ??=
        TestBroker.Create(_directory, _time, policy: _policy, services: services => services.AddSingleton<IBrokerMailer>(_mailer));

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);

    private async Task<IReadOnlyList<AdminPendingRegistration>> ListAsync(SessionRequest session)
    {
        var response = await SendAsync(AdminRegistrationOperations.List, new AdminPendingRegistrationsRequest(session));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<AdminPendingRegistrationList>()!.Accounts;
    }

    private Task<BrokerResponse> DecideAsync(SessionRequest session, Guid account, bool approve) =>
        SendAsync(AdminRegistrationOperations.Decide, new AdminRegistrationDecisionRequest(session, account, approve));

    [Fact]
    public async Task The_list_holds_only_disabled_accounts_still_marked_as_pending()
    {
        var session = await SignInAsync();

        var waiting = Assert.Single(await ListAsync(session));

        Assert.Equal(("pat.pending", Email), (waiting.SamAccountName, waiting.RecoveryEmail));
    }

    [Fact]
    public async Task Approving_turns_the_account_on_removes_the_mark_and_emails_the_person()
    {
        var session = await SignInAsync();

        var response = await DecideAsync(session, _pat.Summary.Id, approve: true);

        Assert.True(response.Success, response.ErrorMessage);
        Assert.True(_directory.AdminUser(_pat.Summary.Id).Summary.Enabled);
        Assert.Contains(_directory.AdminCalls, call => call.StartsWith($"modify {_pat.Summary.Id} description", StringComparison.Ordinal));
        var mail = await _mailer.NextAsync();
        Assert.Equal((Email, "Your account is ready"), (mail.To, mail.Subject));
    }

    [Fact]
    public async Task Declining_deletes_nothing_tags_the_account_and_emails_the_person()
    {
        var session = await SignInAsync();

        var response = await DecideAsync(session, _pat.Summary.Id, approve: false);

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Empty(_directory.LifecycleCalls);
        Assert.False(_directory.AdminUser(_pat.Summary.Id).Summary.Enabled);
        Assert.Equal($"modify {_pat.Summary.Id} description by jordan.langley", Assert.Single(_directory.AdminCalls, call => call.StartsWith("modify", StringComparison.Ordinal)));
        var tag = Encoding.UTF8.GetString(Assert.Single(Assert.Single(_directory.LastModifications!).Add));
        Assert.Equal("Declined (SHIP self-registration) 2026-12-17 by jordan.langley", tag);
        var mail = await _mailer.NextAsync();
        Assert.Equal((Email, "Your account wasn't approved"), (mail.To, mail.Subject));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Only_an_account_that_is_still_waiting_can_be_decided(bool approve)
    {
        var session = await SignInAsync();

        // Ann is a real, enabled account: neither button may touch her.
        var response = await DecideAsync(session, FakeDirectory.Ann.Summary.Id, approve);

        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, response.ErrorCode);
        Assert.Empty(_directory.LifecycleCalls);
        Assert.True(_directory.AdminUser(FakeDirectory.Ann.Summary.Id).Summary.Enabled);
    }

    [Fact]
    public async Task An_account_that_was_approved_elsewhere_used_and_disabled_again_is_neither_listed_nor_approvable()
    {
        _directory.UpdateAdminUser(_pat.Summary.Id, user => user with { LastLogon = _time.GetUtcNow().AddDays(-3) });
        var session = await SignInAsync();

        Assert.Empty(await ListAsync(session));
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, (await DecideAsync(session, _pat.Summary.Id, approve: true)).ErrorCode);
        Assert.False(_directory.AdminUser(_pat.Summary.Id).Summary.Enabled);
    }

    [Fact]
    public async Task A_marked_account_outside_the_registration_OU_is_not_waiting()
    {
        _policy["Registration:CreateIn"] = "OU=Newcomers,DC=example,DC=test";
        var session = await SignInAsync();

        Assert.Empty(await ListAsync(session));
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, (await DecideAsync(session, _pat.Summary.Id, approve: false)).ErrorCode);
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task Enabling_a_waiting_account_in_bulk_removes_the_mark()
    {
        var session = await SignInAsync();
        var preview = await SendAsync(AdminQueryOperations.BulkPreview,
            new AdminBulkPreviewRequest(session, AdminBulkAction.Enable, [_pat.Summary.Id.ToString("D")]));
        Assert.True(preview.Success, preview.ErrorMessage);

        var response = await SendAsync(AdminQueryOperations.BulkApply,
            new AdminBulkApplyRequest(session, preview.PayloadAs<AdminBulkPlan>()!.PlanId!.Value, [_pat.Summary.Id]));

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(2, _directory.AdminCalls.Count(call => call.StartsWith($"modify {_pat.Summary.Id} ", StringComparison.Ordinal)));
        Assert.Contains(_directory.AdminCalls, call => call.StartsWith($"modify {_pat.Summary.Id} description", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Enabling_a_waiting_account_from_the_users_page_removes_the_mark()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminOperations.SetEnabled, new AdminSetEnabledRequest(session, _pat.Summary.Id.ToString("D"), true));

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Contains(_directory.AdminCalls, call => call.StartsWith($"modify {_pat.Summary.Id} description", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_account_whose_password_was_set_after_it_was_made_is_not_waiting()
    {
        _directory.UpdateAdminUser(_pat.Summary.Id, user => user with { PasswordLastSet = user.Created!.Value.AddDays(1) });
        var session = await SignInAsync();

        Assert.Empty(await ListAsync(session));
    }

    [Fact]
    public async Task Old_marked_accounts_do_not_crowd_new_requests_out_of_the_list()
    {
        // Sorted ahead of Pat by name, and more than one page of them.
        for (var i = 0; i < PendingRegistrations.MaxListed + 5; i++)
        {
            var old = _directory.AddPendingUser($"Aaron Old {i:D3}", $"aaron.old{i:D3}", "old@personal.example");
            _directory.UpdateAdminUser(old.Summary.Id, user => user with { LastLogon = _time.GetUtcNow().AddDays(-30) });
        }

        var session = await SignInAsync();

        Assert.Equal("pat.pending", Assert.Single(await ListAsync(session)).SamAccountName);
    }

    [Fact]
    public async Task People_outside_the_admin_group_see_and_decide_nothing()
    {
        var session = await SignInAsync();
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();

        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminRegistrationOperations.List, new AdminPendingRegistrationsRequest(session))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await DecideAsync(session, _pat.Summary.Id, approve: true)).ErrorCode);
        Assert.False(_directory.AdminUser(_pat.Summary.Id).Summary.Enabled);
    }

    [Fact]
    public async Task A_new_account_that_waits_for_approval_tells_the_listed_admins()
    {
        var response = await SendAsync(RegistrationOperations.Register, new RegistrationRequest(
            "Robin", null, "Waits", "robin@personal.example", "(555) 123-4567", "1 Pine St", "Springfield", "IL", "62701", "US", "Str0ng-Passw0rd!"));

        Assert.True(response.Success, response.ErrorMessage);
        var mail = await _mailer.NextAsync();
        Assert.Equal(("it@example.test", "A new account is waiting for approval"), (mail.To, mail.Subject));
    }
}
