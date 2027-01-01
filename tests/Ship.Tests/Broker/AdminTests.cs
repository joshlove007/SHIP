using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminTests
{
    private const string PortalSession = TestBroker.PortalSession;
    private const string NewPassword = "Sup3r-Secret-Pass!";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmAccountChanges"] = "EveryTime", ["Admin:ConfirmPasswordResets"] = "EveryTime", ["SecurityQuestions:Enabled"] = "true" };
    private IBrokerRequestHandler? _broker;

    private readonly FakeAuthenticatorFiles _authenticators = new();
    private readonly FixedAuthenticatorKey _authenticatorKey = new(4);

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services =>
    {
        services.AddSingleton<IAuthenticatorStore>(_authenticators);
        services.AddSingleton<IAuthenticatorKey>(_authenticatorKey);
    });

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);
    private static string Id(AdminUserDetails user) => user.Summary.Id.ToString("D");

    private Task<BrokerResponse> ResetAsync(SessionRequest session, AdminUserDetails user, string password = NewPassword) =>
        SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(session, Id(user), password, MustChangeAtNextSignIn: true, Unlock: true));

    private Task<BrokerResponse> SetEnabledAsync(SessionRequest session, AdminUserDetails user, bool enabled) =>
        SendAsync(AdminOperations.SetEnabled, new AdminSetEnabledRequest(session, Id(user), enabled));

    private List<string> Changes() => [.. _directory.AdminCalls.Where(call => !call.StartsWith("search", StringComparison.Ordinal))];

    [Fact]
    public async Task Members_of_the_admin_group_get_the_console_and_everyone_else_is_refused()
    {
        var session = await SignInAsync();
        Assert.True((await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!.IsAdmin);

        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();

        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;
        Assert.False(capabilities.IsAdmin);
        Assert.True(capabilities.ConsoleEnabled);
        Assert.Null(capabilities.RecentSignInUntil);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, null))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Id(FakeDirectory.Ann)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, Id(FakeDirectory.LockedBob)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await ResetAsync(session, FakeDirectory.Ann)).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task With_allowed_networks_admins_only_get_the_console_from_inside_them()
    {
        _policy["Admin:AllowedNetworks:0"] = "192.168.1.0/24";
        _policy["Admin:AllowedNetworks:1"] = "fd00::/8";
        var session = await SignInAsync();
        Task<BrokerResponse> SearchFrom(string? address) => SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session with { ClientAddress = address }, null));

        var inside = await SearchFrom("192.168.1.20");
        var mapped = await SearchFrom("::ffff:192.168.1.20");
        var insideV6 = await SearchFrom("fd00::25");
        var outside = await SearchFrom("203.0.113.5");
        var unknown = await SearchFrom(null);
        var garbage = await SearchFrom("192.168.1.20 OR 1=1");
        var capabilities = (await SendAsync(AdminOperations.Capabilities, session with { ClientAddress = "203.0.113.5" })).PayloadAs<AdminCapabilities>()!;
        var settings = await SendAsync(SettingsOperations.Get, new SettingsGetRequest(session with { ClientAddress = "203.0.113.5" }));

        Assert.True(inside.Success, inside.ErrorMessage);
        Assert.True(mapped.Success, mapped.ErrorMessage);
        Assert.True(insideV6.Success, insideV6.ErrorMessage);
        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, outside.ErrorCode);
        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, unknown.ErrorCode);
        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, garbage.ErrorCode);
        Assert.False(capabilities.IsAdmin);
        Assert.True(capabilities.OutsideAllowedNetworks);
        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, settings.ErrorCode);
        var refusals = _logs.GetSnapshot().Where(record => record.Id.Id == 7600).ToList();
        Assert.Equal(5, refusals.Count);
        Assert.Contains(refusals, record => record.Message.Contains("203.0.113.5", StringComparison.Ordinal));
        Assert.DoesNotContain(refusals, record => record.Message.Contains("OR 1=1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_allowed_networks_a_portal_without_explicit_proxies_gets_no_admin_requests_through()
    {
        _policy["Admin:AllowedNetworks:0"] = "192.168.1.0/24";
        var session = await SignInAsync() with { ClientAddress = "192.168.1.20", NoTrustedProxies = true };

        var search = await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, null));

        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, search.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7600 && record.Message.Contains("TrustedProxyNetworks", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Allowed_networks_dont_change_what_people_who_arent_admins_are_told()
    {
        _policy["Admin:AllowedNetworks:0"] = "192.168.1.0/24";
        var session = await SignInAsync() with { ClientAddress = "203.0.113.5" };
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();

        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;

        Assert.False(capabilities.OutsideAllowedNetworks);
        Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, null))).ErrorCode);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 7600);
    }

    [Fact]
    public async Task Without_an_admin_group_the_console_is_off()
    {
        _policy["Admin:Group"] = "";
        var session = await SignInAsync();

        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;

        Assert.False(capabilities.IsAdmin);
        Assert.False(capabilities.ConsoleEnabled);
        Assert.Equal(AdminErrorCodes.ConsoleDisabled, (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, null))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task Admin_operations_need_a_valid_session()
    {
        var forged = new SessionRequest("t1.forged.ticket", PortalSession);

        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(AdminOperations.Capabilities, forged)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(forged, "ann"))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task Searches_run_as_the_admin_with_the_text_escaped_and_at_most_fifty_results()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, "*)(objectClass=*", PageSize: 500));

        Assert.True(response.Success, response.ErrorMessage);
        var search = _directory.LastSearch!;
        Assert.Equal(AdminUserSearchRequest.MaxPageSize, search.PageSize);
        Assert.Contains(@"\2a\29\28objectClass=\2a", search.LdapFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("*)(objectClass=*", search.LdapFilter, StringComparison.Ordinal);
        Assert.StartsWith("(&(objectCategory=person)(objectClass=user)", search.LdapFilter, StringComparison.Ordinal);
        Assert.Equal("search *)(objectClass=* by jordan.langley", Assert.Single(_directory.AdminCalls));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(40)]
    [InlineData(int.MaxValue)]
    public async Task Pages_beyond_the_search_limit_are_refused_without_a_search(int page)
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, "ann", page));

        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.Null(_directory.LastSearch);
    }

    [Fact]
    public async Task Search_finds_users_by_name()
    {
        var session = await SignInAsync();

        var result = (await SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(session, " ann "))).PayloadAs<AdminUserSearchResult>()!;

        Assert.Equal("ann.example", Assert.Single(result.Users).SamAccountName);
        Assert.Equal("ann", _directory.LastSearch!.Text);
    }

    [Theory]
    [InlineData("CN=Ann Example,OU=Staff,DC=example,DC=test")]
    [InlineData("ann.example")]
    [InlineData("")]
    [InlineData("S-1-5-32-544")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public async Task Targets_are_only_accepted_as_an_object_guid_or_a_domain_sid(string target)
    {
        var session = await SignInAsync();

        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, target))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, target))).ErrorCode);
        Assert.Empty(_directory.AdminCalls);
    }

    [Fact]
    public async Task Users_can_be_read_by_object_guid_or_sid()
    {
        var session = await SignInAsync();

        var byGuid = await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Id(FakeDirectory.Ann)));
        var bySid = await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, FakeDirectory.Ann.Summary.Sid.ToLowerInvariant()));
        var missing = await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Guid.NewGuid().ToString("D")));

        Assert.Equal("ann.example", byGuid.PayloadAs<AdminUserDetails>()!.Summary.SamAccountName);
        Assert.Equal("ann.example", bySid.PayloadAs<AdminUserDetails>()!.Summary.SamAccountName);
        Assert.Equal(AdminErrorCodes.NotFound, missing.ErrorCode);
    }

    [Fact]
    public async Task Password_resets_need_a_recent_sign_in()
    {
        var session = await SignInAsync();
        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;
        Assert.Equal(_time.GetUtcNow().AddMinutes(15), capabilities.RecentSignInUntil);

        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await ResetAsync(session, FakeDirectory.LockedBob)).ErrorCode);
        Assert.Empty(Changes());

        var fresh = await SignInAsync();
        var reset = await ResetAsync(fresh, FakeDirectory.LockedBob);

        Assert.True(reset.Success, reset.ErrorMessage);
        var user = reset.PayloadAs<AdminUserDetails>()!;
        Assert.True(user.PasswordMustChange);
        Assert.False(user.Summary.LockedOut);
        Assert.Equal(NewPassword, _directory.ResetPasswords[FakeDirectory.LockedBob.Summary.Id]);
        Assert.Equal($"reset {FakeDirectory.LockedBob.Summary.Id} by jordan.langley", Assert.Single(Changes()));
    }

    [Fact]
    public async Task Marking_someone_not_a_person_is_audited_read_back_and_changes_nothing_in_the_directory()
    {
        var session = await SignInAsync();

        var marked = await SendAsync(AdminOperations.SetPersonKind, new AdminPersonKindRequest(session, Id(FakeDirectory.Ann), false));
        var read = (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Id(FakeDirectory.Ann)))).PayloadAs<AdminUserDetails>()!;
        var cleared = await SendAsync(AdminOperations.SetPersonKind, new AdminPersonKindRequest(session, Id(FakeDirectory.Ann), null));

        Assert.True(marked.Success, marked.ErrorMessage);
        Assert.False(marked.PayloadAs<AdminUserDetails>()!.PersonOverride);
        Assert.False(read.PersonOverride);
        Assert.Null(cleared.PayloadAs<AdminUserDetails>()!.PersonOverride);
        Assert.Empty(Changes());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7001 && record.Message.Contains("mark as not a person for other apps", StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7001 && record.Message.Contains("let SHIP decide", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_damaged_choices_file_is_refused_clearly_audited_and_left_as_it_is()
    {
        var store = new Ship.Broker.Core.DirectoryFeed.InMemoryPersonKindStore();
        store.Write("{ damaged");
        var broker = TestBroker.Create(_directory, _time, policy: _policy, logs: _logs,
            services: services => services.AddSingleton<Ship.Broker.Core.DirectoryFeed.IPersonKindStore>(store));
        var session = await broker.SignInAsync(_time);

        var refused = await broker.SendAsync(_time, AdminOperations.SetPersonKind, new AdminPersonKindRequest(session, Id(FakeDirectory.Ann), false));
        var capabilities = (await broker.SendAsync(_time, AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;

        Assert.Equal(AdminErrorCodes.StateUnreadable, refused.ErrorCode);
        Assert.Contains("person-kinds.json", refused.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal("{ damaged", store.Read());
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7002 && record.Message.Contains("person-kinds.json", StringComparison.Ordinal));
        // This test broker has no directory feed, so the page doesn't offer the switch.
        Assert.False(capabilities.PersonKindsOffered);
    }

    [Fact]
    public async Task Marking_a_protected_account_waits_for_a_fresh_sign_in_like_any_change()
    {
        _policy["Admin:ConfirmItsYou"] = "false";
        _policy.Remove("Admin:ConfirmAccountChanges");
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));

        var refused = await SendAsync(AdminOperations.SetPersonKind, new AdminPersonKindRequest(session, Id(FakeDirectory.ProtectedDana), false));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, refused.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7002 && record.Message.Contains("not a person", StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_an_old_session_is_enough_except_for_protected_accounts()
    {
        _policy["Admin:ConfirmItsYou"] = "false";
        _policy.Remove("Admin:ConfirmAccountChanges");
        _policy.Remove("Admin:ConfirmPasswordResets");
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));

        var capabilities = (await SendAsync(AdminOperations.Capabilities, session)).PayloadAs<AdminCapabilities>()!;
        var reset = await ResetAsync(session, FakeDirectory.LockedBob);
        var protectedChange = await SetEnabledAsync(session, FakeDirectory.ProtectedDana, false);

        Assert.True(capabilities.RecentSignInUntil > _time.GetUtcNow());
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, protectedChange.ErrorCode);
        Assert.True((await SetEnabledAsync(await SignInAsync(), FakeDirectory.ProtectedDana, false)).Success);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_changes_to_the_admins_own_account_still_need_one()
    {
        _policy["Admin:ConfirmItsYou"] = "false";
        _policy.Remove("Admin:ConfirmAccountChanges");
        _policy.Remove("Admin:ConfirmPasswordResets");
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));

        var reset = await ResetAsync(session, FakeDirectory.JordanAsTarget);
        var join = await SendAsync(AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(session,
            [FakeDirectory.StaffGroupId.ToString("D")], [FakeDirectory.JordanAsTarget.Summary.Id.ToString("D")], Add: true));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, reset.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, join.ErrorCode);
        Assert.Empty(Changes());
        Assert.True((await ResetAsync(await SignInAsync(), FakeDirectory.JordanAsTarget)).Success);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task Adding_anyone_to_the_admin_group_or_a_group_inside_it_always_needs_a_fresh_sign_in(bool asksForFreshSignIns, bool nested)
    {
        _policy["Admin:ConfirmItsYou"] = asksForFreshSignIns ? "true" : "false";
        var staff = _directory.Object(FakeDirectory.StaffGroupId);
        staff.Values["member"].Remove(_directory.Object(FakeDirectory.Ann.Summary.Id).DistinguishedName);
        if (nested)
        {
            _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(staff.DistinguishedName);
        }

        var group = (nested ? FakeDirectory.StaffGroupId : FakeDirectory.ShipAdminsGroupId).ToString("D");
        var ann = Id(FakeDirectory.Ann);
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));
        Task<BrokerResponse> Join(SessionRequest from) =>
            SendAsync(AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(from, [group], [ann], Add: true));

        var joined = await Join(session);
        var created = await SendAsync(AdminCreateOperations.Create, new AdminCreateRequest(session, AdminNewObjectKind.User, FakeDirectory.StaffOuId.ToString("D"), "Carl New", null,
            User: new AdminNewUser("Carl", null, "New", "Carl New", "carl.new", "example.test", "carl.new", null, "Long-enough-1", true, false, false), MemberOf: [group]));
        var copied = await SendAsync(AdminLifecycleOperations.CopyUser, new AdminUserCopyRequest(session, ann, FakeDirectory.StaffOuId.ToString("D"),
            "Cara Copy", "Cara", null, "Copy", "Cara Copy", "cara.copy", "cara.copy@example.test", "Long-enough-1", true, false, false, [], [group]));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, joined.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, created.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, copied.ErrorCode);
        Assert.Empty(Changes());
        var fresh = await Join(await SignInAsync());
        Assert.True(fresh.Success, fresh.ErrorMessage);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task Making_a_group_inside_the_admin_group_a_security_group_always_needs_a_fresh_sign_in(bool asksForFreshSignIns, bool inside)
    {
        _policy["Admin:ConfirmItsYou"] = asksForFreshSignIns ? "true" : "false";
        var list = _directory.Object(FakeDirectory.AllStaffListId);
        if (inside)
        {
            _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(list.DistinguishedName);
        }

        var current = list.Values["groupType"][0];
        var security = (int.Parse(current, CultureInfo.InvariantCulture) | int.MinValue).ToString(CultureInfo.InvariantCulture);
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));
        Task<BrokerResponse> Convert(SessionRequest from) => SendAsync(AdminObjectOperations.ChangeAttributes,
            new AdminAttributeChangeRequest(from, FakeDirectory.AllStaffListId.ToString("D"), [new AdminAttributeEdit("groupType", [current], [security])]));

        var stale = await Convert(session);

        if (inside)
        {
            Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
            Assert.Empty(Changes());
            var fresh = await Convert(await SignInAsync());
            Assert.True(fresh.Success, fresh.ErrorMessage);
        }
        else
        {
            Assert.True(stale.Success, stale.ErrorMessage);
        }
    }

    [Theory]
    [InlineData(false, "direct")]
    [InlineData(true, "direct")]
    [InlineData(false, "nested")]
    [InlineData(false, "unreadable")]
    public async Task Changing_another_SHIP_admins_account_always_needs_a_fresh_sign_in(bool asksForFreshSignIns, string how)
    {
        _policy["Admin:ConfirmItsYou"] = asksForFreshSignIns ? "true" : "false";
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        if (how == "direct")
        {
            admins.Add(_directory.Object(FakeDirectory.LockedBob.Summary.Id).DistinguishedName);
        }
        else if (how == "nested")
        {
            admins.Add(_directory.Object(FakeDirectory.StaffGroupId).DistinguishedName);
        }

        _directory.SidMembershipsUnreadable = how == "unreadable";
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));
        var bob = FakeDirectory.LockedBob;

        BrokerResponse[] refused =
        [
            await ResetAsync(session, bob),
            await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, Id(bob))),
            await SetEnabledAsync(session, bob, false),
            await SetEnabledAsync(session, bob, true),
            await SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(session, Id(bob))),
            await SendAsync(AdminOperations.ClearQuestions, new AdminUserRequest(session, Id(bob))),
            await SendAsync(AdminObjectOperations.ChangeAttributes,
                new AdminAttributeChangeRequest(session, Id(bob), [new AdminAttributeEdit("description", [], ["changed"])])),
            await SendAsync(AdminObjectOperations.ChangeMembership,
                new AdminMembershipChangeRequest(session, [FakeDirectory.AllStaffListId.ToString("D")], [Id(bob)], Add: true)),
        ];

        Assert.All(refused, response => Assert.Equal(AdminErrorCodes.ReauthenticationRequired, response.ErrorCode));
        Assert.Empty(Changes());
        Assert.False(_directory.ResetPasswords.ContainsKey(bob.Summary.Id));
        var signedOut = await SendAsync(AdminOperations.SignOutSessions, new AdminUserRequest(session, Id(bob)));
        Assert.True(signedOut.Success, signedOut.ErrorMessage);
        var fresh = await ResetAsync(await SignInAsync(), bob);
        Assert.True(fresh.Success, fresh.ErrorMessage);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task Signing_yourself_out_everywhere_never_needs_a_fresh_sign_in(bool asksForFreshSignIns, bool protectedAccount)
    {
        _policy["Admin:ConfirmItsYou"] = asksForFreshSignIns ? "true" : "false";
        if (protectedAccount)
        {
            _directory.UpdateAdminUser(FakeDirectory.JordanAsTarget.Summary.Id, user => user with { Summary = user.Summary with { IsProtected = true } });
        }

        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));

        var own = await SendAsync(AdminOperations.SignOutSessions, new AdminUserRequest(session, Id(FakeDirectory.JordanAsTarget)));
        var other = await SendAsync(AdminOperations.SignOutSessions, new AdminUserRequest(session, Id(FakeDirectory.ProtectedDana)));

        Assert.True(own.Success, own.ErrorMessage);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, other.ErrorCode);
    }

    [Fact]
    public async Task Must_change_at_next_sign_in_is_refused_for_a_password_that_never_expires_and_nothing_changes()
    {
        _directory.UpdateAdminUser(FakeDirectory.LockedBob.Summary.Id, user => user with { PasswordNeverExpires = true });

        var reset = await ResetAsync(await SignInAsync(), FakeDirectory.LockedBob);

        Assert.Equal(AdminErrorCodes.MustChangeNotPossible, reset.ErrorCode);
        Assert.False(_directory.ResetPasswords.ContainsKey(FakeDirectory.LockedBob.Summary.Id));
    }

    [Fact]
    public async Task Everyday_actions_on_ordinary_accounts_work_with_an_older_sign_in()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));

        var unlocked = await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, Id(FakeDirectory.LockedBob)));
        var disabled = await SetEnabledAsync(session, FakeDirectory.Ann, false);

        Assert.False(unlocked.PayloadAs<AdminUserDetails>()!.Summary.LockedOut);
        Assert.False(disabled.PayloadAs<AdminUserDetails>()!.Summary.Enabled);
    }

    [Fact]
    public async Task Actions_on_protected_accounts_need_a_recent_sign_in_within_the_configured_age()
    {
        _policy["Admin:ProtectedActionMaxSignInAge"] = "00:05:00";
        var session = await SignInAsync();
        Assert.True((await SetEnabledAsync(session, FakeDirectory.ProtectedDana, false)).Success);

        _time.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await SetEnabledAsync(session, FakeDirectory.ProtectedDana, true)).ErrorCode);
        Assert.Single(Changes());
    }

    [Fact]
    public async Task Actions_on_protected_accounts_can_be_turned_off()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await ResetAsync(session, FakeDirectory.ProtectedDana)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await SetEnabledAsync(session, FakeDirectory.ProtectedDana, false)).ErrorCode);
        Assert.True((await SetEnabledAsync(session, FakeDirectory.Ann, false)).Success);
        Assert.Single(Changes());
    }

    [Fact]
    public async Task After_a_conflict_the_user_is_read_and_checked_again_before_retrying()
    {
        _policy["Admin:AllowProtectedAccounts"] = "false";
        var session = await SignInAsync();

        // Changed meanwhile, but still an ordinary account: read again and done.
        _directory.NextChangeOutcome = AdminChangeOutcome.Conflict;
        var retried = await SetEnabledAsync(session, FakeDirectory.Ann, false);

        // Changed meanwhile into a protected account: the retry is refused.
        _directory.NextChangeOutcome = AdminChangeOutcome.Conflict;
        _directory.OnForcedChange = () => _directory.UpdateAdminUser(FakeDirectory.LockedBob.Summary.Id, bob => bob with { Summary = bob.Summary with { IsProtected = true } });
        var refused = await SetEnabledAsync(session, FakeDirectory.LockedBob, false);

        Assert.True(retried.Success, retried.ErrorMessage);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, refused.ErrorCode);
        Assert.Equal(3, Changes().Count);
        Assert.True(_directory.AdminUser(FakeDirectory.LockedBob.Summary.Id).Summary.Enabled);
    }

    [Fact]
    public async Task Krbtgt_is_never_changed_however_it_is_named()
    {
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await ResetAsync(session, FakeDirectory.Krbtgt)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, (await SetEnabledAsync(session, FakeDirectory.Krbtgt, true)).ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount,
            (await SendAsync(AdminOperations.Unlock, new AdminUserRequest(session, FakeDirectory.Krbtgt.Summary.Sid))).ErrorCode);
        Assert.True((await SendAsync(AdminOperations.GetUser, new AdminUserRequest(session, Id(FakeDirectory.Krbtgt)))).PayloadAs<AdminUserDetails>()!.IsCritical);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Admins_cannot_disable_themselves()
    {
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.SelfAction, (await SetEnabledAsync(session, FakeDirectory.JordanAsTarget, false)).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Directory_refusals_come_back_as_clear_errors()
    {
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.PasswordRejected, (await ResetAsync(session, FakeDirectory.Ann, "short")).ErrorCode);

        _directory.NextChangeOutcome = AdminChangeOutcome.AccessDenied;
        Assert.Equal(AdminErrorCodes.AccessDenied, (await SetEnabledAsync(session, FakeDirectory.Ann, false)).ErrorCode);
    }

    [Fact]
    public async Task The_audit_log_names_admin_target_action_and_outcome_but_never_the_password()
    {
        var session = await SignInAsync();

        await ResetAsync(session, FakeDirectory.Ann);
        await ResetAsync(session, FakeDirectory.Krbtgt);

        var admin = _logs.GetSnapshot().Where(record => record.Id.Id is >= 7000 and < 8000).ToList();
        Assert.Collection(admin,
            done =>
            {
                Assert.Equal(LogLevel.Information, done.Level);
                Assert.Contains("jordan.langley", done.Message, StringComparison.Ordinal);
                Assert.Contains("ann.example", done.Message, StringComparison.Ordinal);
                Assert.Contains("reset password", done.Message, StringComparison.Ordinal);
                Assert.Contains("succeeded", done.Message, StringComparison.Ordinal);
            },
            refused =>
            {
                Assert.Equal(LogLevel.Warning, refused.Level);
                Assert.Contains("krbtgt", refused.Message, StringComparison.Ordinal);
                Assert.Contains("refused", refused.Message, StringComparison.Ordinal);
            });
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(NewPassword, StringComparison.Ordinal));
        Assert.DoesNotContain(NewPassword, new AdminPasswordResetRequest(session, "x", NewPassword, true, false).ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("CN=Ann,OU=Staff,OU=Home,DC=example,DC=test", "example.test/Home/Staff")]
    [InlineData(@"CN=Smith\, Ann,OU=R\2cD,DC=example,DC=test", "example.test/R,D")]
    [InlineData("CN=Administrator,CN=Users,DC=example,DC=test", "example.test/Users")]
    public void Container_paths_read_like_aduc(string distinguishedName, string expected)
    {
        Assert.Equal(expected, AdminDirectoryText.ContainerPath(distinguishedName));
    }

    [Fact]
    public async Task Admins_see_whether_a_user_has_answers_and_can_clear_them_with_a_recent_sign_in()
    {
        var ann = FakeDirectory.Ann.Summary;
        _directory.Responses[ann.Sid] = ShipResponseSet.Create([("Q one", true, "answer one")], true, _time.GetUtcNow(), new FixedPepper(1), TestBroker.AnswerHashIterations);
        var admin = await SignInAsync();

        var details = (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(admin, ann.Sid))).PayloadAs<AdminUserDetails>()!;
        Assert.True(details.SecurityQuestionsSet);

        var cleared = await SendAsync(AdminOperations.ClearQuestions, new AdminUserRequest(admin, ann.Sid));

        Assert.True(cleared.Success, cleared.ErrorMessage);
        Assert.False(cleared.PayloadAs<AdminUserDetails>()!.SecurityQuestionsSet);
        Assert.False(_directory.Responses.ContainsKey(ann.Sid));
        Assert.Equal(["ann.example pwmResponseSet by jordan.langley as User"], _directory.ResponseWrites);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7001 && record.Message.Contains("clear security questions", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Clearing_answers_needs_a_recent_sign_in_and_never_falls_back_to_the_broker()
    {
        var ann = FakeDirectory.Ann.Summary;
        _directory.Responses[ann.Sid] = ShipResponseSet.Create([("Q one", true, "answer one")], true, _time.GetUtcNow(), new FixedPepper(1), TestBroker.AnswerHashIterations);
        var admin = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var stale = await SendAsync(AdminOperations.ClearQuestions, new AdminUserRequest(admin, ann.Sid));
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);

        _directory.AdminsMayWriteResponses = false;
        admin = await SignInAsync();
        var denied = await SendAsync(AdminOperations.ClearQuestions, new AdminUserRequest(admin, ann.Sid));

        Assert.Equal(AdminErrorCodes.AccessDenied, denied.ErrorCode);
        Assert.True(_directory.Responses.ContainsKey(ann.Sid));
        Assert.DoesNotContain(_directory.ResponseWrites, write => write.EndsWith("as Broker", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Admins_see_whether_a_user_has_an_authenticator_and_can_reset_it_with_a_recent_sign_in()
    {
        _policy["Authenticator:Enabled"] = "true";
        var ann = FakeDirectory.Ann.Summary;
        _authenticators.Files[ann.Sid] = "damaged, but still something to reset";
        var admin = await SignInAsync();

        var details = (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(admin, ann.Sid))).PayloadAs<AdminUserDetails>()!;
        Assert.True(details.AuthenticatorSet);

        _time.Advance(TimeSpan.FromMinutes(16));
        var stale = await SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, ann.Sid));
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.True(_authenticators.Files.ContainsKey(ann.Sid));

        admin = await SignInAsync();
        var reset = await SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, ann.Sid));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.False(reset.PayloadAs<AdminUserDetails>()!.AuthenticatorSet);
        Assert.Empty(_authenticators.Files);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7001 && record.Message.Contains("reset authenticator app", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_authenticator_reset_with_nothing_stored_succeeds_and_is_audited()
    {
        // After the broker lost its authenticators, the portal still needs a reset to let the user sign in again.
        _policy["Authenticator:Enabled"] = "true";
        var ann = FakeDirectory.Ann.Summary;
        var admin = await SignInAsync();

        var reset = await SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, ann.Sid));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7001 && record.Message.Contains("reset authenticator app", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Without_authenticator_apps_the_flag_is_left_out_and_resets_are_refused()
    {
        var admin = await SignInAsync();
        var ann = FakeDirectory.Ann.Summary;

        var details = (await SendAsync(AdminOperations.GetUser, new AdminUserRequest(admin, ann.Sid))).PayloadAs<AdminUserDetails>()!;
        var reset = await SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, ann.Sid));

        Assert.Null(details.AuthenticatorSet);
        Assert.Equal(AuthenticatorErrorCodes.Disabled, reset.ErrorCode);
    }
}