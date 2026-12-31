using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminDelegation;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminDelegationTests
{
    private const string DomainSid = FakeDirectory.DomainSid;
    private const string StaffSid = DomainSid + "-3110";
    private const string DomainAdminsSid = DomainSid + "-512";
    private const string StaffGroupDn = "CN=Staff,OU=Groups," + FakeDirectory.DomainDn;
    private const byte Descendants = AccessEntry.ContainerInherit | AccessEntry.InheritOnly;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private static Guid GroupsOu => FakeDirectory.GroupsOuId;

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);

    private static string Id(Guid id) => id.ToString("D");

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private IEnumerable<string> Events(int id) => _logs.GetSnapshot().Where(record => record.Id.Id == id).Select(record => record.Message);

    private static AdminDelegationRequest Delegate(SessionRequest session, Guid target, string[] trustees, string[] tasks, AdminDelegationCustom? custom = null) =>
        new(session, Id(target), trustees, tasks, custom);

    private async Task<AdminPermissions> ApplyAsync(AdminDelegationRequest request)
    {
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        return await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Plan = preview.Plan, ConfirmWarnings = preview.Warnings.Count > 0 });
    }

    [Fact]
    public async Task Nothing_runs_for_non_admins_or_where_the_object_pages_are_not_offered()
    {
        var session = await SignInAsync();
        var requests = new (string Operation, object Payload)[]
        {
            (AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu))),
            (AdminDelegationOperations.EffectiveAccess, new AdminEffectiveAccessRequest(session, Id(GroupsOu), Id(FakeDirectory.StaffGroupId))),
            (AdminDelegationOperations.Options, new AdminObjectRequest(session, Id(GroupsOu))),
            (AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["reset-passwords"])),
            (AdminDelegationOperations.Apply, Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["reset-passwords"]) with { Plan = new string('0', 64) }),
            (AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), [new(StaffSid, true, 0x100, 0x0A)], new string('0', 64))),
        };

        _directory.ObjectsAvailable = false;
        foreach (var (operation, payload) in requests)
        {
            Assert.Equal(AdminErrorCodes.ObjectsUnavailable, (await SendAsync(operation, payload)).ErrorCode);
        }

        _directory.ObjectsAvailable = true;
        _directory.GroupMembers[FakeDirectory.AdminGroup].Clear();
        foreach (var (operation, payload) in requests)
        {
            Assert.Equal(AdminErrorCodes.NotAdmin, (await SendAsync(operation, payload)).ErrorCode);
        }

        Assert.Empty(_directory.PermissionWrites);
        Assert.DoesNotContain(_directory.AdminCalls, call => call.StartsWith("read permissions", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_permissions_tab_decodes_owner_and_entries_and_flags_risky_ones()
    {
        _directory.SetPermissions(GroupsOu, DomainAdminsSid,
            FakeDirectory.Deny(SecurityIdentifiers.Everyone, AccessRights.Delete | AccessRights.DeleteTree, 0),
            AccessEntry.Allow(DomainAdminsSid, AccessRights.FullControl, 0),
            AccessEntry.Allow(StaffSid, AccessRights.WriteDac, 0),
            AccessEntry.Allow(StaffSid, AccessRights.ControlAccess, Descendants, FakeDirectory.ResetPasswordRight, FakeDirectory.UserClass),
            AccessEntry.Allow(StaffSid, AccessRights.ReadProperty | AccessRights.WriteProperty, Descendants, FakeDirectory.PwdLastSetAttribute, FakeDirectory.UserClass),
            AccessEntry.Allow(StaffSid, AccessRights.ReadProperty, AccessEntry.ContainerInherit, FakeDirectory.PersonalInformationSet),
            FakeDirectory.Inherited(AccessEntry.Allow(FakeDirectory.Ann.Summary.Sid, AccessRights.ControlAccess, AccessEntry.ContainerInherit, FakeDirectory.ReplicationGetChangesAll)));
        var session = await SignInAsync();

        var permissions = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu)));

        Assert.Equal("Domain Admins", permissions.Owner!.Name);
        Assert.True(permissions.CanDelegate);
        Assert.Equal(_directory.Permissions(GroupsOu).Version, permissions.Version);
        var entries = permissions.Entries;
        Assert.Equal(7, entries.Count);
        Assert.Equal((false, "Everyone", "Delete, Delete subtree", "This object only"), (entries[0].Allow, entries[0].Trustee.Name, string.Join(", ", entries[0].Rights), entries[0].AppliesTo));
        Assert.Equal(["Full control"], entries[1].Rights);
        Assert.Null(entries[1].Danger);
        Assert.Equal(("Modify permissions", false), (string.Join(", ", entries[2].Rights), entries[2].Removable));
        Assert.Contains("change the permissions", entries[2].Danger, StringComparison.Ordinal);
        Assert.Equal(("Reset Password", "Descendant user objects", "Staff"), (string.Join(", ", entries[3].Rights), entries[3].AppliesTo, entries[3].Trustee.Name));
        Assert.Equal(["Read and write pwdLastSet"], entries[4].Rights);
        Assert.All(entries.Skip(3).Take(2), entry => Assert.Equal(("Reset user passwords and force password change at next sign-in", true), (entry.Task, entry.Removable)));
        Assert.Equal(("Read Personal Information", "This object and all descendant objects", (string?)null, true), (string.Join(", ", entries[5].Rights), entries[5].AppliesTo, entries[5].Task, entries[5].Removable));
        Assert.True(entries[6].Inherited);
        Assert.False(entries[6].Removable);
        Assert.Contains("DCSync", entries[6].Danger, StringComparison.Ordinal);
        Assert.Equal("ann.example", entries[6].Trustee.Name);
        Assert.Equal((FakeDirectory.Ann.Summary.Id, AdminObjectKind.User), (entries[6].Trustee.Id, entries[6].Trustee.Kind));
    }

    [Fact]
    public async Task Permissions_the_admin_cannot_read_are_refused_and_critical_objects_are_read_only()
    {
        _directory.UnreadablePermissions.Add(GroupsOu);
        var session = await SignInAsync();

        var refused = await SendAsync(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu)));
        var domain = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(FakeDirectory.DomainId)));
        var controllers = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(FakeDirectory.DomainControllersOuId)));
        var user = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(FakeDirectory.Ann.Summary.Id)));

        Assert.Equal(AdminDelegationErrorCodes.PermissionsUnreadable, refused.ErrorCode);
        Assert.Contains(Events(7531), message => message.Contains("can't read the permissions", StringComparison.Ordinal));
        Assert.False(domain.CanDelegate);
        Assert.Contains("never changes the permissions of the domain", domain.DelegateBlocker, StringComparison.Ordinal);
        Assert.False(controllers.CanDelegate);
        Assert.All(controllers.Entries, entry => Assert.False(entry.Removable));
        Assert.False(user.CanDelegate);
        Assert.Null(user.DelegateBlocker);
    }

    [Fact]
    public async Task The_helpdesk_preset_grants_exactly_what_the_helpdesk_does_as_its_settings_are()
    {
        _policy["Helpdesk:ProfileFields:0"] = "telephoneNumber";
        _policy["Helpdesk:ProfileFields:1"] = "description";
        var session = await SignInAsync();
        var staff = Id(FakeDirectory.StaffGroupId);

        var preset = (await OkAsync<AdminDelegationOptions>(AdminDelegationOperations.Options, new AdminObjectRequest(session, Id(GroupsOu)))).Tasks[0];
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [staff], [DelegationTasks.HelpdeskKey]));

        Assert.Equal((DelegationTasks.HelpdeskKey, "Helpdesk", null, null), (preset.Key, preset.Name, preset.Unavailable, preset.Warning));
        Assert.Equal(["Reset Password", "Read and write pwdLastSet", "Read and write lockoutTime", "Read userAccountControl", "Read telephoneNumber", "Read description"],
            preview.Entries.Select(entry => string.Join(", ", entry.Rights)));
        Assert.All(preview.Entries, entry => Assert.Equal(("Staff", "Descendant user objects"), (entry.Trustee.Name, entry.AppliesTo)));
        Assert.Empty(preview.Warnings);

        // Answers kept in an attribute the helpdesk may clear: writing it (never reading it), with a warning.
        _policy["SecurityQuestions:Enabled"] = "true";
        _policy["Helpdesk:AllowUnlock"] = "false";
        _broker = null;
        session = await SignInAsync();
        var withAnswers = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [staff], [DelegationTasks.HelpdeskKey]));
        Assert.Equal(["Reset Password", "Read and write pwdLastSet", "Write pwmResponseSet", "Read userAccountControl", "Read telephoneNumber", "Read description"],
            withAnswers.Entries.Select(entry => string.Join(", ", entry.Rights)));
        Assert.Contains(withAnswers.Warnings, warning => warning.Contains("Keep helpdesk accounts out of this OU", StringComparison.Ordinal));

        // Applied, it's taken back as one task.
        var applied = await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply,
            Delegate(session, GroupsOu, [staff], [DelegationTasks.HelpdeskKey]) with { Plan = withAnswers.Plan, ConfirmWarnings = true });
        Assert.Equal(6, applied.Entries.Count(entry => entry.Task == "Helpdesk"));

        // Settings that can't be used leave the preset unavailable rather than guessed.
        _policy["Helpdesk:MaxActionsPerHour"] = "0";
        _broker = null;
        session = await SignInAsync();
        Assert.NotNull((await OkAsync<AdminDelegationOptions>(AdminDelegationOperations.Options, new AdminObjectRequest(session, Id(GroupsOu)))).Tasks[0].Unavailable);
        Assert.Equal(AdminDelegationErrorCodes.TaskUnavailable,
            (await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [staff], [DelegationTasks.HelpdeskKey]))).ErrorCode);
    }

    [Theory]
    [InlineData(true, true, false, true, true)]
    [InlineData(false, true, true, true, true)]
    [InlineData(true, false, true, false, false)]
    [InlineData(false, true, true, false, false)]
    public void Without_password_resets_the_helpdesk_preset_writes_pwdLastSet_only_for_secrets_SHIP_keeps_in_files(
        bool clearAnswers, bool answersInFiles, bool resetAuthenticator, bool authenticatorInFiles, bool writesPwdLastSet)
    {
        var helpdesk = new HelpdeskPolicy { AllowPasswordReset = false, AllowUnlock = false, AllowClearQuestions = clearAnswers, AllowResetAuthenticator = resetAuthenticator };
        var questions = new SecurityQuestionsPolicy { Enabled = true, Storage = answersInFiles ? ResponseStorage.BrokerFiles : ResponseStorage.DirectoryAttribute };
        var authenticator = new AuthenticatorPolicy { Enabled = true, Storage = authenticatorInFiles ? AuthenticatorStorage.BrokerFiles : AuthenticatorStorage.DirectoryAttribute };

        var (task, unavailable) = DelegationTasks.Helpdesk(helpdesk, questions, authenticator);

        Assert.Null(unavailable);
        Assert.DoesNotContain(task!.Entries, entry => entry.ObjectType == "right:User-Force-Change-Password");
        Assert.Equal(writesPwdLastSet, task.Entries.Any(entry => entry.ObjectType == "attribute:pwdLastSet" && entry.Mask == (AccessRights.ReadProperty | AccessRights.WriteProperty)));
    }

    [Fact]
    public void The_helpdesk_preset_reads_profile_fields_with_spaces_around_them_like_the_card()
    {
        var (task, _) = DelegationTasks.Helpdesk(new HelpdeskPolicy { ProfileFields = [" telephoneNumber ", "description"] }, null, null);

        Assert.Contains(task!.Entries, entry => entry.ObjectType == "attribute:telephoneNumber" && entry.Mask == AccessRights.ReadProperty);
    }

    [Fact]
    public async Task A_task_is_previewed_exactly_and_added_after_the_OUs_own_entries()
    {
        _directory.SetPermissions(GroupsOu, DomainAdminsSid,
            FakeDirectory.Deny(SecurityIdentifiers.Everyone, AccessRights.Delete, 0),
            AccessEntry.Allow(DomainAdminsSid, AccessRights.FullControl, 0),
            FakeDirectory.Inherited(AccessEntry.Allow(DomainSid + "-519", AccessRights.FullControl, AccessEntry.ContainerInherit)));
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["reset-passwords"]);

        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        Assert.Empty(_directory.PermissionWrites);
        var applied = await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Plan = preview.Plan });

        Assert.Equal(["Reset Password", "Read and write pwdLastSet"], preview.Entries.Select(entry => string.Join(", ", entry.Rights)));
        Assert.All(preview.Entries, entry => Assert.Equal(("Staff", "Descendant user objects", true), (entry.Trustee.Name, entry.AppliesTo, entry.Allow)));
        Assert.Empty(preview.Warnings);
        Assert.Equal(0, preview.AlreadyThere);
        var dacl = _directory.Permissions(GroupsOu).Entries;
        Assert.Equal([SecurityIdentifiers.Everyone, DomainAdminsSid, StaffSid, StaffSid, DomainSid + "-519"], dacl.Select(entry => entry.Sid));
        Assert.Equal((AccessEntry.AccessAllowedObject, Descendants, FakeDirectory.ResetPasswordRight, FakeDirectory.UserClass),
            (dacl[2].Type, dacl[2].Flags, dacl[2].ObjectType, dacl[2].InheritedObjectType));
        Assert.Equal("Reset user passwords and force password change at next sign-in", applied.Entries[2].Task);
        Assert.Equal([$"permissions {GroupsOu} by jordan.langley"], _directory.PermissionWrites);
        Assert.Contains(Events(7530), message => message.Contains("Staff (" + StaffSid + "): Reset Password; Descendant user objects", StringComparison.Ordinal));

        // Everything is there already: nothing to write.
        var again = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Plan = again.Plan });
        Assert.Equal((0, 2), (again.Entries.Count, again.AlreadyThere));
        Assert.Single(_directory.PermissionWrites);
    }

    [Fact]
    public async Task Apply_needs_the_reviewed_plan_confirmed_warnings_and_a_recent_sign_in()
    {
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["manage-users"]);
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);

        var otherPlan = await SendAsync(AdminDelegationOperations.Apply, request with { Plan = new string('A', 64), ConfirmWarnings = true });
        var unconfirmed = await SendAsync(AdminDelegationOperations.Apply, request with { Plan = preview.Plan });
        var noPlan = await SendAsync(AdminDelegationOperations.Apply, request);
        _time.Advance(TimeSpan.FromMinutes(16));
        var stale = await SendAsync(AdminDelegationOperations.Apply, request with { Plan = preview.Plan, ConfirmWarnings = true });

        Assert.Contains(preview.Warnings, warning => warning.Contains("Full control of user accounts", StringComparison.Ordinal));
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, otherPlan.ErrorCode);
        Assert.Equal(AdminDelegationErrorCodes.ConfirmationNeeded, unconfirmed.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, noPlan.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Empty(_directory.PermissionWrites);
    }

    [Fact]
    public async Task SHIP_never_delegates_on_the_domain_system_objects_critical_OUs_or_OUs_with_something_critical_inside()
    {
        var servers = _directory.AddOu("OU=Servers," + FakeDirectory.DomainDn);
        var dc = _directory.AddObjectUser("CN=DC02,OU=Servers," + FakeDirectory.DomainDn, "DC02$");
        _directory.Object(dc).Values["objectClass"] = ["top", "person", "organizationalPerson", "user", "computer"];
        _directory.Object(dc).Values["userAccountControl"] = ["532480"];
        var session = await SignInAsync();

        foreach (var (target, code) in new[]
                 {
                     (FakeDirectory.DomainId, AdminErrorCodes.WrongKind), (FakeDirectory.DomainControllersOuId, AdminErrorCodes.WrongKind),
                     (FakeDirectory.AdminSdHolderId, AdminErrorCodes.WrongKind), (FakeDirectory.UsersContainerId, AdminErrorCodes.WrongKind),
                     (FakeDirectory.StaffGroupId, AdminErrorCodes.WrongKind), (servers, AdminErrorCodes.ProtectedAccount),
                     // krbtgt is in Staff.
                     (FakeDirectory.StaffOuId, AdminErrorCodes.ProtectedAccount),
                 })
        {
            Assert.Equal(code, (await SendAsync(AdminDelegationOperations.Options, new AdminObjectRequest(session, Id(target)))).ErrorCode);
            var request = Delegate(session, target, [Id(FakeDirectory.StaffGroupId)], ["unlock-accounts"]);
            Assert.Equal(code, (await SendAsync(AdminDelegationOperations.Preview, request)).ErrorCode);
            Assert.Equal(code, (await SendAsync(AdminDelegationOperations.Apply, request with { Plan = new string('0', 64) })).ErrorCode);
        }

        Assert.Empty(_directory.PermissionWrites);
    }

    [Fact]
    public async Task Trustees_must_be_principals_that_SHIP_may_give_permissions_to()
    {
        var readOnlyControllers = _directory.AddObjectUser("CN=Read-only Domain Controllers,OU=Groups," + FakeDirectory.DomainDn, "Read-only Domain Controllers");
        var group = _directory.Object(readOnlyControllers);
        group.Values["objectClass"] = ["top", "group"];
        group.Values["objectSid"] = [DomainSid + "-521"];
        group.Values["groupType"] = [unchecked((int)0x80000002).ToString(System.Globalization.CultureInfo.InvariantCulture)];
        group.Values.Remove("userAccountControl");
        var session = await SignInAsync();

        foreach (var (trustee, code) in new[]
                 {
                     (Id(FakeDirectory.Krbtgt.Summary.Id), AdminErrorCodes.ProtectedAccount), (Id(FakeDirectory.DomainControllerId), AdminErrorCodes.ProtectedAccount),
                     (Id(FakeDirectory.VendorContactId), AdminErrorCodes.WrongKind), (Id(FakeDirectory.ComputersOuId), AdminErrorCodes.WrongKind), (Id(FakeDirectory.AllStaffListId), AdminErrorCodes.WrongKind), (Id(readOnlyControllers), AdminErrorCodes.ProtectedAccount),
                     (Id(Guid.NewGuid()), AdminErrorCodes.NotFound),
                 })
        {
            Assert.Equal(code, (await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [trustee], ["unlock-accounts"]))).ErrorCode);
        }

        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, ["S-1-1-0"], ["unlock-accounts"]))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["no-such-task"]))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], []))).ErrorCode);
    }

    [Fact]
    public async Task Groups_that_hold_everyone_need_a_strong_warning_and_can_be_turned_off()
    {
        var session = await SignInAsync();
        var everyone = Delegate(session, GroupsOu, [AdminDelegationRequest.Everyone, Id(FakeDirectory.DomainUsersGroupId)], ["read-user-info"]);

        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, everyone);
        var unconfirmed = await SendAsync(AdminDelegationOperations.Apply, everyone with { Plan = preview.Plan });
        await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, everyone with { Plan = preview.Plan, ConfirmWarnings = true });

        Assert.Equal(2, preview.Warnings.Count(warning => warning.Contains("holds (nearly) every account", StringComparison.Ordinal)));
        Assert.All(preview.Trustees, trustee => Assert.True(trustee.IsBroad));
        Assert.Equal(AdminDelegationErrorCodes.ConfirmationNeeded, unconfirmed.ErrorCode);
        Assert.Single(Events(7534));

        _policy["AdminDelegation:AllowBroadTrustees"] = "false";
        _broker = null;
        Assert.Equal(AdminDelegationErrorCodes.BroadTrusteeDisabled,
            (await SendAsync(AdminDelegationOperations.Preview, Delegate(await SignInAsync(), GroupsOu, [AdminDelegationRequest.AuthenticatedUsers], ["read-user-info"]))).ErrorCode);
    }

    [Fact]
    public async Task A_change_made_meanwhile_is_kept_and_everything_is_checked_again_before_retrying()
    {
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["group-membership"]);
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        var other = AccessEntry.Allow(FakeDirectory.Ann.Summary.Sid, AccessRights.Read, 0);
        _directory.BeforeNextPermissionWrite = () => _directory.SetPermissions(GroupsOu, DomainAdminsSid, [other, .. _directory.Permissions(GroupsOu).Entries]);

        await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Plan = preview.Plan });

        var dacl = _directory.Permissions(GroupsOu).Entries;
        Assert.Contains(dacl, entry => entry.SameAs(other));
        Assert.Contains(dacl, entry => entry.Sid == StaffSid && entry.ObjectType == FakeDirectory.MemberAttribute);
        Assert.Equal(2, _directory.PermissionWrites.Count);

        // This time the OU turns critical in between: the second round refuses before writing.
        var ou = _directory.AddOu("OU=Branch," + FakeDirectory.DomainDn);
        var branch = Delegate(session, ou, [Id(FakeDirectory.StaffGroupId)], ["group-membership"]);
        var branchPreview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, branch);
        _directory.BeforeNextPermissionWrite = () =>
        {
            _directory.SetPermissions(ou, DomainAdminsSid, [other, .. _directory.Permissions(ou).Entries]);
            _directory.Object(ou).Values["isCriticalSystemObject"] = ["TRUE"];
        };

        var refused = await SendAsync(AdminDelegationOperations.Apply, branch with { Plan = branchPreview.Plan });

        Assert.Equal(AdminErrorCodes.WrongKind, refused.ErrorCode);
        Assert.Equal(3, _directory.PermissionWrites.Count);
        Assert.DoesNotContain(_directory.Permissions(ou).Entries, entry => entry.Sid == StaffSid);
    }

    [Fact]
    public async Task Custom_permissions_resolve_every_name_and_never_hand_out_secrets()
    {
        var session = await SignInAsync();
        var staff = Id(FakeDirectory.StaffGroupId);

        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [staff], [],
            new AdminDelegationCustom("class:user", ["read:telephoneNumber", "write:telephoneNumber", "right:User-Force-Change-Password", "modify-permissions", "write:Personal-Information"])));

        Assert.Equal(["Modify permissions", "Read and write telephoneNumber", "Reset Password", "Write Personal Information"], preview.Entries.Select(entry => string.Join(", ", entry.Rights)));
        Assert.All(preview.Entries, entry => Assert.Equal("Descendant user objects", entry.AppliesTo));
        Assert.Contains(preview.Warnings, warning => warning.Contains("Changing permissions", StringComparison.Ordinal));
        foreach (var right in new[] { "read:unicodePwd", "write:Private-Information", "write:msDS-GroupMSAMembership", "read:msLAPS-Password", "read:msFVE-RecoveryPassword", "read:pwmResponseSet", "read:noSuchAttribute", "right:Personal-Information", "create:noSuchClass", "bogus" })
        {
            var refused = await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [staff], [], new AdminDelegationCustom("descendants", [right])));
            Assert.Equal(AdminDelegationErrorCodes.TaskUnavailable, refused.ErrorCode);
        }

        // A property set is as risky as what's in it: Public Information holds servicePrincipalName.
        var publicInformation = Delegate(session, GroupsOu, [staff], [], new AdminDelegationCustom("class:user", ["write:Public-Information"]));
        var risky = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, publicInformation);
        Assert.Contains(risky.Warnings, warning => warning.Contains("Writing Public-Information can let them take over accounts", StringComparison.Ordinal));
        Assert.Equal(AdminDelegationErrorCodes.ConfirmationNeeded,
            (await SendAsync(AdminDelegationOperations.Apply, publicInformation with { Plan = risky.Plan })).ErrorCode);
        Assert.Empty(_directory.PermissionWrites);

        // Tasks warn too: joining computers writes Account Restrictions, which holds userAccountControl.
        var join = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [staff], ["join-computers"]));
        Assert.Contains(join.Warnings, warning => warning.Contains("can let them take those computers over", StringComparison.Ordinal));

        _policy["AdminDelegation:AllowCustomPermissions"] = "false";
        _broker = null;
        var off = await SendAsync(AdminDelegationOperations.Preview, Delegate(await SignInAsync(), GroupsOu, [staff], [], new AdminDelegationCustom("descendants", ["read"])));
        Assert.Equal(AdminDelegationErrorCodes.CustomDisabled, off.ErrorCode);
    }

    [Fact]
    public async Task Tasks_the_schema_cannot_support_are_unavailable()
    {
        _directory.WithoutLaps = true;
        var session = await SignInAsync();

        var options = await OkAsync<AdminDelegationOptions>(AdminDelegationOperations.Options, new AdminObjectRequest(session, Id(GroupsOu)));
        var refused = await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["read-laps"]));

        Assert.Contains("LAPS", options.Tasks.Single(task => task.Key == "read-laps").Unavailable, StringComparison.Ordinal);
        Assert.Null(options.Tasks.Single(task => task.Key == "read-bitlocker").Unavailable);
        Assert.Equal(AdminDelegationErrorCodes.TaskUnavailable, refused.ErrorCode);
        Assert.Contains(options.ExtendedRights, right => right.Key == "validated:Validated-SPN" && right.Label == "Validated write to service principal name");
        Assert.Contains(options.ExtendedRights, right => right.Key == "right:DS-Replication-Get-Changes-All" && right.Warning is not null);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_delegation_changes_still_need_one()
    {
        _policy["Admin:RequireFreshSignIn"] = "false";
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["manage-users"]);
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        _time.Advance(TimeSpan.FromHours(2));

        var apply = await SendAsync(AdminDelegationOperations.Apply, request with { Plan = preview.Plan, ConfirmWarnings = true });
        var remove = await SendAsync(AdminDelegationOperations.Remove,
            new AdminDelegationRemoveRequest(session, Id(GroupsOu), [new(StaffSid, true, 0x100, 0x0A)], new string('0', 64)));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, apply.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, remove.ErrorCode);
        Assert.Empty(_directory.PermissionWrites);
    }

    [Fact]
    public async Task Delegated_entries_can_be_taken_back_and_nothing_else()
    {
        var session = await SignInAsync();
        var permissions = await ApplyAsync(Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["reset-passwords", "unlock-accounts"]));
        var delegated = permissions.Entries.Where(entry => entry.Task == "Reset user passwords and force password change at next sign-in").Select(entry => entry.Spec).ToList();
        var admins = permissions.Entries.First(entry => entry.Trustee.Sid == DomainAdminsSid).Spec;
        Assert.Equal(2, delegated.Count);

        var system = await SendAsync(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), [admins], permissions.Version));
        var denied = await SendAsync(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), [delegated[0] with { Allow = false }], permissions.Version));
        var stale = await SendAsync(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), delegated, new string('B', 64)));
        var after = await OkAsync<AdminPermissions>(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), delegated, permissions.Version));

        Assert.Equal(AdminDelegationErrorCodes.NotRemovable, system.ErrorCode);
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, denied.ErrorCode);
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, stale.ErrorCode);
        Assert.DoesNotContain(after.Entries, entry => entry.Task == "Reset user passwords and force password change at next sign-in");
        Assert.Contains(after.Entries, entry => entry.Task == "Unlock user accounts");
        Assert.Contains(Events(7532), message => message.Contains("Reset Password", StringComparison.Ordinal));
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, (await SendAsync(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), delegated, after.Version))).ErrorCode);

        // Deny entries and entries for admins or the system stay, even when what's below inherits them like a delegation.
        var denyStaff = FakeDirectory.Deny(StaffSid, AccessRights.ControlAccess, AccessEntry.ContainerInherit, FakeDirectory.ResetPasswordRight);
        var systemEntry = AccessEntry.Allow(SecurityIdentifiers.LocalSystem, AccessRights.ReadProperty, AccessEntry.ContainerInherit);
        var domainAdmins = AccessEntry.Allow(DomainAdminsSid, AccessRights.ReadProperty, AccessEntry.ContainerInherit);
        _directory.SetPermissions(GroupsOu, DomainAdminsSid, denyStaff, systemEntry, domainAdmins);
        var guarded = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu)));
        Assert.All(guarded.Entries, entry => Assert.False(entry.Removable));
        foreach (var entry in new[] { denyStaff, systemEntry, domainAdmins })
        {
            var refused = await SendAsync(AdminDelegationOperations.Remove,
                new AdminDelegationRemoveRequest(session, Id(GroupsOu), [AdminDelegationActions.Spec(entry)], guarded.Version));
            Assert.Equal(AdminDelegationErrorCodes.NotRemovable, refused.ErrorCode);
        }

        Assert.Equal(3, _directory.Permissions(GroupsOu).Entries.Count);
    }

    [Fact]
    public async Task Permissions_given_to_the_admin_group_or_a_group_in_it_stay()
    {
        var session = await SignInAsync();
        var permissions = await ApplyAsync(Delegate(session, GroupsOu, [Id(FakeDirectory.ShipAdminsGroupId), Id(FakeDirectory.StaffGroupId)], ["unlock-accounts"]));
        var admins = permissions.Entries.Where(entry => !entry.Inherited && entry.Trustee.Id == FakeDirectory.ShipAdminsGroupId).Select(entry => entry.Spec).ToList();
        var staff = permissions.Entries.Where(entry => entry.Removable && entry.Trustee.Id == FakeDirectory.StaffGroupId).Select(entry => entry.Spec).ToList();
        Assert.NotEmpty(admins);
        Assert.NotEmpty(staff);
        // The tab doesn't offer what a removal would refuse.
        Assert.DoesNotContain(permissions.Entries, entry => entry.Removable && entry.Trustee.Id == FakeDirectory.ShipAdminsGroupId);
        var writes = _directory.PermissionWrites.Count;

        var adminGroup = await SendAsync(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), [.. staff, .. admins], permissions.Version));
        // Staff in SHIP Admins makes it a route into the console too.
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(StaffGroupDn);
        var nestedTab = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu)));
        var nested = await SendAsync(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), staff, permissions.Version));
        _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Remove(StaffGroupDn);
        var others = await OkAsync<AdminPermissions>(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), staff, permissions.Version));

        Assert.Equal(AdminErrorCodes.SelfAction, adminGroup.ErrorCode);
        Assert.Equal(AdminErrorCodes.SelfAction, nested.ErrorCode);
        Assert.DoesNotContain(nestedTab.Entries, entry => entry.Removable);
        Assert.Equal(writes + 1, _directory.PermissionWrites.Count);
        Assert.Contains(others.Entries, entry => !entry.Inherited && entry.Trustee.Id == FakeDirectory.ShipAdminsGroupId);
        Assert.DoesNotContain(others.Entries, entry => entry.Trustee.Id == FakeDirectory.StaffGroupId);
    }

    [Fact]
    public async Task Entries_SHIP_would_not_take_back_are_not_offered()
    {
        var gone = AccessEntry.Allow(DomainSid + "-4999", AccessRights.ReadProperty, AccessEntry.ContainerInherit);
        var own = AccessEntry.Allow(FakeDirectory.Jordan.Sid, AccessRights.ReadProperty, AccessEntry.ContainerInherit);
        var ann = AccessEntry.Allow(FakeDirectory.Ann.Summary.Sid, AccessRights.ReadProperty, AccessEntry.ContainerInherit);
        _directory.SetPermissions(GroupsOu, DomainAdminsSid, gone, own, ann);
        var session = await SignInAsync();

        var permissions = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu)));

        // An account that no longer exists can't be followed, and the admin's own entry is their route: both are left to ADUC.
        Assert.Equal([false, false, true], permissions.Entries.Select(entry => entry.Removable));
        foreach (var entry in new[] { gone, own })
        {
            var refused = await SendAsync(AdminDelegationOperations.Remove,
                new AdminDelegationRemoveRequest(session, Id(GroupsOu), [AdminDelegationActions.Spec(entry)], permissions.Version));
            Assert.Equal(AdminErrorCodes.SelfAction, refused.ErrorCode);
        }
    }

    [Fact]
    public async Task A_group_added_to_the_admin_group_while_a_removal_retries_is_checked_again()
    {
        var session = await SignInAsync();
        var permissions = await ApplyAsync(Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["unlock-accounts"]));
        var staff = permissions.Entries.Where(entry => entry.Removable).Select(entry => entry.Spec).ToList();
        var other = AccessEntry.Allow(FakeDirectory.Ann.Summary.Sid, AccessRights.Read, 0);
        _directory.BeforeNextPermissionWrite = () =>
        {
            _directory.SetPermissions(GroupsOu, DomainAdminsSid, [other, .. _directory.Permissions(GroupsOu).Entries]);
            _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"].Add(StaffGroupDn);
        };

        var refused = await SendAsync(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), staff, permissions.Version));

        Assert.Equal(AdminErrorCodes.SelfAction, refused.ErrorCode);
        Assert.Contains(_directory.Permissions(GroupsOu).Entries, entry => entry.Sid == StaffSid);
    }

    [Fact]
    public async Task The_removal_limit_counts_every_entry_a_choice_matches()
    {
        _policy["AdminDelegation:MaxEntriesPerChange"] = "1";
        var entry = AccessEntry.Allow(StaffSid, AccessRights.ReadProperty, AccessEntry.ContainerInherit);
        _directory.SetPermissions(GroupsOu, DomainAdminsSid, entry, entry);
        var session = await SignInAsync();
        var permissions = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu)));

        var refused = await SendAsync(AdminDelegationOperations.Remove,
            new AdminDelegationRemoveRequest(session, Id(GroupsOu), [AdminDelegationActions.Spec(entry)], permissions.Version));

        Assert.Equal(AdminDelegationErrorCodes.TooMany, refused.ErrorCode);
        Assert.Empty(_directory.PermissionWrites);
    }

    [Fact]
    public async Task An_entry_revoked_between_preview_and_apply_needs_another_review()
    {
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["reset-passwords"]);
        await ApplyAsync(request);
        var withoutPwdLastSet = _directory.Permissions(GroupsOu).Entries.Where(entry => !(entry.Sid == StaffSid && entry.ObjectType == FakeDirectory.PwdLastSetAttribute)).ToArray();
        _directory.SetPermissions(GroupsOu, DomainAdminsSid, withoutPwdLastSet);
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        Assert.Equal((1, 1), (preview.Entries.Count, preview.AlreadyThere));
        var writes = _directory.PermissionWrites.Count;

        // Another admin takes Reset Password back before this one applies: applying would now add it too, unreviewed.
        _directory.SetPermissions(GroupsOu, DomainAdminsSid, [.. withoutPwdLastSet.Where(entry => entry.Sid != StaffSid)]);
        var refused = await SendAsync(AdminDelegationOperations.Apply, request with { Plan = preview.Plan });

        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, refused.ErrorCode);
        Assert.Equal(writes, _directory.PermissionWrites.Count);
    }

    [Fact]
    public async Task Inheritance_turned_off_meanwhile_is_not_undone()
    {
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["unlock-accounts"]);
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        _directory.BeforeNextPermissionWrite = () => _directory.SetPermissions(GroupsOu, SecurityDescriptorData.DaclProtected, DomainAdminsSid, [.. _directory.Permissions(GroupsOu).Entries]);

        await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Plan = preview.Plan });

        Assert.True(_directory.Permissions(GroupsOu).InheritanceBlocked);
        Assert.Contains(_directory.Permissions(GroupsOu).Entries, entry => entry.Sid == StaffSid);
        Assert.Equal(2, _directory.PermissionWrites.Count);
    }

    [Fact]
    public async Task A_write_whose_read_back_differs_is_recorded_as_made_and_not_retried()
    {
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["unlock-accounts"]);
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        var rewritten = AccessEntry.Allow(FakeDirectory.Ann.Summary.Sid, AccessRights.Read, 0);
        void Rewrite() => _directory.SetPermissions(GroupsOu, DomainAdminsSid, [rewritten, .. _directory.Permissions(GroupsOu).Entries]);
        _directory.AfterNextPermissionWrite = Rewrite;

        var applied = await OkAsync<AdminPermissions>(AdminDelegationOperations.Apply, request with { Plan = preview.Plan });

        Assert.Single(_directory.PermissionWrites);
        Assert.Contains(Events(7530), message => message.Contains("Staff (" + StaffSid + ")", StringComparison.Ordinal) && !message.Contains("nothing new", StringComparison.Ordinal));
        Assert.Single(Events(7536));
        // The answer says so too, so the wizard warns instead of confirming.
        Assert.True(applied.Unverified);

        var staff = applied.Entries.Where(entry => entry.Removable && entry.Trustee.Sid == StaffSid).Select(entry => entry.Spec).ToList();
        _directory.AfterNextPermissionWrite = Rewrite;
        var after = await OkAsync<AdminPermissions>(AdminDelegationOperations.Remove, new AdminDelegationRemoveRequest(session, Id(GroupsOu), staff, applied.Version));

        Assert.Equal(2, _directory.PermissionWrites.Count);
        Assert.DoesNotContain(after.Entries, entry => entry.Trustee.Sid == StaffSid);
        Assert.Contains(Events(7532), message => message.Contains(StaffSid, StringComparison.Ordinal));
        Assert.Equal(2, Events(7536).Count());
        Assert.True(after.Unverified);
    }

    [Fact]
    public async Task A_delegation_whose_permissions_cannot_be_read_afterwards_says_it_was_saved()
    {
        var session = await SignInAsync();
        var request = Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["unlock-accounts"]);
        var preview = await OkAsync<AdminDelegationPreview>(AdminDelegationOperations.Preview, request);
        _directory.AfterNextPermissionWrite = () => _directory.UnreadablePermissions.Add(GroupsOu);

        var response = await SendAsync(AdminDelegationOperations.Apply, request with { Plan = preview.Plan });

        Assert.Equal(AdminErrorCodes.SavedButUnreadable, response.ErrorCode);
        Assert.Contains(_directory.Permissions(GroupsOu).Entries, entry => entry.Sid == StaffSid);
        Assert.Contains(Events(7530), message => message.Contains(StaffSid, StringComparison.Ordinal));
    }

    [Fact]
    public void A_DACL_write_that_asks_reports_an_unmatched_read_back_instead_of_retrying()
    {
        var before = SecurityDescriptorData.Build(0, null, [AccessEntry.Allow(StaffSid, AccessRights.ReadProperty, 0)]);
        var wanted = SecurityDescriptorData.Build(0, null, [AccessEntry.Allow(StaffSid, AccessRights.Read, 0)]);
        var other = SecurityDescriptorData.Build(0, null, [AccessEntry.Allow(StaffSid, AccessRights.FullControl, 0)]);
        var writes = 0;
        var store = before;

        var outcome = DaclWrite.Apply(Guid.NewGuid(), () => store, _ => DaclEdit.To(wanted), _ => { writes++; store = other; }, AdminChangeOutcome.AccessDenied, AdminChangeOutcome.Unverified);

        Assert.Equal((AdminChangeOutcome.Unverified, 1), (outcome, writes));

        // Reading it back failing after the write (a dropped connection, say) is still a write that was made.
        writes = 0;
        store = before;
        var failing = DaclWrite.Apply(Guid.NewGuid(), () => writes == 0 ? store : throw new InvalidOperationException("connection dropped"), _ => DaclEdit.To(wanted),
            _ => writes++, AdminChangeOutcome.AccessDenied, AdminChangeOutcome.Unverified);

        Assert.Equal((AdminChangeOutcome.Unverified, 1), (failing, writes));
    }

    [Fact]
    public async Task The_effective_access_estimate_follows_deny_before_allow_groups_and_ownership()
    {
        var bob = FakeDirectory.LockedBob.Summary.Id;
        var ann = FakeDirectory.Ann.Summary;
        _directory.SetPermissions(bob, ann.Sid,
            FakeDirectory.Deny(StaffSid, AccessRights.ControlAccess, 0, FakeDirectory.ResetPasswordRight),
            AccessEntry.Allow(ann.Sid, AccessRights.WriteProperty, 0, FakeDirectory.PwdLastSetAttribute),
            AccessEntry.Allow(SecurityIdentifiers.AuthenticatedUsers, AccessRights.Read, 0),
            FakeDirectory.Inherited(AccessEntry.Allow(ann.Sid, AccessRights.ControlAccess, AccessEntry.ContainerInherit, FakeDirectory.ResetPasswordRight)),
            AccessEntry.Allow(ann.Sid, AccessRights.WriteOwner, AccessEntry.ContainerInherit | AccessEntry.InheritOnly));
        var session = await SignInAsync();

        var estimate = await OkAsync<AdminEffectiveAccess>(AdminDelegationOperations.EffectiveAccess, new AdminEffectiveAccessRequest(session, Id(bob), Id(ann.Id)));
        var rights = estimate.Rights.ToDictionary(right => right.Name);

        Assert.Equal((AdminEffectiveDecision.Denied, "Denied for Staff: Reset Password."), (rights["Reset password"].Decision, rights["Reset password"].Because));
        Assert.Equal(AdminEffectiveDecision.Allowed, rights["Write pwdLastSet (must change password)"].Decision);
        Assert.Equal(AdminEffectiveDecision.Allowed, rights["Read all properties"].Decision);
        Assert.Equal(AdminEffectiveDecision.NotGranted, rights["Write all properties"].Decision);
        Assert.Equal((AdminEffectiveDecision.Allowed, "As the owner."), (rights["Modify permissions"].Decision, rights["Modify permissions"].Because));
        // Inherit-only entries don't apply to the object itself.
        Assert.Equal(AdminEffectiveDecision.NotGranted, rights["Modify owner"].Decision);
        Assert.Equal(AdminEffectiveDecision.NotGranted, rights["Full control"].Decision);
        Assert.True(estimate.GroupCount >= 1);
        Assert.Single(Events(7535));

        _directory.UnreadableTokenGroups.Add(ann.Id);
        Assert.Equal(AdminDelegationErrorCodes.PermissionsUnreadable,
            (await SendAsync(AdminDelegationOperations.EffectiveAccess, new AdminEffectiveAccessRequest(session, Id(bob), Id(ann.Id)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind,
            (await SendAsync(AdminDelegationOperations.EffectiveAccess, new AdminEffectiveAccessRequest(session, Id(bob), Id(GroupsOu)))).ErrorCode);
    }

    [Fact]
    public async Task The_estimate_names_change_password_and_counts_specific_denies_and_SELF_on_a_group()
    {
        var bob = FakeDirectory.LockedBob.Summary.Id;
        var ann = FakeDirectory.Ann.Summary;
        _directory.SetPermissions(bob, DomainAdminsSid,
            FakeDirectory.Deny(StaffSid, AccessRights.WriteProperty, 0, FakeDirectory.PwdLastSetAttribute),
            AccessEntry.Allow(ann.Sid, AccessRights.ControlAccess, 0, ChangePasswordRights.ChangePassword),
            AccessEntry.Allow(ann.Sid, AccessRights.FullControl, 0));
        _directory.SetPermissions(FakeDirectory.StaffGroupId, DomainAdminsSid,
            AccessEntry.Allow(SecurityIdentifiers.PrincipalSelf, AccessRights.WriteProperty, 0, FakeDirectory.MemberAttribute));
        var session = await SignInAsync();

        var estimate = await OkAsync<AdminEffectiveAccess>(AdminDelegationOperations.EffectiveAccess, new AdminEffectiveAccessRequest(session, Id(bob), Id(ann.Id)));
        var rights = estimate.Rights.ToDictionary(right => right.Name);

        Assert.Equal((AdminEffectiveDecision.Allowed, "Allowed for ann.example: Change Password."), (rights["Change password"].Decision, rights["Change password"].Because));
        // Full control for Ann doesn't reach pwdLastSet, denied to her group first, so the rights on everything aren't whole.
        Assert.Equal((AdminEffectiveDecision.Denied, "Denied for Staff: Write pwdLastSet."), (rights["Write all properties"].Decision, rights["Write all properties"].Because));
        Assert.Equal(AdminEffectiveDecision.Denied, rights["Full control"].Decision);
        Assert.Equal(AdminEffectiveDecision.Denied, rights["Write pwdLastSet (must change password)"].Decision);
        Assert.Equal(AdminEffectiveDecision.Allowed, rights["Read all properties"].Decision);

        // A specific deny after the allow, or overridden by an earlier allow for that attribute, its property set or every
        // attribute in the set, doesn't take anything away, as in Windows.
        var telephoneNumber = new Guid("bf967a49-0de6-11d0-a285-00aa003049e2");
        AccessEntry[][] overridden =
        [
            [
                AccessEntry.Allow(ann.Sid, AccessRights.WriteProperty, 0, FakeDirectory.PwdLastSetAttribute),
                AccessEntry.Allow(ann.Sid, AccessRights.WriteProperty, 0, FakeDirectory.PersonalInformationSet),
                FakeDirectory.Inherited(FakeDirectory.Deny(StaffSid, AccessRights.WriteProperty, AccessEntry.ContainerInherit, FakeDirectory.PwdLastSetAttribute)),
                FakeDirectory.Inherited(FakeDirectory.Deny(StaffSid, AccessRights.WriteProperty, AccessEntry.ContainerInherit, telephoneNumber)),
                FakeDirectory.Inherited(AccessEntry.Allow(ann.Sid, AccessRights.FullControl, AccessEntry.ContainerInherit)),
                FakeDirectory.Inherited(FakeDirectory.Deny(StaffSid, AccessRights.WriteProperty, AccessEntry.ContainerInherit, FakeDirectory.MemberAttribute)),
            ],
            [
                AccessEntry.Allow(ann.Sid, AccessRights.WriteProperty, 0, telephoneNumber),
                FakeDirectory.Inherited(FakeDirectory.Deny(StaffSid, AccessRights.WriteProperty, AccessEntry.ContainerInherit, FakeDirectory.PersonalInformationSet)),
                FakeDirectory.Inherited(AccessEntry.Allow(ann.Sid, AccessRights.FullControl, AccessEntry.ContainerInherit)),
            ],
        ];
        foreach (var entries in overridden)
        {
            _directory.SetPermissions(bob, DomainAdminsSid, entries);
            rights = (await OkAsync<AdminEffectiveAccess>(AdminDelegationOperations.EffectiveAccess, new AdminEffectiveAccessRequest(session, Id(bob), Id(ann.Id))))
                .Rights.ToDictionary(right => right.Name);
            Assert.Equal(AdminEffectiveDecision.Allowed, rights["Write all properties"].Decision);
            Assert.Equal(AdminEffectiveDecision.Allowed, rights["Full control"].Decision);
        }

        // SELF on a group is its members: Ann is in Staff, SHIP Admins isn't.
        var member = await OkAsync<AdminEffectiveAccess>(AdminDelegationOperations.EffectiveAccess,
            new AdminEffectiveAccessRequest(session, Id(FakeDirectory.StaffGroupId), Id(ann.Id)));
        var outsider = await OkAsync<AdminEffectiveAccess>(AdminDelegationOperations.EffectiveAccess,
            new AdminEffectiveAccessRequest(session, Id(FakeDirectory.StaffGroupId), Id(FakeDirectory.ShipAdminsGroupId)));
        Assert.Equal(AdminEffectiveDecision.Allowed, member.Rights.Single(right => right.Name == "Write member (change membership)").Decision);
        Assert.Equal(AdminEffectiveDecision.NotGranted, outsider.Rights.Single(right => right.Name == "Write member (change membership)").Decision);
    }

    [Theory]
    [InlineData(498)]
    [InlineData(521)]
    [InlineData(522)]
    public void Entries_for_the_read_only_and_cloneable_domain_controllers_groups_are_never_taken_back(int rid) =>
        Assert.False(AdminDelegationActions.IsRemovable(AccessEntry.Allow($"{DomainSid}-{rid}", AccessRights.ReadProperty, AccessEntry.ContainerInherit)));

    [Fact]
    public async Task Limits_and_a_broken_section_refuse_changes_but_not_reading()
    {
        _policy["AdminDelegation:MaxEntriesPerChange"] = "1";
        var session = await SignInAsync();
        Assert.Equal(AdminDelegationErrorCodes.TooMany,
            (await SendAsync(AdminDelegationOperations.Preview, Delegate(session, GroupsOu, [Id(FakeDirectory.StaffGroupId)], ["reset-passwords"]))).ErrorCode);

        _policy["AdminDelegation:MaxEntriesPerChange"] = "0";
        _broker = null;
        session = await SignInAsync();
        var permissions = await OkAsync<AdminPermissions>(AdminDelegationOperations.Permissions, new AdminObjectRequest(session, Id(GroupsOu)));
        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(AdminDelegationOperations.Options, new AdminObjectRequest(session, Id(GroupsOu))));

        Assert.False(permissions.CanDelegate);
        Assert.Contains("can't be used", permissions.DelegateBlocker, StringComparison.Ordinal);
        Assert.Empty(_directory.PermissionWrites);
    }

    [Fact]
    public void Security_descriptors_round_trip_and_malformed_or_out_of_order_ones_are_noticed()
    {
        var entries = new[]
        {
            AccessEntry.Allow(StaffSid, AccessRights.ControlAccess, Descendants, FakeDirectory.ResetPasswordRight, FakeDirectory.UserClass),
            FakeDirectory.Deny(SecurityIdentifiers.Everyone, AccessRights.Delete, 0),
        };
        var bytes = SecurityDescriptorData.Build(SecurityDescriptorData.DaclProtected, DomainAdminsSid, entries);

        var read = SecurityDescriptorData.Parse(bytes);

        Assert.Equal(DomainAdminsSid, read.Owner);
        Assert.True(read.InheritanceBlocked);
        Assert.True(read.Entries[0].SameAs(entries[0]));
        Assert.Equal(entries[0].ToBytes(), read.Entries[0].ToBytes());
        Assert.False(read.IsCanonical);
        Assert.True(SecurityDescriptorData.Parse(read.WithEntries([read.Entries[1], read.Entries[0]])).IsCanonical);
        Assert.Throws<FormatException>(() => SecurityDescriptorData.Parse(bytes[..^4]));
        Assert.Equal("S-1-5-21-100-200-300-512", SecurityIdentifiers.Canonical("s-1-5-21-100-200-300-0512"));
        Assert.Null(SecurityIdentifiers.ToBytes("S-1-5-x"));
    }

    [Theory]
    [InlineData(AdminDelegationOperations.Apply)]
    [InlineData(AdminDelegationOperations.Remove)]
    public async Task Delegating_and_taking_back_wait_for_other_directory_changes(string operation)
    {
        // Another change holds the lock, and this request may wait no time at all for it.
        IDisposable? held = null;
        var broker = TestBroker.Create(_directory, _time, policy: _policy, built: provider =>
            held = provider.GetService(typeof(Ship.Broker.Core.Operations.DirectoryWriteLock)) is Ship.Broker.Core.Operations.DirectoryWriteLock writes
                ? writes.TryEnterAsync(TimeSpan.Zero, TestContext.Current.CancellationToken).GetAwaiter().GetResult()
                : null);
        var now = _time.GetUtcNow();

        var response = await broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), operation, now, now, null), TestContext.Current.CancellationToken);

        Assert.NotNull(held);
        Assert.Equal(BrokerErrorCodes.Busy, response.ErrorCode);
        held.Dispose();
    }
}
