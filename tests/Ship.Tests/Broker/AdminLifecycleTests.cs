using System.Text;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class AdminLifecycleTests
{
    private const string Domain = FakeDirectory.DomainDn;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["Admin:Group"] = FakeDirectory.AdminGroup };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);

    private static string Id(Guid id) => id.ToString("D");

    private static Guid Ann => FakeDirectory.Ann.Summary.Id;

    private FakeDirectory.FakeObject AnnObject => _directory.Object(Ann);

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private List<string> Changes() =>
        [.. _directory.LifecycleCalls, .. _directory.CreateCalls, .. _directory.AdminCalls.Where(call => call.StartsWith("modify", StringComparison.Ordinal))];

    private IEnumerable<string> Events(int id) => _logs.GetSnapshot().Where(record => record.Id.Id == id).Select(record => record.Message);

    private void GiveAnnCopyableDetails()
    {
        AnnObject.Values["title"] = ["Engineer"];
        AnnObject.Values["department"] = ["IT"];
        AnnObject.Values["l"] = ["Springfield"];
        AnnObject.Values["profilePath"] = [@"\\files\profiles\ann.example"];
        AnnObject.Values["homeDirectory"] = [@"\\ann.example-files\home\ann.example\"];
        AnnObject.Values["manager"] = [FakeDirectory.JoshAsTarget.DistinguishedName];
        AnnObject.Values["mail"] = ["ann@example.test"];
        AnnObject.Values["otherMailbox"] = ["ann@personal.example"];
        AnnObject.Values["mobile"] = ["+1 555 0101"];
        AnnObject.Values["pwmResponseSet"] = ["secret answers"];
        AnnObject.Values["employeeNumber"] = ["1001"];
    }

    private static AdminUserCopyRequest Copy(SessionRequest session, AdminUserCopyTemplate? template = null, string sam = "carl.copy", string? upn = null, string password = "Long-enough-1") =>
        new(session, Id(Ann), Id(FakeDirectory.StaffOuId), "Carl Copy", "Carl", null, "Copy", "Carl Copy", sam, upn ?? $"{sam}@example.test", password,
            MustChangePassword: true, PasswordNeverExpires: false, AccountDisabled: false,
            [.. (template?.Attributes ?? []).Select(attribute => new AdminCopyField(attribute.Name,
                [.. attribute.Values.Select(value => attribute.IsLink ? Id(value.Link!.Value) : value.Text)]))],
            [.. (template?.Groups ?? []).Select(group => Id(group.Id))]);

    [Fact]
    public async Task Nothing_runs_for_non_admins_or_where_the_object_pages_are_not_offered()
    {
        var session = await SignInAsync();
        var requests = new (string Operation, object Payload)[]
        {
            (AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(session, Id(Ann))),
            (AdminLifecycleOperations.CopyUser, Copy(session)),
            (AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Renamed")),
            (AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(Ann)], Id(FakeDirectory.GroupsOuId))),
            (AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(Ann))),
            (AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(Ann), "Ann Example")),
            (AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(session, Id(FakeDirectory.StaffOuId))),
            (AdminLifecycleOperations.UpnSuffixes, session),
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

        Assert.Empty(Changes());
        Assert.Empty(_directory.RequestedAttributes);
        Assert.Equal(requests.Length, Events(7104).Count());
    }

    [Fact]
    public async Task The_copy_form_shows_what_a_copy_gets_and_never_reads_identity_or_secret_attributes()
    {
        GiveAnnCopyableDetails();
        var session = await SignInAsync();

        var template = await OkAsync<AdminUserCopyTemplate>(AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(session, Id(Ann)));

        var attributes = template.Attributes.ToDictionary(attribute => attribute.Name, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(["department", "title", "l", "manager", "profilePath", "homeDirectory"], template.Attributes.Select(attribute => attribute.Name));
        // Only the user's own folder is the username, not a server name that happens to contain it.
        Assert.Equal(@"\\ann.example-files\home\%username%\", Assert.Single(attributes["homeDirectory"].Values).Text);
        Assert.Equal("Job title", attributes["title"].Label);
        Assert.Equal(@"\\files\profiles\%username%", Assert.Single(attributes["profilePath"].Values).Text);
        var manager = Assert.Single(attributes["manager"].Values);
        Assert.True(attributes["manager"].IsLink);
        Assert.Equal((FakeDirectory.JoshAsTarget.Summary.Id, "Josh Lovelace"), (manager.Link!.Value, manager.Text));
        Assert.Equal(FakeDirectory.StaffOuId, template.Container!.Id);
        Assert.Equal([FakeDirectory.StaffGroupId], template.Groups.Select(group => group.Id));
        Assert.Equal("example.test", template.UpnSuffix);
        Assert.Equal(FakeDirectory.UpnSuffixes, template.UpnSuffixes);
        foreach (var never in new[] { "mail", "otherMailbox", "mobile", "pwmResponseSet", "employeeNumber", "givenName", "unicodePwd", "thumbnailPhoto" })
        {
            Assert.DoesNotContain(never, attributes.Keys, StringComparer.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain("pwmResponseSet", _directory.RequestedAttributes, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("otherMailbox", _directory.RequestedAttributes, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(AdminErrorCodes.ProtectedAccount,
            (await SendAsync(AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(session, Id(FakeDirectory.Krbtgt.Summary.Id)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind,
            (await SendAsync(AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(session, Id(FakeDirectory.WorkstationId)))).ErrorCode);
    }

    [Fact]
    public async Task A_copy_is_created_like_a_new_user_disabled_then_its_password_then_its_flags_then_its_groups()
    {
        GiveAnnCopyableDetails();
        var session = await SignInAsync();
        var template = await OkAsync<AdminUserCopyTemplate>(AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(session, Id(Ann)));

        var result = await OkAsync<AdminUserCopyResult>(AdminLifecycleOperations.CopyUser, Copy(session, template));

        var dn = $"CN=Carl Copy,OU=Staff,{Domain}";
        var created = _directory.Object(dn);
        Assert.Equal(created.Id, result.Id);
        Assert.True(result.Enabled);
        Assert.Null(result.Warning);
        Assert.Equal([$"add {dn} by josh.lovelace", $"password {result.Id} by josh.lovelace", $"finish {result.Id} by josh.lovelace"],
            _directory.CreateCalls);
        Assert.Equal(["514"], _directory.LastAdded!.Attributes.Single(attribute => attribute.Key == "userAccountControl").Value);
        Assert.Equal("512", created.Text("userAccountControl"));
        Assert.Equal("0", created.Text("pwdLastSet"));
        Assert.Equal("Long-enough-1", _directory.ResetPasswords[result.Id]);
        Assert.Equal("carl.copy@example.test", created.Text("userPrincipalName"));
        Assert.Equal(@"\\files\profiles\carl.copy", created.Text("profilePath"));
        Assert.Equal(@"\\ann.example-files\home\carl.copy\", created.Text("homeDirectory"));
        Assert.Equal(FakeDirectory.JoshAsTarget.DistinguishedName, created.Text("manager"));
        Assert.Equal("Engineer", created.Text("title"));
        Assert.Null(created.Text("mail"));
        Assert.Null(created.Text("otherMailbox"));
        Assert.Null(created.Text("employeeNumber"));
        Assert.Contains(dn, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
        Assert.True(Assert.Single(result.Groups).Done);
        Assert.Contains("a copy of ann.example", Assert.Single(Events(7250)), StringComparison.Ordinal);
        var audit = Assert.Single(Events(7201));
        Assert.Contains("ann.example", audit, StringComparison.Ordinal);
        Assert.Contains($"carl.copy ({result.Id:D}, {dn})", audit, StringComparison.Ordinal);
        Assert.DoesNotContain("Long-enough-1", string.Join(" ", _logs.GetSnapshot().Select(record => record.Message)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ann.example", null)]
    [InlineData("bob.copy", "bob.locked@example.test")]
    [InlineData("josh.lovelace", "carl@example.test")]
    // bob.locked answers to bob.locked@corp.example.test at sign-in, so it can't be someone else's UPN.
    [InlineData("carl.copy", "bob.locked@corp.example.test")]
    public async Task A_copy_refuses_names_another_account_uses_or_answers_to(string sam, string? upn)
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session, sam: sam, upn: upn));

        Assert.Equal(AdminCreateErrorCodes.NameTaken, response.ErrorCode);
        Assert.Empty(Changes());
    }

    [Theory]
    [InlineData("carl*copy", "carl.copy@example.test", "pre-Windows 2000 name")]
    [InlineData("carl.copy", "carl.copy@elsewhere.example", "sign-in name")]
    [InlineData("carl/copy", "carl.copy@example.test", "pre-Windows 2000 name")]
    [InlineData("a-name-longer-than-twenty", "carl.copy@example.test", "pre-Windows 2000 name")]
    public async Task A_copy_refuses_names_that_do_not_fit(string sam, string upn, string field)
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session, sam: sam, upn: upn));

        Assert.Equal(AdminErrorCodes.InvalidValue, response.ErrorCode);
        Assert.Contains(field, response.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task A_copy_whose_password_the_domain_refuses_is_removed_again()
    {
        var session = await SignInAsync();

        var response = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session, password: "Short-1"));

        Assert.Equal(AdminErrorCodes.PasswordRejected, response.ErrorCode);
        Assert.Contains("wasn't created", response.ErrorMessage, StringComparison.Ordinal);
        Assert.StartsWith("delete ", _directory.CreateCalls[^1], StringComparison.Ordinal);
        Assert.DoesNotContain(_directory.CreateCalls, call => call.StartsWith("finish", StringComparison.Ordinal));
        Assert.Throws<InvalidOperationException>(() => _directory.Object($"CN=Carl Copy,OU=Staff,{Domain}"));
    }

    [Fact]
    public async Task A_copy_whose_account_options_cannot_be_set_is_removed_again()
    {
        var session = await SignInAsync();
        _directory.FailSteps["finish"] = AdminChangeOutcome.AccessDenied;

        var response = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session));

        Assert.Equal(AdminErrorCodes.AccessDenied, response.ErrorCode);
        Assert.StartsWith("delete ", _directory.CreateCalls[^1], StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => _directory.Object($"CN=Carl Copy,OU=Staff,{Domain}"));
        Assert.Single(Events(7254));
        Assert.Empty(Events(7201));
    }

    [Theory]
    [InlineData("mail", "ann@example.test")]
    [InlineData("otherMailbox", "someone@personal.example")]
    [InlineData("pwmResponseSet", "x")]
    [InlineData("userAccountControl", "512")]
    [InlineData("employeeNumber", "1")]
    public async Task A_copy_only_sets_the_attributes_copies_take(string attribute, string value)
    {
        var session = await SignInAsync();
        var request = Copy(session) with { Attributes = [new AdminCopyField(attribute, [value])] };

        var response = await SendAsync(AdminLifecycleOperations.CopyUser, request);

        Assert.Equal(AdminErrorCodes.NotEditable, response.ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task A_copy_needs_a_recent_sign_in_like_a_new_user_and_must_change_needs_an_expiring_password()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var plain = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session));
        var admins = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session) with { Groups = [Id(FakeDirectory.DomainAdminsGroupId)] });
        var script = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session) with { Attributes = [new AdminCopyField("scriptPath", ["logon.cmd"])] });
        var both = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session) with { PasswordNeverExpires = true });
        var system = await SendAsync(AdminLifecycleOperations.CopyUser, Copy(session) with { Container = Id(FakeDirectory.DomainControllersOuId) });

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, plain.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, admins.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, script.ErrorCode);
        Assert.Equal(AdminErrorCodes.MustChangeNotPossible, both.ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, system.ErrorCode);
        Assert.Empty(Changes());
    }

    [Theory]
    [InlineData("mail")]
    [InlineData("unicodePwd")]
    [InlineData("pwmOtpSecret")]
    [InlineData("objectSid")]
    [InlineData("showInAdvancedViewOnly")]
    public async Task A_policy_that_copies_identity_or_secret_attributes_is_refused(string attribute)
    {
        _policy["AdminLifecycle:CopyAttributes:0"] = "title";
        _policy["AdminLifecycle:CopyAttributes:1"] = attribute;
        var session = await SignInAsync();

        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(AdminLifecycleOperations.CopyTemplate, new AdminObjectRequest(session, Id(Ann))));
        // The rest of the console doesn't depend on this section.
        Assert.True((await SendAsync(AdminObjectOperations.Get, new AdminObjectRequest(session, Id(Ann)))).Success);
    }

    [Fact]
    public async Task A_user_is_renamed_with_exact_swaps_and_a_modify_dn_and_keeps_its_links()
    {
        var session = await SignInAsync();

        var renamed = await OkAsync<AdminObjectDetails>(AdminLifecycleOperations.Rename,
            new AdminRenameRequest(session, Id(Ann), "Ann Renamed", DisplayName: "Ann Renamed", Surname: "Renamed", SamAccountName: "ann.renamed",
                UserPrincipalName: "ann.renamed@example.test"));

        var dn = $"CN=Ann Renamed,OU=Staff,{Domain}";
        Assert.Equal(dn, renamed.Summary.DistinguishedName);
        Assert.Equal("ann.renamed", AnnObject.Text("sAMAccountName"));
        Assert.Equal("ann.renamed@example.test", AnnObject.Text("userPrincipalName"));
        Assert.Equal("Renamed", AnnObject.Text("sn"));
        Assert.Contains(dn, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
        var sam = _directory.LastModifications!.Single(modification => modification.Name == "sAMAccountName");
        Assert.Equal("ann.example", Encoding.UTF8.GetString(Assert.Single(sam.Remove)));
        Assert.Equal("ann.renamed", Encoding.UTF8.GetString(Assert.Single(sam.Add)));
        Assert.Empty(_directory.LastModifications!.Single(modification => modification.Name == "sn").Remove);
        Assert.Equal($"rename {Ann} to CN=Ann Renamed by josh.lovelace", Assert.Single(_directory.LifecycleCalls));
        Assert.Contains($"{Ann:D}", Assert.Single(Events(7201)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_rename_dialog_opened_before_someone_else_renamed_keeps_their_name_or_is_refused()
    {
        var session = await SignInAsync();
        var seen = new Dictionary<string, string?> { ["name"] = "Ann Example", ["sn"] = AnnObject.Text("sn"), ["displayName"] = AnnObject.Text("displayName") };
        Assert.True((await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Other", Surname: "Other"))).Success);

        // Only the display name was edited in the stale dialog: the other admin's name and last name stay.
        var kept = await OkAsync<AdminObjectDetails>(AdminLifecycleOperations.Rename,
            new AdminRenameRequest(session, Id(Ann), "Ann Example", DisplayName: "Annie", Seen: seen));
        var renamedName = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann New", Seen: seen));
        var renamedSurname = await SendAsync(AdminLifecycleOperations.Rename,
            new AdminRenameRequest(session, Id(Ann), "Ann Other", Surname: "Mine", Seen: new Dictionary<string, string?>(seen) { ["name"] = "Ann Other" }));

        Assert.Equal($"CN=Ann Other,OU=Staff,{Domain}", kept.Summary.DistinguishedName);
        Assert.Equal("Annie", AnnObject.Text("displayName"));
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, renamedName.ErrorCode);
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, renamedSurname.ErrorCode);
        Assert.Equal("Other", AnnObject.Text("sn"));
        Assert.Equal($"CN=Ann Other,OU=Staff,{Domain}", AnnObject.DistinguishedName);
    }

    [Fact]
    public async Task A_rename_dialog_opened_before_a_name_was_cleared_is_refused_but_a_stand_in_is_not_a_clear()
    {
        var session = await SignInAsync();
        var sam = AnnObject.Text("sAMAccountName")!;
        var seen = new Dictionary<string, string?> { ["name"] = "Ann Example", ["sn"] = "Example", ["displayName"] = sam };
        AnnObject.Values.Remove("sn");
        AnnObject.Values.Remove("displayName");

        var surname = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Example", Surname: "Smyth", Seen: seen));
        // A display name that was set to the full name is no stand-in.
        var shownName = await SendAsync(AdminLifecycleOperations.Rename,
            new AdminRenameRequest(session, Id(Ann), "Ann Example", DisplayName: "Annie", Seen: new Dictionary<string, string?>(seen) { ["displayName"] = "Ann Example" }));
        // The display name was unset, and shown as the username stand-in.
        var display = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Example", DisplayName: "Annie", Seen: seen));

        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, surname.ErrorCode);
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, shownName.ErrorCode);
        Assert.Null(AnnObject.Text("sn"));
        Assert.True(display.Success, display.ErrorMessage);
        Assert.Equal("Annie", AnnObject.Text("displayName"));

        // A sign-in name's stand-in is the username at the domain's own DNS name, not at any suffix.
        AnnObject.Values.Remove("userPrincipalName");
        var otherSuffix = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Example",
            UserPrincipalName: "ann.new@corp.example.test", Seen: new Dictionary<string, string?> { ["userPrincipalName"] = $"{sam}@corp.example.test" }));
        var standIn = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Example",
            UserPrincipalName: "ann.new@corp.example.test", Seen: new Dictionary<string, string?> { ["userPrincipalName"] = $"{sam}@example.test" }));

        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, otherSuffix.ErrorCode);
        Assert.True(standIn.Success, standIn.ErrorMessage);
        Assert.Equal("ann.new@corp.example.test", AnnObject.Text("userPrincipalName"));
    }

    [Fact]
    public async Task Two_renames_from_dialogs_that_saw_the_same_name_dont_write_over_each_other()
    {
        var session = await SignInAsync();
        var seen = new Dictionary<string, string?> { ["name"] = "Ann Example" };
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _directory.BeforeNextMove = () =>
        {
            reached.TrySetResult();
            return release.Task;
        };

        var first = SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann First", Seen: seen));
        await reached.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var second = SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Second", Seen: seen));
        try
        {
            // Without one rename at a time, the second would finish while the first is held.
            await second.WaitAsync(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        }
        catch (TimeoutException)
        {
        }

        release.SetResult();

        Assert.True((await first).Success);
        Assert.Equal(AdminErrorCodes.ChangedMeanwhile, (await second).ErrorCode);
        Assert.Equal($"CN=Ann First,OU=Staff,{Domain}", AnnObject.DistinguishedName);
    }

    [Fact]
    public async Task Renames_check_names_like_registration_but_not_against_the_object_itself()
    {
        var session = await SignInAsync();
        Task<BrokerResponse> RenameAsync(string? sam = null, string? upn = null) =>
            SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Example", SamAccountName: sam, UserPrincipalName: upn));

        Assert.Equal(AdminLifecycleErrorCodes.NameTaken, (await RenameAsync(sam: "bob.locked")).ErrorCode);
        Assert.Equal(AdminLifecycleErrorCodes.NameTaken, (await RenameAsync(upn: "bob.locked@corp.example.test")).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await RenameAsync(sam: "ann.example")).ErrorCode);
        Assert.True((await RenameAsync(upn: "ann.example@corp.example.test")).Success);
        Assert.Equal(AdminErrorCodes.InvalidValue, (await RenameAsync(upn: "ann@nowhere.example")).ErrorCode);
        Assert.Equal(AdminErrorCodes.InvalidValue,
            (await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), new string('x', 65)))).ErrorCode);
    }

    [Fact]
    public async Task Sign_in_name_changes_need_a_recent_sign_in_and_computers_keep_theirs()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var sam = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Example", SamAccountName: "ann.other"));
        var cn = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(Ann), "Ann Other"));
        var computer = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(FakeDirectory.WorkstationId), "WS-ANN", SamAccountName: "WS-BOB$"));
        var computerName = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(FakeDirectory.WorkstationId), "WS-Ann (desk 2)"));
        var dc = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(FakeDirectory.DomainControllerId), "DC02"));
        var ouSurname = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(FakeDirectory.GroupsOuId), "Teams", Surname: "x"));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, sam.ErrorCode);
        Assert.True(cn.Success, cn.ErrorMessage);
        Assert.Equal(AdminErrorCodes.NotEditable, computer.ErrorCode);
        Assert.Contains("Rename the computer in Windows", computer.ErrorMessage, StringComparison.Ordinal);
        Assert.True(computerName.Success, computerName.ErrorMessage);
        Assert.Equal("WS-ANN$", _directory.Object(FakeDirectory.WorkstationId).Text("sAMAccountName"));
        Assert.Equal(AdminErrorCodes.ProtectedAccount, dc.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, ouSurname.ErrorCode);
    }

    [Fact]
    public async Task Admins_can_rename_their_own_account_and_the_rest_of_the_rename_acts_as_the_new_name()
    {
        var session = await SignInAsync();
        var josh = FakeDirectory.JoshAsTarget.Summary.Id;

        var renamed = await OkAsync<AdminObjectDetails>(AdminLifecycleOperations.Rename,
            new AdminRenameRequest(session, Id(josh), "Josh L", SamAccountName: "josh.l", UserPrincipalName: "josh.l@example.test"));

        Assert.Equal($"CN=Josh L,OU=Staff,{Domain}", renamed.Summary.DistinguishedName);
        Assert.Equal("josh.l", _directory.Object(josh).Text("sAMAccountName"));
        Assert.Equal($"rename {josh} to CN=Josh L by josh.l", Assert.Single(_directory.LifecycleCalls));
        Assert.Single(Events(7201));
    }

    [Fact]
    public async Task Nothing_is_cleared_when_the_lifecycle_section_cannot_be_used()
    {
        _policy["AdminLifecycle:CopyAttributes:0"] = "mail";
        var locked = _directory.AddOu($"OU=Locked,{Domain}", protectedFromDeletion: true);
        var session = await SignInAsync();

        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(session, Id(locked))));

        Assert.Empty(_directory.LifecycleCalls);
        Assert.True(_directory.Object(locked).ProtectedFromDeletion);
    }

    [Fact]
    public async Task Renaming_an_ou_moves_what_is_inside_and_the_admin_group_keeps_the_name_the_policy_uses()
    {
        var session = await SignInAsync();

        var ou = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(FakeDirectory.GroupsOuId), "Teams"));
        var admins = await SendAsync(AdminLifecycleOperations.Rename,
            new AdminRenameRequest(session, Id(FakeDirectory.ShipAdminsGroupId), "SHIP Admins", SamAccountName: "SHIP Operators"));

        Assert.True(ou.Success, ou.ErrorMessage);
        Assert.Equal($"CN=Staff,OU=Teams,{Domain}", _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName);
        Assert.Equal(AdminErrorCodes.SelfAction, admins.ErrorCode);

        _policy["Admin:Group"] = $"CN=SHIP Admins,OU=Teams,{Domain}";
        _directory.GroupMembers[_policy["Admin:Group"]!] = [FakeDirectory.Josh.Sid];
        _broker = null;
        var moved = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move,
            new AdminMoveRequest(await SignInAsync(), [Id(FakeDirectory.ShipAdminsGroupId)], Id(FakeDirectory.StaffOuId)));
        Assert.Equal(AdminErrorCodes.SelfAction, Assert.Single(moved.Objects).ErrorCode);
    }

    [Fact]
    public async Task An_admin_cant_move_themselves_into_the_app_accounts_OU()
    {
        var (ou, _, _) = _directory.AddAppReaders();
        var session = await SignInAsync();

        var moved = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(FakeDirectory.JoshAsTarget.Summary.Id)], Id(ou), ConfirmSelf: true));

        Assert.Equal(AdminErrorCodes.SelfAction, Assert.Single(moved.Objects).ErrorCode);
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task Renaming_an_OU_that_holds_the_admin_to_SHIP_Apps_is_refused()
    {
        var ou = _directory.AddOu($"OU=Team,{Domain}");
        _directory.Replace(FakeDirectory.Josh with { DistinguishedName = $"CN=Josh Lovelace,OU=Team,{Domain}" });
        var session = await SignInAsync();

        var response = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(ou), "SHIP Apps"));

        Assert.Equal(AdminErrorCodes.SelfAction, response.ErrorCode);
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task Moving_a_SHIP_Apps_OU_that_holds_the_admin_to_the_domain_root_is_refused()
    {
        var ou = _directory.AddOu($"OU=SHIP Apps,OU=Staff,{Domain}");
        _directory.Replace(FakeDirectory.Josh with { DistinguishedName = $"CN=Josh Lovelace,OU=SHIP Apps,OU=Staff,{Domain}" });
        var session = await SignInAsync();

        var moved = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move,
            new AdminMoveRequest(session, [Id(ou)], Id(FakeDirectory.DomainId), ConfirmSelf: true));

        var outcome = Assert.Single(moved.Objects);
        Assert.Equal(AdminErrorCodes.SelfAction, outcome.ErrorCode);
        Assert.Contains("SHIP Apps", outcome.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task The_SHIP_Apps_OU_is_never_renamed_or_moved()
    {
        var (ou, _, _) = _directory.AddAppReaders();
        var session = await SignInAsync();

        var renamed = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(ou), "Apps"));
        var moved = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(ou)], Id(FakeDirectory.StaffOuId)));

        Assert.Equal(AppAccounts.AppOuFixedMessage, renamed.ErrorMessage);
        Assert.Equal(AppAccounts.AppOuFixedMessage, Assert.Single(moved.Objects).ErrorMessage);
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task The_admin_group_is_recognised_by_its_dn_however_the_policy_writes_it()
    {
        var actual = _directory.Object(FakeDirectory.ShipAdminsGroupId).DistinguishedName;
        // The same DN with its space escaped, other case and spaces around the RDNs.
        var written = "cn=SHIP\\20Admins , " + actual[(actual.IndexOf(',', StringComparison.Ordinal) + 1)..].ToLowerInvariant();
        _policy["Admin:Group"] = written;
        _directory.GroupMembers[written] = [FakeDirectory.Josh.Sid];
        var session = await SignInAsync();

        var preview = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.ShipAdminsGroupId)));
        var moved = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move,
            new AdminMoveRequest(session, [Id(FakeDirectory.ShipAdminsGroupId)], Id(FakeDirectory.StaffOuId)));

        Assert.Contains(preview.Blockers!, blocker => blocker.Contains("runs the directory admin console", StringComparison.Ordinal));
        Assert.Equal(AdminErrorCodes.SelfAction, Assert.Single(moved.Objects).ErrorCode);
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task A_delete_preview_says_when_its_membership_counts_are_only_part()
    {
        _directory.ValueLimits["memberOf"] = 0;
        var session = await SignInAsync();

        var preview = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(Ann)));
        _directory.ValueLimits.Clear();
        var whole = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(Ann)));

        Assert.True(preview.MemberOfTruncated);
        Assert.False(whole.MemberOfTruncated);
        Assert.True(whole.MemberOfCount > 0);
    }

    [Fact]
    public async Task An_object_whose_protection_cant_be_read_is_neither_moved_nor_deleted()
    {
        _directory.Object(Ann).ProtectedFromDeletion = null;
        var session = await SignInAsync();

        var moved = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(Ann)], Id(FakeDirectory.GroupsOuId)));
        var deleted = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(Ann), "Ann Example"));

        Assert.Equal(AdminLifecycleErrorCodes.ProtectedFromDeletion, Assert.Single(moved.Objects).ErrorCode);
        Assert.Equal(AdminLifecycleErrorCodes.ProtectedFromDeletion, deleted.ErrorCode);
        Assert.Contains("couldn't read", deleted.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(_directory.LifecycleCalls);
    }

    [Fact]
    public async Task Objects_move_in_bulk_and_the_ones_that_cannot_are_reported_and_left_alone()
    {
        var locked = _directory.AddOu($"OU=Locked,{Domain}", protectedFromDeletion: true);
        var session = await SignInAsync();

        var result = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move, new AdminMoveRequest(session,
            [Id(Ann), Id(FakeDirectory.VendorContactId), Id(locked), Id(FakeDirectory.DomainControllerId), Id(FakeDirectory.Krbtgt.Summary.Id), Id(Guid.NewGuid())],
            Id(FakeDirectory.GroupsOuId)));

        var outcomes = result.Objects.ToDictionary(outcome => outcome.Id);
        Assert.True(outcomes[Ann].Done);
        Assert.True(outcomes[FakeDirectory.VendorContactId].Done);
        Assert.Equal(AdminLifecycleErrorCodes.ProtectedFromDeletion, outcomes[locked].ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, outcomes[FakeDirectory.DomainControllerId].ErrorCode);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, outcomes[FakeDirectory.Krbtgt.Summary.Id].ErrorCode);
        Assert.Single(result.Objects, outcome => outcome.ErrorCode == AdminErrorCodes.NotFound);
        Assert.Equal($"CN=Ann Example,OU=Groups,{Domain}", AnnObject.DistinguishedName);
        Assert.Equal($"OU=Locked,{Domain}", _directory.Object(locked).DistinguishedName);
        Assert.Equal(2, Events(7201).Count());
        Assert.Equal(2, _directory.LifecycleCalls.Count);
    }

    [Fact]
    public async Task Moving_or_renaming_an_ou_follows_the_rules_for_what_is_inside_it_even_if_the_admin_cannot_see_it()
    {
        var admins = _directory.AddOu($"OU=Admins Here,{Domain}");
        var dana = _directory.AddObjectUser($"CN=Dana Two,OU=Admins Here,{Domain}", "dana.two", isProtected: true);
        _directory.HiddenFromAdmins.Add(dana);
        var mine = _directory.AddOu($"OU=Mine,{Domain}");
        _directory.Object(_directory.AddObjectUser($"CN=Josh Again,OU=Mine,{Domain}", "josh.again")).Values["objectSid"] = [FakeDirectory.Josh.Sid];
        var session = await SignInAsync();

        // Staff holds krbtgt, which SHIP never moves, so the OU doesn't move or get renamed either.
        var staff = await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(FakeDirectory.StaffOuId), "People"));
        var self = await SendAsync(AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(mine)], Id(FakeDirectory.GroupsOuId)));
        _time.Advance(TimeSpan.FromMinutes(16));
        var stale = await SendAsync(AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(admins)], Id(FakeDirectory.GroupsOuId)));

        Assert.Equal(AdminErrorCodes.ProtectedAccount, staff.ErrorCode);
        Assert.Equal(AdminLifecycleErrorCodes.SelfMoveUnconfirmed, self.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.Contains(_directory.SubtreeFilters, filter => filter.Contains("(adminCount=1)", StringComparison.Ordinal) && filter.Contains(FakeDirectory.Josh.Sid, StringComparison.Ordinal));
        Assert.Empty(Changes());

        _policy["Admin:AllowProtectedAccounts"] = "false";
        _broker = null;
        var off = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move,
            new AdminMoveRequest(await SignInAsync(), [Id(admins)], Id(FakeDirectory.GroupsOuId)));
        Assert.Equal(AdminErrorCodes.ProtectedAccount, Assert.Single(off.Objects).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Objects_outside_the_domain_partition_are_left_alone()
    {
        var pki = _directory.AddContainer($"CN=Public Key Services,CN=Services,CN=Configuration,{Domain}");
        var dns = _directory.AddContainer($"CN=MicrosoftDNS,DC=DomainDnsZones,{Domain}");
        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        var session = await SignInAsync();

        Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminLifecycleOperations.Rename, new AdminRenameRequest(session, Id(pki), "Keys"))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(dns)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(dns), "MicrosoftDNS"))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(session, Id(pki)))).ErrorCode);
        Assert.Equal(AdminErrorCodes.NotFound, (await SendAsync(AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(Ann)], Id(dns)))).ErrorCode);
        var moved = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move, new AdminMoveRequest(session, [Id(pki)], Id(FakeDirectory.GroupsOuId)));
        Assert.Equal(AdminErrorCodes.NotFound, Assert.Single(moved.Objects).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Moves_refuse_system_destinations_check_the_limit_after_dedup_and_ask_before_moving_the_admin()
    {
        _policy["AdminLifecycle:MaxBulkMove"] = "1";
        var session = await SignInAsync();
        Task<BrokerResponse> MoveAsync(string[] targets, Guid to, bool confirm = false) =>
            SendAsync(AdminLifecycleOperations.Move, new AdminMoveRequest(session, targets, Id(to), confirm));

        Assert.Equal(AdminErrorCodes.WrongKind, (await MoveAsync([Id(Ann)], FakeDirectory.SystemContainerId)).ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, (await MoveAsync([Id(Ann)], FakeDirectory.DomainControllersOuId)).ErrorCode);
        Assert.Equal(AdminErrorCodes.WrongKind, (await MoveAsync([Id(Ann)], FakeDirectory.StaffGroupId)).ErrorCode);
        Assert.Equal(AdminLifecycleErrorCodes.TooMany, (await MoveAsync([Id(Ann), Id(FakeDirectory.VendorContactId)], FakeDirectory.GroupsOuId)).ErrorCode);
        Assert.Empty(Changes());
        Assert.True((await MoveAsync([Id(Ann), Id(Ann), FakeDirectory.Ann.Summary.Sid], FakeDirectory.UsersContainerId)).Success);

        var self = await MoveAsync([Id(FakeDirectory.JoshAsTarget.Summary.Id)], FakeDirectory.GroupsOuId);
        Assert.Equal(AdminLifecycleErrorCodes.SelfMoveUnconfirmed, self.ErrorCode);
        Assert.Contains("your own account", self.ErrorMessage, StringComparison.Ordinal);
        var confirmed = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Move,
            new AdminMoveRequest(session, [Id(FakeDirectory.JoshAsTarget.Summary.Id)], Id(FakeDirectory.GroupsOuId), ConfirmSelf: true));
        Assert.True(Assert.Single(confirmed.Objects).Done);
    }

    [Fact]
    public async Task Moving_protected_accounts_needs_a_recent_sign_in()
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var response = await SendAsync(AdminLifecycleOperations.Move,
            new AdminMoveRequest(session, [Id(Ann), Id(FakeDirectory.ProtectedDana.Summary.Id)], Id(FakeDirectory.GroupsOuId)));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, response.ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task A_group_the_admin_is_in_or_an_ou_holding_one_is_not_deleted()
    {
        var session = await SignInAsync();
        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        var staff = _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName;
        _directory.GroupMembers[staff] = [FakeDirectory.Josh.Sid];

        var group = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.StaffGroupId)));
        var ou = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.GroupsOuId)));
        var deleted = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(FakeDirectory.StaffGroupId), "Staff"));

        Assert.Contains("You're a member of this group", group.Blocker, StringComparison.Ordinal);
        Assert.Contains(ou.Blockers!, blocker => blocker.StartsWith("You're a member of a group inside it", StringComparison.Ordinal));
        Assert.Equal(AdminErrorCodes.SelfAction, deleted.ErrorCode);
        Assert.Equal(staff, _directory.Object(FakeDirectory.StaffGroupId).DistinguishedName);

        _directory.GroupMembers.Remove(staff);
        var other = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.StaffGroupId)));
        Assert.Null(other.Blocker);

        // Fail closed: groups that can't be read for the admin count as theirs.
        _directory.GroupSidsThrow = true;
        var unread = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.StaffGroupId)));
        var user = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(Ann)));
        Assert.Contains("couldn't read which groups you're in", unread.Blocker, StringComparison.Ordinal);
        Assert.Null(user.Blocker);
    }

    [Fact]
    public async Task Deleting_shows_what_is_lost_needs_the_typed_name_and_says_whether_it_can_be_restored()
    {
        var session = await SignInAsync();

        var preview = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(Ann)));
        var group = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.StaffGroupId)));
        var wrong = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(Ann), "Ann"));

        Assert.Equal("Ann Example", preview.ConfirmText);
        Assert.Equal(1, preview.MemberOfCount);
        Assert.True(preview.RecycleBinEnabled);
        Assert.Null(preview.Blocker);
        Assert.False(preview.NeedsRecentSignIn);
        Assert.Equal(3, group.MemberCount);
        Assert.Equal(AdminLifecycleErrorCodes.ConfirmationMismatch, wrong.ErrorCode);
        Assert.Empty(Changes());

        var deleted = await OkAsync<AdminLifecycleResult>(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(Ann), " ann example "));

        Assert.True(Assert.Single(deleted.Objects).Done);
        Assert.Throws<InvalidOperationException>(() => _directory.Object(Ann));
        Assert.DoesNotContain(FakeDirectory.Ann.DistinguishedName, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
        var audit = Assert.Single(Events(7201));
        Assert.Contains($"{Ann:D}, {FakeDirectory.Ann.DistinguishedName}", audit, StringComparison.Ordinal);
        Assert.Contains("Recycle Bin can restore it", audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SHIP_never_deletes_critical_objects_the_admin_or_the_admin_group_and_can_be_turned_off()
    {
        var session = await SignInAsync();
        async Task<string?> BlockerAsync(Guid id) =>
            (await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(id)))).Blocker;

        Assert.Contains("critical", await BlockerAsync(FakeDirectory.DomainControllerId), StringComparison.Ordinal);
        Assert.Contains("critical", await BlockerAsync(FakeDirectory.Krbtgt.Summary.Id), StringComparison.Ordinal);
        Assert.Contains("your own account", await BlockerAsync(FakeDirectory.JoshAsTarget.Summary.Id), StringComparison.Ordinal);
        // The OU holds the admin's account (found by SID, wherever the admin signed in from).
        Assert.Contains("your own account", await BlockerAsync(FakeDirectory.StaffOuId), StringComparison.Ordinal);
        Assert.Contains("admin console", await BlockerAsync(FakeDirectory.ShipAdminsGroupId), StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.SelfAction,
            (await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(FakeDirectory.ShipAdminsGroupId), FakeDirectory.AdminGroup))).ErrorCode);

        _policy["AdminLifecycle:AllowDelete"] = "false";
        _broker = null;
        Assert.Equal(AdminLifecycleErrorCodes.DeleteDisabled,
            (await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(await SignInAsync(), Id(Ann), "Ann Example"))).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task The_delete_preview_lists_every_blocker_and_offers_clearing_protection_only_when_that_alone_blocks()
    {
        var alone = _directory.AddOu($"OU=Alone,{Domain}", protectedFromDeletion: true);
        var full = _directory.AddOu($"OU=Full,{Domain}", protectedFromDeletion: true);
        _directory.AddObjectUser($"CN=Someone,OU=Full,{Domain}", "someone");
        var session = await SignInAsync();
        Task<AdminDeletePreview> PreviewAsync(Guid id) =>
            OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(id)));

        var onlyProtection = await PreviewAsync(alone);
        var notEmptyToo = await PreviewAsync(full);
        _policy["AdminLifecycle:AllowDelete"] = "false";
        _broker = null;
        session = await SignInAsync();
        var turnedOff = await PreviewAsync(alone);

        Assert.True(onlyProtection.OnlyProtectionBlocks);
        Assert.Single(onlyProtection.Blockers!);
        Assert.False(notEmptyToo.OnlyProtectionBlocks);
        Assert.Contains(notEmptyToo.Blockers!, blocker => blocker.Contains("isn't empty", StringComparison.Ordinal));
        Assert.False(turnedOff.OnlyProtectionBlocks);
        Assert.Contains("turned off", turnedOff.Blocker, StringComparison.Ordinal);
        Assert.Equal(2, turnedOff.Blockers!.Count);
    }

    [Fact]
    public async Task Protection_from_accidental_deletion_is_cleared_as_its_own_audited_step_with_a_recent_sign_in()
    {
        var empty = _directory.AddOu($"OU=Empty,{Domain}", protectedFromDeletion: true);
        var session = await SignInAsync();

        var refused = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(empty), "Empty"));
        Assert.Equal(AdminLifecycleErrorCodes.ProtectedFromDeletion, refused.ErrorCode);

        _time.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired,
            (await SendAsync(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(session, Id(empty)))).ErrorCode);
        session = await SignInAsync();
        var cleared = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(session, Id(empty)));

        Assert.False(cleared.ProtectedFromDeletion);
        Assert.Null(cleared.Blocker);
        Assert.Contains("clear protection from accidental deletion", Assert.Single(Events(7201)), StringComparison.Ordinal);
        Assert.True((await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(empty), "Empty"))).Success);
        Assert.Equal(["unprotect", "delete"], _directory.LifecycleCalls.Select(call => call.Split(' ')[0]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Cleared_protection_whose_object_cannot_be_read_again_says_it_was_saved(bool connectionDrops)
    {
        var empty = _directory.AddOu($"OU=Empty,{Domain}", protectedFromDeletion: true);
        var session = await SignInAsync();
        // The reads before clearing find it protected; the one after clearing fails, or can't tell.
        void FailAfterClearing() => _directory.BeforeProtectionRead = () =>
        {
            if (!_directory.LifecycleCalls.Any(call => call.StartsWith("unprotect", StringComparison.Ordinal)))
            {
                FailAfterClearing();
            }
            else if (connectionDrops)
            {
                throw new InvalidOperationException("The connection to the DC dropped.");
            }
            else
            {
                _directory.Object(empty).ProtectedFromDeletion = null;
            }
        };
        FailAfterClearing();

        var cleared = await SendAsync(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(session, Id(empty)));

        Assert.Equal(AdminErrorCodes.SavedButUnreadable, cleared.ErrorCode);
        Assert.Equal(["unprotect"], _directory.LifecycleCalls.Select(call => call.Split(' ')[0]));
        Assert.Contains("couldn't read it again", Assert.Single(Events(7201)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Clearing_protection_that_is_inherited_from_above_says_so_instead_of_reporting_success(bool directoryTells)
    {
        var inner = _directory.AddOu($"OU=Inner,{Domain}", protectedFromDeletion: true);
        (directoryTells ? _directory.InheritedProtection : _directory.ProtectionSurvivesClearing).Add(inner);
        var session = await SignInAsync();

        var cleared = await SendAsync(AdminLifecycleOperations.ClearDeletionProtection, new AdminObjectRequest(session, Id(inner)));

        Assert.Equal(AdminLifecycleErrorCodes.ProtectedFromDeletion, cleared.ErrorCode);
        Assert.Contains("inherits", cleared.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(AdminLifecycleErrorCodes.ProtectedFromDeletion,
            (await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(inner), "Inner"))).ErrorCode);
    }

    [Fact]
    public async Task An_ou_with_objects_inside_is_only_deleted_when_allowed_with_the_count_confirmed()
    {
        var ou = _directory.AddOu($"OU=Old,{Domain}");
        var inner = _directory.AddOu($"OU=Inner,OU=Old,{Domain}");
        _directory.AddObjectUser($"CN=Old User,OU=Inner,OU=Old,{Domain}", "old.user");
        var session = await SignInAsync();

        var off = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(ou)));
        Assert.Equal(2, off.ChildCount);
        Assert.False(off.SubtreeAllowed);
        Assert.Contains("isn't empty", off.Blocker, StringComparison.Ordinal);

        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        _broker = null;
        session = await SignInAsync();
        var on = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(ou)));
        Assert.Null(on.Blocker);
        Assert.True(on.NeedsRecentSignIn);
        Assert.Equal(AdminLifecycleErrorCodes.NotEmpty, (await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(ou), "Old"))).ErrorCode);
        Assert.Equal(AdminLifecycleErrorCodes.ConfirmationMismatch,
            (await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(ou), "Old", Subtree: true, ConfirmChildCount: 1))).ErrorCode);
        Assert.Empty(Changes());

        Assert.True((await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(ou), "Old", Subtree: true, ConfirmChildCount: 2))).Success);
        Assert.Equal($"tree delete {ou} by josh.lovelace", Assert.Single(_directory.LifecycleCalls));
        Assert.Throws<InvalidOperationException>(() => _directory.Object(inner));
        Assert.Contains("with 2 objects inside", Assert.Single(Events(7201)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_tree_delete_is_refused_when_what_is_inside_changes_after_it_was_checked()
    {
        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        var ou = _directory.AddOu($"OU=Old,{Domain}");
        _directory.AddObjectUser($"CN=Old User,OU=Old,{Domain}", "old.user");
        var session = await SignInAsync();
        // Someone moves Josh's own account into the OU (outside SHIP) after the delete checked what's inside; Active
        // Directory updates the links to it.
        var josh = _directory.Object(FakeDirectory.JoshAsTarget.Summary.Id);
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        _directory.AfterSubtreeRead = () =>
        {
            var moved = $"CN=Josh Lovelace,OU=Old,{Domain}";
            admins[admins.IndexOf(josh.DistinguishedName)] = moved;
            josh.DistinguishedName = moved;
        };

        var response = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(ou), "Old", Subtree: true, ConfirmChildCount: 1));

        Assert.Equal(AdminLifecycleErrorCodes.ConfirmationMismatch, response.ErrorCode);
        Assert.Empty(_directory.LifecycleCalls);
        Assert.Same(josh, _directory.Object(FakeDirectory.JoshAsTarget.Summary.Id));
    }

    [Fact]
    public async Task A_copy_into_an_ou_being_deleted_waits_for_the_delete()
    {
        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        var ou = _directory.AddOu($"OU=Old,{Domain}");
        _directory.AddObjectUser($"CN=Old User,OU=Old,{Domain}", "old.user");
        var session = await SignInAsync();
        Task<BrokerResponse>? copy = null;
        // A copy into the OU is started after the delete checked what's inside.
        _directory.AfterSubtreeRead = () => copy = SendAsync(AdminLifecycleOperations.CopyUser, Copy(session) with { Container = Id(ou) });

        var delete = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(ou), "Old", Subtree: true, ConfirmChildCount: 1));
        var copied = await copy!;

        Assert.True(delete.Success, delete.ErrorMessage);
        Assert.False(copied.Success);
        Assert.Equal($"tree delete {ou} by josh.lovelace", Assert.Single(_directory.LifecycleCalls));
    }

    [Fact]
    public async Task Moving_your_own_account_waits_for_a_tree_delete_being_checked()
    {
        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        var ou = _directory.AddOu($"OU=Old,{Domain}");
        _directory.AddObjectUser($"CN=Old User,OU=Old,{Domain}", "old.user");
        var session = await SignInAsync();
        Task<BrokerResponse>? move = null;
        // Josh moves his own account into the OU after the delete checked what's inside.
        _directory.AfterSubtreeRead = () => move = SendAsync(AdminLifecycleOperations.Move,
            new AdminMoveRequest(session, [Id(FakeDirectory.JoshAsTarget.Summary.Id)], Id(ou), ConfirmSelf: true));

        var delete = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(ou), "Old", Subtree: true, ConfirmChildCount: 1));
        var moved = await move!;

        Assert.True(delete.Success);
        Assert.Equal(AdminErrorCodes.NotFound, moved.ErrorCode);
        Assert.Equal($"tree delete {ou} by josh.lovelace", Assert.Single(_directory.LifecycleCalls));
        Assert.Equal(FakeDirectory.JoshAsTarget.DistinguishedName, _directory.Object(FakeDirectory.JoshAsTarget.Summary.Id).DistinguishedName);
    }

    [Fact]
    public async Task An_ou_is_not_deleted_with_critical_or_protected_objects_or_more_than_the_limit_inside()
    {
        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        _policy["AdminLifecycle:MaxSubtreeDelete"] = "2";
        var critical = _directory.AddOu($"OU=Critical,{Domain}");
        _directory.AddObjectUser($"CN=krbtgt_1234,OU=Critical,{Domain}", "krbtgt_1234");
        var guarded = _directory.AddOu($"OU=Guarded,{Domain}");
        _directory.AddOu($"OU=Keep,OU=Guarded,{Domain}", protectedFromDeletion: true);
        // A container inside whose isCriticalSystemObject can't be read counts as critical.
        var unclear = _directory.AddOu($"OU=Unclear,{Domain}");
        _directory.Object(_directory.AddOu($"OU=Inner,OU=Unclear,{Domain}")).Values["isCriticalSystemObject"] = ["maybe"];
        var big = _directory.AddOu($"OU=Big,{Domain}");
        for (var i = 0; i < 3; i++)
        {
            _directory.AddObjectUser($"CN=User {i},OU=Big,{Domain}", $"big.user{i}");
        }

        var session = await SignInAsync();
        async Task<AdminDeletePreview> PreviewAsync(Guid id) =>
            await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(id)));

        Assert.Contains("critical", (await PreviewAsync(critical)).Blocker, StringComparison.Ordinal);
        Assert.Contains("critical", (await PreviewAsync(unclear)).Blocker, StringComparison.Ordinal);
        var guardedPreview = await PreviewAsync(guarded);
        Assert.Equal(1, guardedPreview.ProtectedChildren);
        Assert.Contains("protected from accidental deletion", guardedPreview.Blocker, StringComparison.Ordinal);
        var bigPreview = await PreviewAsync(big);
        Assert.True(bigPreview.ChildCountTruncated);
        Assert.Contains("more than 2 objects", bigPreview.Blocker, StringComparison.Ordinal);
        Assert.Contains("admin console", (await PreviewAsync(FakeDirectory.GroupsOuId)).Blocker, StringComparison.Ordinal);
        Assert.Equal(AdminLifecycleErrorCodes.TooMany,
            (await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(big), "Big", true, 2))).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Objects_inside_that_the_admin_cannot_see_are_never_deleted_unseen()
    {
        _policy["AdminLifecycle:AllowSubtreeDelete"] = "true";
        var ou = _directory.AddOu($"OU=Mixed,{Domain}");
        _directory.AddObjectUser($"CN=Seen,OU=Mixed,{Domain}", "seen.user");
        _directory.HiddenFromAdmins.Add(_directory.AddObjectUser($"CN=Unseen,OU=Mixed,{Domain}", "unseen.user"));
        var session = await SignInAsync();

        var preview = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(ou)));
        var delete = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(ou), "Mixed", Subtree: true, ConfirmChildCount: 1));

        Assert.Equal(1, preview.ChildCount);
        Assert.Contains("hidden from you", preview.Blocker, StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.AccessDenied, delete.ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task A_computer_with_objects_of_its_own_is_deleted_with_them_once_the_count_is_confirmed()
    {
        _directory.AddChildObject($"CN=2026-12-01 Key,CN=WS-ANN,OU=Computers,{Domain}", "msFVE-RecoveryInformation");
        var session = await SignInAsync();

        var preview = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.WorkstationId)));
        var plain = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(FakeDirectory.WorkstationId), "WS-ANN"));
        var confirmed = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(FakeDirectory.WorkstationId), "WS-ANN", Subtree: true, ConfirmChildCount: 1));

        Assert.Equal(1, preview.ChildCount);
        Assert.True(preview.SubtreeAllowed);
        Assert.Null(preview.Blocker);
        Assert.Equal(AdminLifecycleErrorCodes.NotEmpty, plain.ErrorCode);
        Assert.True(confirmed.Success, confirmed.ErrorMessage);
        Assert.Equal($"tree delete {FakeDirectory.WorkstationId} by josh.lovelace", Assert.Single(_directory.LifecycleCalls));
    }

    [Fact]
    public async Task Without_the_recycle_bin_the_preview_says_so()
    {
        _directory.RecycleBinEnabled = false;
        var session = await SignInAsync();

        var preview = await OkAsync<AdminDeletePreview>(AdminLifecycleOperations.DeletePreview, new AdminObjectRequest(session, Id(FakeDirectory.VendorContactId)));
        var deleted = await SendAsync(AdminLifecycleOperations.Delete, new AdminDeleteRequest(session, Id(FakeDirectory.VendorContactId), "Vendor Contact"));

        Assert.False(preview.RecycleBinEnabled);
        Assert.True(deleted.Success, deleted.ErrorMessage);
        Assert.Contains("Recycle Bin is off", Assert.Single(Events(7201)), StringComparison.Ordinal);
    }
}
