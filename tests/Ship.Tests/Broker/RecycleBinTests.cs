using System.Text;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.RecycleBin;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class RecycleBinTests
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

    private async Task<T> OkAsync<T>(string operation, object payload)
        where T : class
    {
        var response = await SendAsync(operation, payload);
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<T>()!;
    }

    private IEnumerable<string> Restores() => _directory.LifecycleCalls.Where(call => call.StartsWith("restore", StringComparison.Ordinal));

    private IEnumerable<string> Events(int id) => _logs.GetSnapshot().Where(record => record.Id.Id == id).Select(record => record.Message);

    private Task<AdminDeletedObjectList> SearchAsync(SessionRequest session, string? query = null, AdminDeletedFilter filter = AdminDeletedFilter.Any) =>
        OkAsync<AdminDeletedObjectList>(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, query, filter));

    private Task<AdminRestorePreview> PreviewAsync(SessionRequest session, Guid id) =>
        OkAsync<AdminRestorePreview>(RecycleBinOperations.RestorePreview, new AdminObjectRequest(session, Id(id)));

    private void Delete(Guid id, int daysAgo = 1) => _directory.MarkDeleted(id, _time.GetUtcNow().AddDays(-daysAgo));

    [Fact]
    public async Task Nothing_runs_for_non_admins_or_where_the_object_pages_are_not_offered()
    {
        Delete(Ann);
        var session = await SignInAsync();
        var requests = new (string Operation, object Payload)[]
        {
            (RecycleBinOperations.Status, session),
            (RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null)),
            (RecycleBinOperations.RestorePreview, new AdminObjectRequest(session, Id(Ann))),
            (RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann))),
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

        Assert.Empty(Restores());
        Assert.Empty(_directory.DeletedSearches);
        Assert.Empty(_directory.RequestedAttributes);
        Assert.Equal(requests.Length, Events(7104).Count());
    }

    [Fact]
    public async Task The_status_says_whether_the_recycle_bin_is_on_and_how_long_objects_stay_restorable()
    {
        var session = await SignInAsync();
        async Task<AdminRecycleBinStatus> StatusAsync() => await OkAsync<AdminRecycleBinStatus>(RecycleBinOperations.Status, session);

        var on = await StatusAsync();
        _directory.DeletedObjectLifetime = null;
        _directory.TombstoneLifetime = 90;
        var tombstone = await StatusAsync();
        _directory.TombstoneLifetime = null;
        var neither = await StatusAsync();
        _directory.LifetimesReadable = false;
        _directory.RecycleBinEnabled = false;
        var off = await StatusAsync();
        _directory.RecycleBinReadable = false;
        var unknown = await StatusAsync();

        Assert.Equal(new AdminRecycleBinStatus(true, 180, "example.test", true), on);
        Assert.Equal(90, tombstone.RestorableDays);
        Assert.Equal(RecycleBinText.DefaultLifetimeDays, neither.RestorableDays);
        Assert.Equal((false, (int?)null), (off.Enabled, off.RestorableDays));
        Assert.Null(unknown.Enabled);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    public async Task While_the_recycle_bin_is_off_or_unknown_nothing_is_listed_or_restored(bool? enabled)
    {
        Delete(Ann);
        _directory.RecycleBinEnabled = enabled ?? true;
        _directory.RecycleBinReadable = enabled is not null;
        var session = await SignInAsync();

        var search = await SendAsync(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null));
        var preview = await SendAsync(RecycleBinOperations.RestorePreview, new AdminObjectRequest(session, Id(Ann)));
        var restore = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann)));

        Assert.All([search, preview, restore], response => Assert.Equal(RecycleBinErrorCodes.RecycleBinOff, response.ErrorCode));
        Assert.Empty(_directory.DeletedSearches);
        Assert.Empty(Restores());
        Assert.Equal(3, Events(7451).Count());
    }

    [Fact]
    public async Task Deleted_objects_are_listed_newest_first_with_where_they_were_and_whether_they_can_come_back()
    {
        var oldProjects = _directory.AddOu($"OU=Old projects,{Domain}");
        var oldAccount = _directory.AddObjectUser($"CN=Old Account,OU=Old projects,{Domain}", "old.account");
        Delete(Ann, daysAgo: 2);
        Delete(oldProjects, daysAgo: 1);
        Delete(FakeDirectory.VendorContactId, daysAgo: 200);
        _directory.Recycle(FakeDirectory.VendorContactId);
        var session = await SignInAsync();

        var all = await SearchAsync(session);
        var users = await SearchAsync(session, filter: AdminDeletedFilter.User);
        var named = await SearchAsync(session, "old acc");

        Assert.Equal(["Old Account", "Old projects", "Ann Example", "Vendor Contact"], all.Items.Select(item => item.Name));
        Assert.Equal(4, all.Total);
        var ann = all.Items.Single(item => item.Id == Ann);
        Assert.Equal((AdminObjectKind.User, "ann.example", "ann.example@example.test", true), (ann.Kind, ann.SamAccountName, ann.Detail, ann.Restorable));
        Assert.Equal(_time.GetUtcNow().AddDays(-2), ann.DeletedAt!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal(new AdminDeletedParent(FakeDirectory.StaffOuId, AdminObjectKind.OrganizationalUnit, "Staff", "example.test/Staff", false, true), ann.LastKnownParent);
        var account = all.Items.Single(item => item.Id == oldAccount);
        Assert.Equal((oldProjects, "Old projects", true, true), (account.LastKnownParent!.Id, account.LastKnownParent.Name, account.LastKnownParent.Deleted, account.LastKnownParent.Exists));
        Assert.False(all.Items.Single(item => item.Id == FakeDirectory.VendorContactId).Restorable);
        Assert.Equal(["Old Account", "Ann Example"], users.Items.Select(item => item.Name));
        Assert.Equal([oldAccount], named.Items.Select(item => item.Id));
        Assert.Equal("(&(isDeleted=TRUE)(&(objectClass=user)(!(objectClass=computer))))", _directory.DeletedSearches[1]);
        Assert.Contains("(msDS-LastKnownRDN=*old acc*)", _directory.DeletedSearches[2], StringComparison.Ordinal);
        Assert.DoesNotContain("pwmResponseSet", _directory.RequestedAttributes);
        Assert.DoesNotContain("unicodePwd", _directory.RequestedAttributes);
    }

    [Fact]
    public async Task Every_page_up_to_the_scan_limit_can_be_opened()
    {
        _policy["RecycleBin:MaxScanned"] = "100";
        for (var i = 0; i < 105; i++)
        {
            Delete(_directory.AddObjectUser($"CN=Leaver {i:D3},OU=Staff,{Domain}", $"leaver{i:D3}"));
        }

        var session = await SignInAsync();
        var last = await OkAsync<AdminDeletedObjectList>(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null, AdminDeletedFilter.Any, Page: 3, PageSize: 30));
        var past = await SendAsync(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null, AdminDeletedFilter.Any, Page: 4, PageSize: 25));

        Assert.Equal((10, false, true, (int?)null), (last.Items.Count, last.HasMore, last.Truncated, last.Total));
        Assert.Equal(BrokerErrorCodes.InvalidRequest, past.ErrorCode);
    }

    [Fact]
    public async Task Admins_who_cannot_list_deleted_objects_are_told_so()
    {
        _directory.DeletedObjectsVisible = false;
        var session = await SignInAsync();

        var response = await SendAsync(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null));

        Assert.Equal(RecycleBinErrorCodes.DeletedObjectsHidden, response.ErrorCode);
        Assert.Contains("Domain Admins", response.ErrorMessage, StringComparison.Ordinal);
        Assert.Single(Events(7451));
    }

    [Fact]
    public async Task A_deleted_user_goes_back_where_it_was_with_its_groups_and_the_restore_is_audited()
    {
        Delete(Ann);
        var session = await SignInAsync();

        var preview = await PreviewAsync(session, Ann);
        var result = await OkAsync<AdminRestoreResult>(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann)));

        Assert.Equal((FakeDirectory.StaffOuId, false, (string?)null, (string?)null), (preview.Parent!.Id, preview.NameTaken, preview.ParentProblem, preview.Blocker));
        Assert.Empty(preview.DeletedParents);
        Assert.False(preview.NeedsRecentSignIn);
        Assert.Equal([$"restore {Ann} to {FakeDirectory.Ann.DistinguishedName} by josh.lovelace"], Restores());
        Assert.Equal((Ann, true), (Assert.Single(result.Objects).Id, result.Objects[0].Done));
        Assert.Equal((Ann, true, "example.test/Staff"), (result.Restored!.Id, result.Restored.Enabled, result.Restored.Location));
        Assert.Contains(FakeDirectory.Ann.DistinguishedName, _directory.Object(FakeDirectory.StaffGroupId).Values["member"]);
        var audit = Assert.Single(Events(7450));
        Assert.Contains($"to {FakeDirectory.Ann.DistinguishedName}; the account is enabled", audit, StringComparison.Ordinal);
        Assert.Contains($"ann.example ({Ann:D}", audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task When_the_OU_was_deleted_too_it_is_restored_first_only_when_asked()
    {
        var outer = _directory.AddOu($"OU=Old projects,{Domain}");
        var inner = _directory.AddOu($"OU=Archive,OU=Old projects,{Domain}");
        var account = _directory.AddObjectUser($"CN=Old Account,OU=Archive,OU=Old projects,{Domain}", "old.account");
        Delete(outer);
        var session = await SignInAsync();

        var preview = await PreviewAsync(session, account);
        var refused = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(account)));
        Assert.Empty(Restores());
        var result = await OkAsync<AdminRestoreResult>(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(account), RestoreParents: [Id(outer), Id(inner)]));

        Assert.Equal([outer, inner], preview.DeletedParents.Select(parent => parent.Id));
        Assert.Equal(FakeDirectory.DomainId, preview.Parent!.Id);
        Assert.Equal(RecycleBinErrorCodes.ParentDeleted, refused.ErrorCode);
        Assert.Contains("Restore Old projects, then Archive first", refused.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal(
        [
            $"restore {outer} to OU=Old projects,{Domain} by josh.lovelace",
            $"restore {inner} to OU=Archive,OU=Old projects,{Domain} by josh.lovelace",
            $"restore {account} to CN=Old Account,OU=Archive,OU=Old projects,{Domain} by josh.lovelace",
        ], Restores());
        Assert.Equal([outer, inner, account], result.Objects.Select(item => item.Id));
        Assert.Equal(3, Events(7450).Count());
    }

    [Fact]
    public async Task Only_the_OUs_the_admin_was_shown_are_restored_first()
    {
        var outer = _directory.AddOu($"OU=Old projects,{Domain}");
        var inner = _directory.AddOu($"OU=Archive,OU=Old projects,{Domain}");
        var account = _directory.AddObjectUser($"CN=Old Account,OU=Archive,OU=Old projects,{Domain}", "old.account");
        Delete(inner);
        var session = await SignInAsync();

        var preview = await PreviewAsync(session, account);
        // Another admin deletes the OU above meanwhile: restoring the account mustn't bring it back unseen.
        Delete(outer);
        var refused = await SendAsync(RecycleBinOperations.Restore,
            new AdminRestoreRequest(session, Id(account), RestoreParents: [.. preview.DeletedParents.Select(parent => Id(parent.Id))]));

        Assert.Equal([inner], preview.DeletedParents.Select(parent => parent.Id));
        Assert.Equal(RecycleBinErrorCodes.ParentDeleted, refused.ErrorCode);
        Assert.Contains("changed since you looked", refused.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(Restores());
    }

    [Fact]
    public async Task A_restore_that_stops_after_its_OUs_says_what_came_back()
    {
        var outer = _directory.AddOu($"OU=Old projects,{Domain}");
        var account = _directory.AddObjectUser($"CN=Old Account,OU=Old projects,{Domain}", "old.account");
        Delete(outer);
        _directory.RestoreOutcomes[account] = AdminChangeOutcome.AccessDenied;
        var session = await SignInAsync();

        var result = await OkAsync<AdminRestoreResult>(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(account), RestoreParents: [Id(outer)]));

        Assert.Equal([(outer, true), (account, false)], result.Objects.Select(item => (item.Id, item.Done)));
        Assert.Equal(AdminErrorCodes.AccessDenied, result.Objects[1].ErrorCode);
        Assert.Null(result.Restored);
        Assert.Single(Events(7450));
        Assert.Single(Events(7453));
    }

    [Fact]
    public async Task A_restore_whose_read_back_fails_is_still_reported_and_audited()
    {
        var ou = _directory.AddOu($"OU=Old projects,{Domain}");
        Delete(ou);
        var session = await SignInAsync();
        // Reading the restored OU back (its protection from deletion) fails after the restore itself went through.
        _directory.BeforeProtectionRead = () => throw new InvalidOperationException("The connection to the DC dropped.");

        var result = await OkAsync<AdminRestoreResult>(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(ou)));

        Assert.Equal((ou, true), (Assert.Single(result.Objects).Id, result.Objects[0].Done));
        Assert.Null(result.Restored);
        Assert.False(_directory.IsDeleted(ou));
        Assert.Contains($"to OU=Old projects,{Domain}", Assert.Single(Events(7450)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_taken_name_needs_a_new_one_and_a_taken_username_stops_the_restore()
    {
        Delete(Ann);
        var lookalike = _directory.AddObjectUser($"CN=Ann Example,OU=Staff,{Domain}", "ann.other");
        var session = await SignInAsync();

        var preview = await PreviewAsync(session, Ann);
        var taken = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann)));
        var renamed = await OkAsync<AdminRestoreResult>(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann), NewName: " Ann Example (restored) "));

        Assert.True(preview.NameTaken);
        Assert.Equal(AdminLifecycleErrorCodes.NameTaken, taken.ErrorCode);
        Assert.Equal($"CN=Ann Example (restored),OU=Staff,{Domain}", _directory.Object(Ann).DistinguishedName);
        Assert.Equal("Ann Example (restored)", Assert.Single(renamed.Objects).Name);
        Assert.Contains("(renamed from Ann Example)", Assert.Single(Events(7450)), StringComparison.Ordinal);

        _directory.MarkDeleted(Ann, _time.GetUtcNow());
        _directory.Object(lookalike).Values["sAMAccountName"] = ["ann.example"];
        var blocked = await PreviewAsync(session, Ann);
        var refused = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann), NewName: "Ann Again"));

        Assert.Contains("Another account now uses its username", blocked.Blocker, StringComparison.Ordinal);
        Assert.Equal(AdminLifecycleErrorCodes.NameTaken, refused.ErrorCode);
        Assert.Equal(2, Restores().Count());
    }

    [Fact]
    public async Task It_can_go_into_another_OU_but_never_into_System_or_somewhere_the_admin_cannot_see()
    {
        Delete(Ann);
        var session = await SignInAsync();

        var system = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann), Id(FakeDirectory.SystemContainerId)));
        var missing = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann), Id(Guid.NewGuid())));
        var groups = await OkAsync<AdminRestoreResult>(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann), Id(FakeDirectory.GroupsOuId)));

        Assert.Equal(AdminErrorCodes.WrongKind, system.ErrorCode);
        Assert.Equal(AdminErrorCodes.NotFound, missing.ErrorCode);
        Assert.Equal("example.test/Groups", groups.Restored!.Location);
        Assert.Single(Restores());
    }

    [Fact]
    public async Task Where_it_was_is_gone_so_the_admin_chooses_another_place()
    {
        var outer = _directory.AddOu($"OU=Old projects,{Domain}");
        var account = _directory.AddObjectUser($"CN=Old Account,OU=Old projects,{Domain}", "old.account");
        Delete(outer, daysAgo: 300);
        _directory.Recycle(outer);
        var session = await SignInAsync();

        var preview = await PreviewAsync(session, account);
        var refused = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(account), RestoreParents: [Id(outer)]));

        Assert.Null(preview.Parent);
        Assert.Contains("has been recycled", preview.ParentProblem, StringComparison.Ordinal);
        Assert.Equal(RecycleBinErrorCodes.ParentUnavailable, refused.ErrorCode);
        Assert.True((await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(account), Id(FakeDirectory.StaffOuId)))).Success);
    }

    [Fact]
    public async Task Recycled_critical_and_live_objects_are_never_restored()
    {
        Delete(FakeDirectory.VendorContactId);
        _directory.Recycle(FakeDirectory.VendorContactId);
        Delete(FakeDirectory.Krbtgt.Summary.Id);
        var session = await SignInAsync();

        var recycled = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(FakeDirectory.VendorContactId)));
        var krbtgt = await PreviewAsync(session, FakeDirectory.Krbtgt.Summary.Id);
        var critical = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(FakeDirectory.Krbtgt.Summary.Id)));
        var live = await SendAsync(RecycleBinOperations.RestorePreview, new AdminObjectRequest(session, Id(FakeDirectory.LockedBob.Summary.Id)));

        Assert.Equal(RecycleBinErrorCodes.Recycled, recycled.ErrorCode);
        Assert.Contains("critical", krbtgt.Blocker, StringComparison.Ordinal);
        Assert.Equal(AdminErrorCodes.ProtectedAccount, critical.ErrorCode);
        Assert.Equal(AdminErrorCodes.NotFound, live.ErrorCode);
        Assert.Empty(Restores());
    }

    [Theory]
    [InlineData("in the admin group", false)]
    [InlineData("in the admin group", true)]
    [InlineData("nested in the admin group", false)]
    [InlineData("memberships unreadable", false)]
    [InlineData("the admin group", false)]
    [InlineData("protected", false)]
    public async Task Restoring_something_that_can_make_a_SHIP_admin_or_was_protected_always_needs_a_fresh_sign_in(string what, bool asksForFreshSignIns)
    {
        _policy["Admin:RequireFreshSignIn"] = asksForFreshSignIns ? "true" : "false";
        var admins = _directory.Object(FakeDirectory.ShipAdminsGroupId).Values["member"];
        var target = what == "the admin group" ? FakeDirectory.ShipAdminsGroupId : Ann;
        if (what == "in the admin group")
        {
            admins.Add(_directory.Object(Ann).DistinguishedName);
        }
        else if (what == "nested in the admin group")
        {
            admins.Add(_directory.Object(FakeDirectory.StaffGroupId).DistinguishedName);
        }
        else if (what == "protected")
        {
            target = FakeDirectory.ProtectedDana.Summary.Id;
        }

        _directory.DeletedMembershipsUnreadable = what == "memberships unreadable";
        var session = await SignInAsync();
        Delete(target);
        _time.Advance(TimeSpan.FromHours(2));
        var restore = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(target)));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, restore.ErrorCode);
        Assert.Empty(Restores());
        Assert.True((await PreviewAsync(await SignInAsync(), target)).NeedsRecentSignIn);
        var fresh = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(await SignInAsync(), Id(target)));
        Assert.True(fresh.Success, fresh.ErrorMessage);
    }

    [Fact]
    public async Task Restoring_an_ordinary_object_still_follows_the_fresh_sign_in_switch()
    {
        _policy["Admin:RequireFreshSignIn"] = "false";
        Delete(Ann);
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromHours(2));

        var restore = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann)));

        Assert.True(restore.Success, restore.ErrorMessage);
    }

    [Fact]
    public async Task Protected_accounts_need_a_recent_sign_in_and_the_policy_can_turn_them_or_restoring_off()
    {
        var dana = FakeDirectory.ProtectedDana.Summary.Id;
        Delete(dana);
        Delete(Ann);
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        Assert.True((await PreviewAsync(session, dana)).NeedsRecentSignIn);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(dana)))).ErrorCode);
        Assert.True((await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(await SignInAsync(), Id(dana)))).Success);

        Delete(dana);
        _policy["Admin:AllowProtectedAccounts"] = "false";
        _policy["RecycleBin:AllowRestore"] = "false";
        _broker = null;
        session = await SignInAsync();

        Assert.Equal(RecycleBinErrorCodes.RestoreDisabled, (await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(dana)))).ErrorCode);
        Assert.False((await OkAsync<AdminRecycleBinStatus>(RecycleBinOperations.Status, session)).RestoreAllowed);
        Assert.Equal(2, (await SearchAsync(session)).Items.Count);
        _policy["RecycleBin:AllowRestore"] = "true";
        _broker = null;
        Assert.Equal(AdminErrorCodes.ProtectedAccount,
            (await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(await SignInAsync(), Id(dana)))).ErrorCode);
        Assert.Single(Restores());
    }

    [Theory]
    [InlineData("S-1-5-21-100-200-300-2001", null, null)]
    [InlineData(null, "not-a-guid", null)]
    [InlineData(null, null, "")]
    [InlineData(null, null, "Line\nbreak")]
    public async Task Requests_that_do_not_fit_are_refused_before_anything_is_read(string? target, string? destination, string? newName)
    {
        Delete(Ann);
        var session = await SignInAsync();

        var response = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, target ?? Id(Ann), destination, newName));
        var page = await SendAsync(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null, AdminDeletedFilter.Any, Page: 100, PageSize: 50));
        var overflow = await SendAsync(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null, AdminDeletedFilter.Any, Page: int.MaxValue, PageSize: 50));
        var kind = await SendAsync(RecycleBinOperations.Search, new AdminDeletedSearchRequest(session, null, (AdminDeletedFilter)42));
        var both = await SendAsync(RecycleBinOperations.Restore, new AdminRestoreRequest(session, Id(Ann), Id(FakeDirectory.StaffOuId), RestoreParents: [Id(Ann)]));

        Assert.All([response, page, overflow, kind, both], refused => Assert.Equal(BrokerErrorCodes.InvalidRequest, refused.ErrorCode));
        Assert.Empty(Restores());
        Assert.Empty(_directory.DeletedSearches);
    }

    [Fact]
    public void Only_deleted_objects_of_this_domain_count_and_what_cannot_be_read_counts_against_them()
    {
        static AdminEntry Entry(string dn, params (string Name, string Value)[] values) => new(dn,
            values.Select(value => new KeyValuePair<string, AdminEntryValues>(value.Name,
                new AdminEntryValues([value.Name == "objectGUID" ? Guid.Parse(value.Value).ToByteArray() : Encoding.UTF8.GetBytes(value.Value)]))));
        var guid = ("objectGUID", Id(Ann));
        var user = ("objectClass", "user");
        var dn = $"CN=Ann Example\\0ADEL:{Ann:D},CN=Deleted Objects,{Domain}";

        var odd = RecycleBinActions.ToDeleted(Entry(dn, guid, user, ("isDeleted", "TRUE"), ("isRecycled", "maybe"), ("adminCount", "x")), Domain);
        var configuration = RecycleBinActions.ToDeleted(Entry($"CN=Ann\\0ADEL:{Ann:D},CN=Deleted Objects,CN=Configuration,{Domain}", guid, user, ("isDeleted", "TRUE")), Domain);
        var notDeleted = RecycleBinActions.ToDeleted(Entry(dn, guid, user), Domain);

        Assert.Equal(("Ann Example", false, true), (odd!.Item.Name, odd.Item.Restorable, odd.Item.IsProtected));
        Assert.Null(configuration);
        Assert.Null(notDeleted);
    }

    [Fact]
    public async Task What_restoring_rests_on_cannot_be_hidden_by_the_policy()
    {
        _policy["Admin:HiddenAttributes:0"] = "isRecycled";
        var session = await SignInAsync();

        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(RecycleBinOperations.Status, session));
    }

    [Theory]
    [InlineData(RecycleBinOperations.Restore)]
    public async Task A_restore_waits_for_other_directory_changes(string operation)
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
